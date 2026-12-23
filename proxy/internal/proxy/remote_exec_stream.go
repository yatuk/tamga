package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
)

// How agents.remote_exec reads an answer that comes in pieces.
//
// Where nothing else reads the stream (callsOnly) no event is ever changed:
// each goes out as the bytes that came. With an action that cannot block it
// goes out at once and the arguments are read from a copy. With BLOCK, the
// events that carry a tool call's arguments wait in a queue until the call
// is over and its command was read, and then go out in the order they came
// (eventCalls). That is done for the calls of every tool: which arguments a
// call has is known only when it is complete, and one of them may be a
// command.
//
// Where the stream is scanned or vault values are put back, the guard
// rebuilds the tool-argument events in any case and holds the arguments
// itself (takeArgs); rxHolds asks it to where it would not.

const (
	// rxOtherArgsMax bounds the arguments kept back of a tool that is not
	// known to run commands: a file to write can be long. It is what a
	// buffered answer may be; longer ones go out unread, as that does.
	rxOtherArgsMax = vaultMaxRestoreBytes
	// rxQueueMax bounds the events kept back for one stream. They are many
	// times the size of the arguments they carry.
	rxQueueMax = 64 << 20
	// rxSeenMax bounds how many commands a stream guard remembers.
	rxSeenMax = 4096
	// rxBeatEvery is how often a client is sent a comment while events are
	// kept back, so that it does not take the connection for dead.
	rxBeatEvery = 10 * time.Second
)

var rxBeat = []byte(": waiting\n\n")

// rxQueued is one event kept back, and the calls it waits for.
type rxQueued struct {
	raw []byte
	on  []*streamChannel
}

// callsOnly reports whether the stream guard reads nothing of the stream but
// its tool calls (agents.provenance, agents.remote_exec): the answer's text
// then goes out as it comes, without being kept back.
func (g *streamGuard) callsOnly() bool {
	return (g.taint != nil || g.rx != nil) && !g.scans() && g.restore == nil && g.canary == "" &&
		g.leak == nil && g.schema == nil
}

// nameCalls gives the calls of an event the channels they are kept on and
// notes the tools' names. A chat stream tells parallel calls apart by index,
// but some servers give every call the same one, or none, and only the ids
// differ: a call with an id is on the channel of its id, and a piece without
// one belongs to the call last named at its index. Other servers give every
// chunk of one call an id of its own: a new id opens a call only with a
// tool's name, or when the call before it is complete. Where that leaves
// open which it is, what came at the index is read put together as well
// (joined).
//
// out is what goes out ahead of the event: the arguments kept back of a
// call that is complete when another takes its index.
func (g *streamGuard) nameCalls(ev *extract.StreamEvent) (out []byte, stopped bool) {
	for i, tn := range ev.Tools {
		name, part, stop := g.callChannel(tn.Channel, tn.CallID, true)
		if stop {
			return part, true
		}
		out = append(out, part...)
		ev.Tools[i].Channel = name
		g.channel(name).tool = tn.Name
	}
	for i, d := range ev.Deltas {
		if d.Kind != extract.KindToolArgs {
			continue
		}
		name, part, stop := g.callChannel(d.Channel, d.CallID, false)
		if stop {
			return part, true
		}
		out = append(out, part...)
		ev.Deltas[i].Channel = name
		if j := g.joined[d.Channel]; j != nil && !j.unread {
			if len(j.rxCopy)+len(d.Text) > g.argsMax {
				scanner.RecordDegraded("remote_exec_tool_call_too_large")
				j.rxCopy, j.unread = nil, true
			} else {
				j.rxCopy = append(j.rxCopy, d.Text...)
				j.last = d
			}
		}
	}
	if len(g.joined) > 0 && (len(ev.Ends) > 0 || ev.EndsAll) {
		for base := range g.joined {
			if (ev.EndsAll || endsChannel(ev.Ends, base)) && g.judgeJoined(base) {
				return append(out, g.termination()...), true
			}
		}
	}
	return out, false
}

// judgeJoined reads what came at one index as the arguments of one call, if
// they are a document put together. stopped means the stream must end.
func (g *streamGuard) judgeJoined(base string) (stopped bool) {
	j := g.joined[base]
	delete(g.joined, base)
	return j != nil && completeCall(j.rxCopy) && g.judgeCopy(j)
}

// completeCall reports whether arguments are a whole document.
func completeCall(args []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(args), []byte("{")) && json.Valid(args)
}

func (g *streamGuard) callChannel(base, id string, named bool) (name string, out []byte, stopped bool) {
	now, open := g.callAt[base]
	if id == "" {
		if open {
			return now, nil, false
		}
		return base, nil, false
	}
	if g.callAt == nil {
		g.callAt, g.callOf = map[string]string{}, map[string]string{}
	}
	choice, _, _ := strings.Cut(base, ".")
	key := choice + "\x00" + id
	name, known := g.callOf[key]
	var sofar []byte // what is kept of the call at this index
	was := g.channels[now]
	if open && was != nil {
		if sofar = was.args; len(sofar) == 0 {
			sofar = was.rxCopy
		}
	}
	if !known {
		switch {
		case !open:
			name = base
		case named || completeCall(sofar):
			name = base + "~" + id
			if g.rx != nil && len(sofar) > 0 && !completeCall(sofar) && g.joined[base] == nil {
				if g.joined == nil {
					g.joined = map[string]*streamChannel{}
				}
				g.joined[base] = &streamChannel{name: base, tool: g.toolOf(was), rxCopy: bytes.Clone(sofar), last: was.last}
			}
		default:
			name = now
		}
		g.callOf[key] = name
	}
	g.callAt[base] = name
	if open && now != name && !g.callsOnly() && was != nil && completeCall(was.args) {
		out, stopped = g.flush(now)
	}
	return name, out, stopped
}

// nameWhole gives the values an event repeats of a tool call the name of
// the tool, which the call's channel knows and the event does not say.
func (g *streamGuard) nameWhole(ev extract.StreamEvent) {
	if ev.WholeChannel == "" {
		return
	}
	ch, ok := g.channels[ev.WholeChannel]
	if !ok {
		return
	}
	tool := g.toolOf(ch)
	for i := range ev.Whole {
		if tool != "" && ev.Whole[i].Kind == extract.KindToolArgs && ev.Whole[i].Tool == "" {
			ev.Whole[i].Tool = tool
		}
	}
}

// eventCalls handles an event of a stream that is read for its tool calls
// only, and returns what goes out now.
func (g *streamGuard) eventCalls(raw []byte, ev extract.StreamEvent) (out []byte, stop bool) {
	if g.rx == nil {
		return raw, false
	}
	g.nameWhole(ev)
	if len(ev.Whole) > 0 && g.judgeRemoteExec(ev.Whole) {
		return g.termination(), true
	}
	calls := len(ev.Whole) > 0 || len(ev.Tools) > 0 || len(ev.Calls) > 0
	var on []*streamChannel
	for _, d := range ev.Deltas {
		if d.Kind != extract.KindToolArgs {
			continue
		}
		calls = true
		ch := g.channel(d.Channel)
		ch.kind, ch.path, ch.plain = d.Kind, d.Path, d.Plain
		if !g.copyArgs(ch, d) {
			return g.termination(), true
		}
		if ch.rxOpen {
			on = append(on, ch)
		}
	}
	if len(ev.Ends) > 0 || ev.EndsAll {
		var over []string
		for name := range g.channels {
			if ev.EndsAll || endsChannel(ev.Ends, name) {
				over = append(over, name)
			}
		}
		if !g.closeCalls(over) {
			return g.termination(), true
		}
		calls = calls || len(over) > 0
	}
	if len(on) == 0 && (len(g.queue) == 0 || !calls) {
		return raw, false
	}
	return g.enqueue(raw, on)
}

// copyArgs adds a piece to what is kept of a call's arguments to be read.
// It returns false when the stream must end: the arguments of a tool that
// runs commands are too long to be read, and the policy blocks.
func (g *streamGuard) copyArgs(ch *streamChannel, d extract.StreamDelta) bool {
	if ch.unread {
		return true
	}
	limit := g.argsMax
	if g.rx.blocks() && !shellTool(g.toolOf(ch)) {
		limit = max(limit, rxOtherArgsMax)
	}
	if len(ch.rxCopy)+len(d.Text) > limit {
		return g.letGo(ch)
	}
	ch.rxCopy = append(ch.rxCopy, d.Text...)
	ch.last = d
	if g.rx.blocks() && d.Text != "" && g.mayRun(ch, d) {
		ch.rxOpen = true
	}
	return true
}

// letGo gives up reading a call that is too long. It returns false where
// the stream must end instead.
func (g *streamGuard) letGo(ch *streamChannel) bool {
	scanner.RecordDegraded("remote_exec_tool_call_too_large")
	ch.rxCopy, ch.unread, ch.rxOpen = nil, true, false
	if g.rx.blocks() && shellTool(g.toolOf(ch)) {
		g.stopReason = "tool_call_unscanned_too_large"
		return false
	}
	return true
}

// mayRun reports whether a piece may be part of a command. Arguments that
// are a document may hold one until the document is complete. A piece of a
// single argument whose tool is known says which argument it is.
func (g *streamGuard) mayRun(ch *streamChannel, d extract.StreamDelta) bool {
	tool := g.toolOf(ch)
	return !d.Plain || tool == "" || runsCommand(tool, d.Path)
}

// closeCalls reads the calls that are over and forgets their channels. It
// returns false when one of them is withheld.
func (g *streamGuard) closeCalls(names []string) bool {
	sort.Strings(names)
	for _, name := range names {
		ch := g.channels[name]
		if g.judgeCopy(ch) {
			return false
		}
		ch.rxOpen = false
	}
	for _, name := range names {
		delete(g.channels, name)
	}
	return true
}

// enqueue keeps an event back behind those already kept, and returns the
// ones that wait for nothing any more.
func (g *streamGuard) enqueue(raw []byte, on []*streamChannel) (out []byte, stop bool) {
	if len(g.queue) == 0 {
		g.lastOut = time.Now()
	}
	g.queue = append(g.queue, rxQueued{raw, on})
	g.queueLen += len(raw)
	if g.queueLen > rxQueueMax {
		for _, q := range g.queue {
			for _, ch := range q.on {
				if ch.rxOpen && !g.letGo(ch) {
					return g.termination(), true
				}
			}
		}
	}
	n := 0
ready:
	for ; n < len(g.queue); n++ {
		for _, ch := range g.queue[n].on {
			if ch.rxOpen {
				break ready
			}
		}
		out = append(out, g.queue[n].raw...)
		g.queueLen -= len(g.queue[n].raw)
		g.queue[n] = rxQueued{}
	}
	g.queue = g.queue[n:]
	if len(out) > 0 {
		g.lastOut = time.Now()
	} else if time.Since(g.lastOut) > rxBeatEvery && !g.geminiQueue() {
		g.lastOut = time.Now()
		out = rxBeat
	}
	return out, false
}

// geminiQueue reports whether the events kept back are Gemini's. Its client
// libraries take every line for data and break on a comment.
func (g *streamGuard) geminiQueue() bool {
	return len(g.queue[0].on) > 0 && strings.HasPrefix(g.queue[0].on[0].name, "g")
}

// finishCalls reads what is left when a stream read for its calls only is
// over, and lets the rest of it go.
func (g *streamGuard) finishCalls() (out []byte, stop bool) {
	names := make([]string, 0, len(g.channels))
	for name := range g.channels {
		names = append(names, name)
	}
	if !g.closeCalls(names) {
		return g.termination(), true
	}
	for _, q := range g.queue {
		out = append(out, q.raw...)
	}
	g.queue, g.queueLen = nil, 0
	return out, false
}

// rxHolds reports whether takeArgs keeps a piece back for
// agents.remote_exec where it would not of itself.
func (g *streamGuard) rxHolds(ch *streamChannel, d extract.StreamDelta) bool {
	return g.rx.blocks() && (len(ch.args) > 0 || g.mayRun(ch, d))
}

// judgeCopy reads the copy of a call's arguments when the call is over.
// stopped means the stream ends before the event that ends the call.
func (g *streamGuard) judgeCopy(ch *streamChannel) (stopped bool) {
	if len(ch.rxCopy) == 0 {
		return false
	}
	args := string(ch.rxCopy)
	ch.rxCopy = nil
	last := ch.last
	last.Tool = g.toolOf(ch)
	_, segs := extract.ArgumentSegments(last, args)
	return g.judgeRemoteExec(segs)
}

// judgeRemoteExec reads the commands among complete values (a tool call's
// arguments, a value an event carries whole). A command read before is not
// read again. stopped means the stream must end: the policy withholds the
// call.
func (g *streamGuard) judgeRemoteExec(segs []extract.Segment) (stopped bool) {
	var fresh []commandText
	for _, c := range commandTexts(segs) {
		key := sha256.Sum256([]byte(c.tool + "\x00" + c.text))
		if g.rxSeen[key] {
			continue
		}
		if g.rxSeen == nil {
			g.rxSeen = make(map[[sha256.Size]byte]bool)
		}
		if len(g.rxSeen) < rxSeenMax {
			g.rxSeen[key] = true
		}
		fresh = append(fresh, c)
	}
	found := g.rx.findings(fresh)
	if len(found) == 0 {
		return false
	}
	g.findings = append(g.findings, found...)
	switch g.rx.verdict(found) {
	case policy.ActionBlock:
		g.stopReason = "remote_exec"
		return true
	case policy.ActionWarn:
		g.warned = true
	case policy.ActionLog:
		g.rxLogged = true
	}
	return false
}

// listFindings reads an answer that is a list of chunks, each what an event
// of a stream carries: Gemini's streamGenerateContent without alt=sse.
func (c *remoteExecCheck) listFindings(provider string, raw []byte) ([]scanner.Finding, policy.Action) {
	var chunks []json.RawMessage
	if json.Unmarshal(raw, &chunks) != nil {
		return nil, policy.ActionPass
	}
	g := newStreamGuard()
	g.rx = c
	var found []scanner.Finding
	for _, chunk := range chunks {
		ev, ok := extract.ParseStreamEvent(chunk)
		if ok && (len(ev.Deltas) > 0 || len(ev.Whole) > 0 || len(ev.Tools) > 0 || len(ev.Ends) > 0) {
			if _, stop := g.nameCalls(&ev); stop {
				break
			}
			if _, stop := g.eventCalls(nil, ev); stop {
				break
			}
			continue
		}
		if res, ok := extract.ExtractResponse(provider, chunk); ok {
			more, _ := c.segmentFindings(res.Segments)
			found = append(found, more...)
		}
	}
	if g.stopReason == "" {
		g.finishCalls()
	}
	found = append(g.findings, found...)
	act := c.verdict(found)
	if g.stopReason != "" {
		act = policy.ActionBlock
	}
	return found, act
}

// geminiListStream reports whether an answer is Gemini's stream as a JSON
// list, which a client reads as it comes.
func geminiListStream(path, contentType string) bool {
	return strings.Contains(path, ":streamGenerateContent") && !isStreamContentType(contentType)
}

// unreadableAnswer reports a content type no tool call can be read out of:
// Bedrock's binary event stream, media, and streams of JSON that are not
// server-sent events (NDJSON and its kin), which no guard reads.
func unreadableAnswer(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	ct, _, _ = strings.Cut(ct, ";")
	ct = strings.TrimSpace(ct)
	switch ct {
	case "text/event-stream", "application/octet-stream":
		return false
	case "multipart/x-mixed-replace", "application/json-seq":
		return true
	}
	return strings.Contains(ct, "stream") || strings.Contains(ct, "ndjson") || strings.Contains(ct, "jsonl") || strings.HasPrefix(ct, "audio/") || strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "video/")
}

// readForCalls reads an answer whole for agents.remote_exec where the policy
// cannot block. An answer the provider breaks off, or one too long, goes on
// as it came: ok is false and broken says which.
func readForCalls(body io.ReadCloser) (raw []byte, rest io.ReadCloser, ok, broken bool) {
	raw, err := io.ReadAll(io.LimitReader(body, vaultMaxRestoreBytes+1))
	switch {
	case err != nil:
		return nil, readCloser{io.MultiReader(bytes.NewReader(raw), failingReader{err}), body}, false, true
	case len(raw) > vaultMaxRestoreBytes:
		return nil, readCloser{io.MultiReader(bytes.NewReader(raw), body), body}, false, false
	}
	_ = body.Close()
	return raw, io.NopCloser(bytes.NewReader(raw)), true, false
}

type readCloser struct {
	io.Reader
	io.Closer
}

// failingReader ends a part of an answer with the error it broke off with.
// The error cuts the client's connection, and what was not flushed by then
// is lost: it waits until the proxy, which flushes every 100 ms, has sent
// the part before it.
type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) {
	time.Sleep(300 * time.Millisecond)
	return 0, f.err
}

// answerCopy passes an answer on as it comes and hands a copy of it to done
// when it is over; nil when it was too long to keep.
type answerCopy struct {
	body io.ReadCloser
	kept []byte
	over bool
	done func([]byte)
}

func (a *answerCopy) Read(p []byte) (int, error) {
	n, err := a.body.Read(p)
	if !a.over {
		if len(a.kept)+n > vaultMaxRestoreBytes {
			a.kept, a.over = nil, true
		} else {
			a.kept = append(a.kept, p[:n]...)
		}
	}
	if err != nil {
		a.finish()
	}
	return n, err
}

func (a *answerCopy) Close() error {
	a.finish()
	return a.body.Close()
}

func (a *answerCopy) finish() {
	if a.done != nil {
		a.done(a.kept)
		a.done = nil
	}
}

// blocks reports whether the policy may withhold an answer.
func (c *remoteExecCheck) blocks() bool { return c != nil && c.set.Action == policy.ActionBlock }

// gone reports whether nobody waits for the answer any more.
func (c *remoteExecCheck) gone() bool { return c.ctx != nil && c.ctx.Err() != nil }

// remoteExecWith is the check with given settings, for as long as ctx lives.
func remoteExecWith(ctx context.Context, set policy.RemoteExecSettings) *remoteExecCheck {
	return &remoteExecCheck{set: set, ctx: ctx}
}
