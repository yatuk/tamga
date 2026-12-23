package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/scanner"
)

// A streamed response reaches the client as it is produced, so whatever is
// done to it has to be done on the way through. Three things are:
//
//   - the text is scanned, and a finding the policy blocks ends the stream
//     while one it redacts is masked in place;
//   - vault placeholders are turned back into the values they stand for;
//   - the canary token is looked for, and so are the operator's canaries
//     and the system prompt when output_rules.prompt_leak asks (leakCheck:
//     on arrival, before any of the text is released).
//
// The difficulty is the same for all three: the text arrives in pieces, and
// a value, a placeholder or the token can be cut anywhere. Scanning each
// piece on its own misses whatever lies across a cut. So the model's text is
// reassembled per channel and its last holdback characters are kept back
// until more text shows that nothing in them is still growing, along with
// the whole of the run of characters the text ends in (defaultTokenHold).
// Events are forwarded as they come, each carrying the text that has been
// cleared.
//
// A fourth thing is done to an answer that is held to a schema
// (output_rules.json_schema): its whole text is judged when it ends. Nothing
// about a document can be said before then, so where a mismatch withholds
// the answer the text is kept back until the end (configureStreamSchema).
//
// The answer's text is not all a stream carries. Three more things are read,
// each on a channel of its own, so that none of them waits for another:
//
//   - reasoning (thinking), which many clients show. It is scanned like the
//     answer's text. Where the provider signs it (Anthropic's thinking
//     blocks), a mask would break the signature the client has to send
//     back, so a finding the policy redacts ends the stream instead
//     (redact_signed_thinking). Signatures and encrypted reasoning are
//     opaque and pass untouched.
//   - a tool call's arguments. They are a JSON document that arrives in
//     pieces and that the client acts on only when it is complete, so the
//     pieces are kept back until the tool call ends, the whole document is
//     scanned the way a buffered answer's arguments are, and then it goes
//     out in one piece: as it was, or with the values the policy redacts
//     masked inside their strings, or not at all (takeArgs, completeArgs).
//     The events that carried the pieces go out as they come, with an empty
//     piece each, so the client sees the tool call start and everything
//     else in those events is on time. The arguments are not let out
//     through a window as text is: they are read as a document (strings
//     decoded, numbers, keys), a mask on a number makes it a string, and
//     the client runs the tool only once the call is complete. Vault
//     placeholders in them are restored (restoreArgs), also when they are
//     not kept back because nothing scans them.
//   - values an event carries whole: a Gemini function call, the "done"
//     events of the Responses API that repeat what the deltas carried, a
//     content block that starts with its content. They are scanned when
//     they come and masked where they stand (judgeSegments).

const (
	// defaultHoldback is how much of the newest text is kept back. It has to
	// exceed the longest thing that can be recognised only when complete: an
	// IBAN is 34 characters, a vault placeholder about 40.
	defaultHoldback = 64
	// streamContext is how much already-released text the scanner is shown
	// again, for patterns that need the words before a value.
	streamContext = 256
	// defaultMaxHeld bounds the text kept back for one channel. A match that
	// is still growing is held from its start; one that never ends must not
	// hold the stream for ever.
	defaultMaxHeld = 8 << 10
	// maxEventBytes bounds one event. Larger ones are forwarded untouched.
	maxEventBytes = 1 << 20
	// defaultTokenHold is the longest run of characters without white space
	// that is kept back whole until it ends. A value is written as one such
	// run, and some are values only once they are complete: an e-mail
	// address has no "@" until its local part is over, a key no length
	// until its last character, a link no query until its host is done. The
	// fixed hold-back let the start of any of them out once they were
	// longer than it. 1024 covers an address (254), the keys the secret
	// scanner knows, and a link up to where the link scanner reports it by
	// its length; a longer run is held by the fixed amount only.
	defaultTokenHold = 1024

	vaultPlaceholderOpen = "[TAMGA_"
)

// streamGuard is the state of one streamed response.
type streamGuard struct {
	// scan runs the output scanners over a piece of text; nil means the
	// response is not scanned (vault or canary only).
	scan func(text []byte) ([]scanner.Finding, error)
	// scanSegs runs them over segments that say what they are: reasoning, a
	// tool call's arguments, a value carried whole. When it is nil, scan is
	// used for those too.
	scanSegs func(segs []extract.Segment) ([]scanner.Finding, error)
	// blocks and redacts say what the policy does with a finding.
	blocks  func(scanner.Finding) bool
	redacts func(scanner.Finding) bool
	// failOpen forwards text the scanner could not look at.
	failOpen bool

	restore      map[string]string // vault placeholder -> original
	canary       string
	canaryBlocks bool

	// leak is what output_rules.prompt_leak looks for, nil for nothing;
	// leakBlocks says whether a leak of a category ends the stream.
	// leakSeen keeps a category from being recorded twice.
	leak       *promptLeak
	leakBlocks func(category string) bool
	leakSeen   map[string]bool

	holdback  int
	maxHeld   int
	tokenHold int
	// argsMax is the most of one tool call's arguments that is kept back to
	// be scanned whole: what a buffered answer may be (buffer_bytes). A
	// longer one cannot be scanned as a document, and fail_open decides.
	argsMax int
	// sameLength makes a mask as long in bytes as what it covers
	// (extract.FitMask), so released text keeps the length of the text that
	// came. The Connect guard needs it to put the text back in the messages
	// it came in (connect_output.go).
	sameLength bool

	// schema judges the whole text of a channel when it ends; nil means no
	// schema applies. bad is true for a text that was not accepted.
	// schemaHold keeps the text back until then, because a mismatch is to
	// withhold it; schemaMax is the most text that is kept to be judged.
	schema     func(text string) (f scanner.Finding, bad bool, err error)
	schemaHold bool
	schemaMax  int

	channels map[string]*streamChannel

	// judged remembers what was found in a value that was scanned whole, by
	// kind and text: the Responses API sends the same text again in up to
	// four closing events. judgedBytes bounds it.
	judged      map[string][]scanner.Finding
	judgedBytes int

	// taint is set when the request was tainted (agents.provenance): a call
	// of a high-risk tool ends the stream at the event that opens it, before
	// the client has any of it, or is recorded (heldCalls). warned says a
	// call was recorded and let through.
	taint     *provenanceTaint
	heldCalls map[string]bool
	warned    bool

	// rx is set when agents.remote_exec reads the answer's tool calls
	// (remote_exec.go): under BLOCK the arguments of a call are kept back
	// until the call is complete and its command is read then; a command
	// that downloads code and runs it ends the stream before the call
	// reaches the client, or is recorded. rxSeen are the commands already
	// read, by digest; rxLogged says one was recorded under LOG. queue are
	// the events kept back, queueLen their size, lastOut when one last went
	// out (remote_exec_stream.go).
	rx       *remoteExecCheck
	rxSeen   map[[sha256.Size]byte]bool
	rxLogged bool
	queue    []rxQueued
	queueLen int
	lastOut  time.Time
	// callOf and callAt say which channel a chat tool call is on, by its id
	// and by the index it was last named at (nameCalls).
	// joined is what came at one index of a chat stream under several ids,
	// where they may be one call.
	callOf, callAt map[string]string
	joined         map[string]*streamChannel

	// What happened, for the event record.
	findings   []scanner.Finding
	leaked     bool
	stopReason string
	recognised int // events that carried text this guard understood
	redacted   int
}

type streamChannel struct {
	// kind and path say what the channel carries: the answer's text (path
	// empty), reasoning, or a tool call's arguments. sealed marks reasoning
	// the provider signs.
	kind   string
	path   string
	sealed bool

	pending string // text not yet released
	context string // tail of what was released

	// args are the pieces of a tool call's arguments that have come and are
	// kept back; last is the piece they came in last. unread is set when
	// the arguments grew past argsMax and were let go unscanned.
	args   []byte
	last   extract.StreamDelta
	unread bool
	// rxCopy is a copy of the arguments of a tool call that are not kept
	// back here, for agents.remote_exec to read when the call ends. rxOpen
	// says that events wait in the queue for that.
	rxCopy []byte
	rxOpen bool
	// tool is the name of the tool the arguments are for, from the event
	// that opened the call.
	tool string
	// name is the channel's own; plain says its arguments are a text and
	// not a JSON document (extract.StreamDelta.Plain). argsTail is the end
	// of arguments that are not kept back, held while it may be the start
	// of a vault placeholder (restoreArgs).
	name     string
	plain    bool
	argsTail string
	// doc is the whole text of the channel, kept while a schema is to judge
	// it. docOver says it grew past schemaMax and is not kept any more;
	// judged that the schema has had its say. unheld is set when text held
	// for the schema has been let go.
	doc     []byte
	docOver bool
	judged  bool
	unheld  bool
	// template is the last event that carried text on this channel, kept so
	// that held text can be sent in an event of the same shape.
	template *streamTemplate
	// leak reads the channel's text for output_rules.prompt_leak as it
	// arrives; leakDone says its last word has been read.
	leak     *leakScanner
	leakDone bool
}

type streamTemplate struct {
	head, data, tail []byte
	deltas           []extract.StreamDelta
	index            int
}

func newStreamGuard() *streamGuard {
	return &streamGuard{holdback: defaultHoldback, maxHeld: defaultMaxHeld, tokenHold: defaultTokenHold, argsMax: maxOutputScanBytes, channels: make(map[string]*streamChannel)}
}

// scans reports whether the response is scanned.
func (g *streamGuard) scans() bool { return g.scan != nil || g.scanSegs != nil }

// answer reports whether the channel carries the answer's own text, the one
// a schema judges.
func (ch *streamChannel) answer() bool {
	return ch.path == "" && (ch.kind == "" || ch.kind == extract.KindText)
}

func (g *streamGuard) channel(name string) *streamChannel {
	ch, ok := g.channels[name]
	if !ok {
		ch = &streamChannel{name: name}
		g.channels[name] = ch
	}
	return ch
}

// toolOf returns the name of the tool a channel's arguments are for: its
// own, or that of the channel it is part of. A Gemini call that streams its
// arguments names the tool once for all of them ("g0.f"), and each string
// in it is a channel of its own ("g0.f.$.to").
func (g *streamGuard) toolOf(ch *streamChannel) string {
	if ch.tool != "" {
		return ch.tool
	}
	for name := ch.name; ; {
		i := strings.LastIndexByte(name, '.')
		if i < 0 {
			return ""
		}
		name = name[:i]
		if parent, ok := g.channels[name]; ok && parent.tool != "" {
			return parent.tool
		}
	}
}

// splitEvent separates an SSE event into what precedes its data payload, the
// payload, and what follows. ok is false for an event without exactly one
// data line: comments, pings, multi-line data.
func splitEvent(raw []byte) (head, data, tail []byte, ok bool) {
	pos, found := 0, false
	for pos < len(raw) {
		end := bytes.IndexByte(raw[pos:], '\n')
		lineEnd := len(raw)
		if end >= 0 {
			lineEnd = pos + end + 1
		}
		line := raw[pos:lineEnd]
		if bytes.HasPrefix(line, []byte("data:")) {
			if found {
				return nil, nil, nil, false
			}
			found = true
			start := pos + len("data:")
			if start < lineEnd && raw[start] == ' ' {
				start++
			}
			stop := lineEnd
			for stop > start && (raw[stop-1] == '\n' || raw[stop-1] == '\r') {
				stop--
			}
			head, data, tail = raw[:start], raw[start:stop], raw[stop:]
		}
		pos = lineEnd
	}
	return head, data, tail, found
}

// event handles one complete SSE event and returns what to send in its
// place. stop means the stream ends here; out then holds the final event.
func (g *streamGuard) event(raw []byte) (out []byte, stop bool) {
	head, data, tail, ok := splitEvent(raw)
	if !ok || len(raw) > maxEventBytes {
		if ok && g.rx != nil {
			scanner.RecordDegraded("remote_exec_event_unread")
		}
		if ok && len(g.queue) > 0 {
			return g.enqueue(raw, nil)
		}
		return raw, false
	}
	if string(data) == "[DONE]" {
		flush, stopped := g.flushAll()
		if stopped {
			return flush, true
		}
		return append(flush, raw...), false
	}
	ev, ok := extract.ParseStreamEvent(data)
	before, stopped := g.nameCalls(&ev)
	if stopped {
		return before, true
	}
	out, stop = g.parsedEvent(raw, head, data, tail, ev, ok)
	if len(before) > 0 {
		out = append(before, out...)
	}
	return out, stop
}

// parsedEvent is event for one that was read.
func (g *streamGuard) parsedEvent(raw, head, data, tail []byte, ev extract.StreamEvent, ok bool) (out []byte, stop bool) {
	if g.taint != nil && len(ev.Calls) > 0 && g.holdCalls(ev.Calls) {
		return g.endBeforeCall(), true
	}
	if g.callsOnly() {
		// Nothing else reads this stream: its text goes as it comes.
		return g.eventCalls(raw, ev)
	}
	if !ok || (len(ev.Deltas) == 0 && len(ev.Ends) == 0 && !ev.EndsAll && len(ev.Whole) == 0) {
		return raw, false
	}

	if len(ev.Deltas) == 0 && len(ev.Whole) == 0 {
		// The event carries nothing of the model's; it closes channels. What
		// they hold goes out first, in events shaped like the ones that
		// carried it.
		flush, stopped := g.flushEnded(ev, nil)
		if stopped {
			return flush, true
		}
		return append(flush, raw...), false
	}

	g.recognised++
	texts := make([]string, len(ev.Deltas))
	var settled map[string]bool
	for i, d := range ev.Deltas {
		ch := g.channel(d.Channel)
		ch.kind, ch.path, ch.sealed = d.Kind, d.Path, ch.sealed || d.Sealed
		final := ev.EndsAll || endsChannel(ev.Ends, d.Channel)
		var released string
		var stopped bool
		if d.Kind == extract.KindToolArgs {
			released, stopped = g.takeArgs(ch, d, final)
		} else {
			if g.take(ch, d.Text) || (final && g.leakEnd(ch)) {
				return g.termination(), true
			}
			released, stopped = g.release(ch, final)
		}
		if stopped {
			return g.termination(), true
		}
		ch.template = &streamTemplate{head: head, data: data, tail: tail, deltas: ev.Deltas, index: i}
		texts[i] = released
		if final {
			if settled == nil {
				settled = make(map[string]bool, len(ev.Deltas))
			}
			settled[d.Channel] = true // released in this event already
		}
	}

	var edits []extract.Edit
	g.nameWhole(ev)
	if len(ev.Whole) > 0 {
		var stopped bool
		if edits, stopped = g.judgeSegments(ev.Whole, ev.SealedThinking, true); stopped {
			return g.termination(), true
		}
		edits = append(edits, g.restoreEdits(ev.Whole, ev.SealedThinking)...)
	}
	body, err := extract.RewriteStreamEvent(data, ev, texts, edits)
	if err != nil {
		// A value that was to be masked could not be put back into the
		// event. Sending the event as it came is not an option.
		scanner.RecordDegraded("redact_stream_event_failed")
		g.stopReason = "redact_stream_event"
		return g.termination(), true
	}
	same := len(edits) == 0
	for i := range texts {
		same = same && texts[i] == ev.Deltas[i].Text
	}
	buf := raw
	if !same {
		buf = make([]byte, 0, len(head)+len(body)+len(tail))
		buf = append(buf, head...)
		buf = append(buf, body...)
		buf = append(buf, tail...)
	}
	if len(ev.Ends) == 0 && !ev.EndsAll {
		return buf, false
	}
	// Anything held on the other channels the event closes goes out before
	// it.
	flush, stopped := g.flushEnded(ev, settled)
	if stopped {
		return flush, true
	}
	return append(flush, buf...), false
}

// endsChannel reports whether closing the channels named in ends closes
// name: it is one of them, or part of one ("c0.t1" is part of "c0").
func endsChannel(ends []string, name string) bool {
	for _, e := range ends {
		if name == e || (len(name) > len(e) && name[len(e)] == '.' && name[:len(e)] == e) {
			return true
		}
	}
	return false
}

// flushEnded releases what is held on the channels an event closes, except
// those in settled, in the order of their names.
func (g *streamGuard) flushEnded(ev extract.StreamEvent, settled map[string]bool) ([]byte, bool) {
	names := make([]string, 0, len(g.channels))
	for name := range g.channels {
		if !settled[name] && (ev.EndsAll || endsChannel(ev.Ends, name)) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var out []byte
	for _, name := range names {
		part, stopped := g.flush(name)
		if stopped {
			return part, true
		}
		out = append(out, part...)
	}
	return out, false
}

// finish is called when the provider's stream ends. It sends what is still
// held, for a stream that ended without closing its channels.
func (g *streamGuard) finish() []byte {
	out, _ := g.flushAll()
	return out
}

func (g *streamGuard) flushAll() ([]byte, bool) {
	for base := range g.joined {
		if g.judgeJoined(base) {
			return g.termination(), true
		}
	}
	if g.callsOnly() {
		return g.finishCalls()
	}
	names := make([]string, 0, len(g.channels))
	for name := range g.channels {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []byte
	for _, name := range names {
		part, stopped := g.flush(name)
		if stopped {
			return part, true
		}
		out = append(out, part...)
	}
	return out, false
}

// flush releases everything a channel holds, as one event.
func (g *streamGuard) flush(name string) ([]byte, bool) {
	ch, ok := g.channels[name]
	if !ok {
		return nil, false
	}
	if g.leakEnd(ch) {
		return g.termination(), true
	}
	var released string
	var stopped bool
	switch {
	case ch.kind == extract.KindToolArgs:
		released, stopped = g.completeArgs(ch)
	case ch.pending == "" && !g.holds(ch):
		// Nothing to send, but the channel is over: the schema judges it.
		if g.judge(ch) {
			return g.termination(), true
		}
		return nil, false
	default:
		released, stopped = g.release(ch, true)
	}
	if stopped {
		return g.termination(), true
	}
	if released == "" || ch.template == nil {
		return nil, false
	}
	t := ch.template
	var out []byte
	out = append(out, t.head...)
	out = append(out, extract.StandaloneStreamEvent(t.data, t.deltas, t.index, released)...)
	out = append(out, t.tail...)
	return out, false
}

// takeArgs adds a piece of a tool call's arguments to its channel and
// returns what the event that carried it sends in its place: nothing while
// the arguments are kept back, and the whole of them, scanned, when final
// says this event ends the tool call.
func (g *streamGuard) takeArgs(ch *streamChannel, d extract.StreamDelta, final bool) (released string, stopped bool) {
	ch.plain = d.Plain
	if g.leakCheck(ch, d.Text) || (final && g.leakEnd(ch)) {
		return "", true
	}
	if (!g.scans() && !g.rxHolds(ch, d)) || ch.unread {
		// Not read: the pieces go out as they come, with the vault's
		// values in place of their placeholders. agents.remote_exec reads
		// a copy when the call ends, and the call is not let end if its
		// command is withheld.
		if g.rx != nil && !g.scans() && (!g.copyArgs(ch, d) || (final && g.judgeCopy(ch))) {
			return "", true
		}
		return g.restoreArgs(ch, d.Text, final), false
	}
	limit, failOpen := g.argsMax, g.failOpen
	if !g.scans() && !shellTool(g.toolOf(ch)) {
		// Kept back for agents.remote_exec alone, and the tool is not known
		// to run commands (rxOtherArgsMax).
		limit, failOpen = max(limit, rxOtherArgsMax), true
	}
	if len(ch.args)+len(d.Text) > limit {
		// More than is kept to be scanned as one document. fail_open
		// decides, as it does for an answer too long to hold to its schema:
		// the stream ends, or the arguments go out unread and counted.
		scanner.RecordDegraded("stream_tool_call_too_large")
		if !failOpen {
			g.stopReason = "tool_call_unscanned_too_large"
			return "", true
		}
		released = string(ch.args) + d.Text
		ch.args, ch.unread = nil, true
		return g.restoreArgs(ch, released, final), false
	}
	ch.args = append(ch.args, d.Text...)
	ch.last = d
	if !final {
		return "", false
	}
	return g.completeArgs(ch)
}

// completeArgs scans the arguments a tool-call channel has kept back, now
// that the tool call is over, and returns what goes out: the arguments as
// they were, or with the values the policy redacts masked. stopped means the
// stream must end.
//
// A mask is put inside the string it was found in and the string is encoded
// again where it stood, so a document that was JSON still is. Where that
// cannot be done or shown, the stream ends (redact_tool_call): arguments
// that were to be masked are not sent as they are.
func (g *streamGuard) completeArgs(ch *streamChannel) (released string, stopped bool) {
	if g.judgeCopy(ch) {
		return "", true
	}
	if ch.argsTail != "" {
		// Arguments that were not kept back: what is left of them.
		return g.restoreArgs(ch, "", true), false
	}
	args := string(ch.args)
	ch.args = nil
	if args == "" {
		return "", false
	}
	last := ch.last
	last.Tool = g.toolOf(ch)
	doc, segs := extract.ArgumentSegments(last, args)
	edits, stopped := g.judgeSegments(segs, false, false)
	if stopped {
		return "", true
	}
	if len(edits) == 0 {
		return g.restoreArgs(ch, args, true), false
	}
	masked, err := extract.RewriteArguments(doc, segs, edits)
	if err != nil || (json.Valid([]byte(args)) && !json.Valid([]byte(masked))) {
		scanner.RecordDegraded("redact_stream_tool_call_failed")
		g.stopReason = "redact_tool_call"
		return "", true
	}
	return g.restoreArgs(ch, masked, true), false
}

// maxPlaceholder bounds how long a vault placeholder is: "[TAMGA_", a name
// and a number come to about 40 characters.
const maxPlaceholder = 64

// restoreArgs puts the vault's values in place of their placeholders in a
// piece of a tool call's arguments and returns what can go out. Unless
// final says the arguments are over, a piece that ends in what may be the
// start of a placeholder keeps that end back for the next piece.
//
// The arguments of a function are a JSON document and a placeholder in
// them stands in a string, so the value goes in written as a JSON string's
// content is (a quote as \", a line break as \n); a plain text (a custom
// tool's input, a Gemini string argument) takes the value as it is.
func (g *streamGuard) restoreArgs(ch *streamChannel, text string, final bool) string {
	if g.restore == nil {
		return text
	}
	text, ch.argsTail = ch.argsTail+text, ""
	if !final {
		if open := strings.LastIndexByte(text, '['); open >= 0 {
			tail := text[open:]
			if len(tail) <= maxPlaceholder && !strings.Contains(tail, "]") &&
				(strings.HasPrefix(tail, vaultPlaceholderOpen) || strings.HasPrefix(vaultPlaceholderOpen, tail)) {
				text, ch.argsTail = text[:open], tail
			}
		}
	}
	for placeholder, original := range g.restore {
		if !strings.Contains(text, placeholder) {
			continue
		}
		if !ch.plain {
			original = jsonStringContent(original)
		}
		text = strings.ReplaceAll(text, placeholder, original)
	}
	return text
}

// jsonStringContent returns s as it is written inside a JSON string.
func jsonStringContent(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	out := strings.TrimSuffix(buf.String(), "\n")
	return out[1 : len(out)-1]
}

// restoreEdits returns the edits that put the vault's values in place of
// their placeholders in values an event carries whole: the arguments of a
// Gemini function call, the closing events of the Responses API that repeat
// what the deltas carried. Reasoning the provider signs keeps its
// placeholders, as it does when it streams.
func (g *streamGuard) restoreEdits(segs []extract.Segment, sealedThinking bool) []extract.Edit {
	if g.restore == nil {
		return nil
	}
	var edits []extract.Edit
	for i, s := range segs {
		if sealedThinking && s.Kind == extract.KindThinking {
			continue
		}
		for placeholder, original := range g.restore {
			for from := 0; ; {
				at := strings.Index(s.Text[from:], placeholder)
				if at < 0 {
					break
				}
				at += from
				edits = append(edits, extract.Edit{Seg: i, From: at, To: at + len(placeholder), Replacement: original})
				from = at + len(placeholder)
			}
		}
	}
	return edits
}

// holdCalls holds the tool calls an event opens to the request's taint.
// stopped means the stream must end here: a high-risk tool is called and
// the policy withholds such a call. The event that names the tool is the
// first the client would have of the call, so none of it goes out; what
// the stream sent before it (the model's text, other tool calls) has.
func (g *streamGuard) holdCalls(calls []extract.ToolCall) (stopped bool) {
	if g.heldCalls == nil {
		g.heldCalls = make(map[string]bool)
	}
	found := g.taint.callFindings(calls, g.heldCalls)
	if len(found) == 0 {
		return false
	}
	g.findings = append(g.findings, found...)
	if g.taint.blocks() {
		g.stopReason = "tool_call_provenance"
		return true
	}
	g.warned = true
	return false
}

// endBeforeCall is what goes out when a held call ends the stream: the
// text the model wrote before the call, which is still kept back and is
// scanned as the end of its channel, then the error event. The arguments
// of other tool calls that are kept back are not sent: the answer stops
// where the call begins. If what is let out of the text ends the stream
// for a reason of its own, that is the end.
func (g *streamGuard) endBeforeCall() []byte {
	names := make([]string, 0, len(g.channels))
	for name, ch := range g.channels {
		if ch.kind != extract.KindToolArgs && ch.tool == "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var out []byte
	for _, name := range names {
		part, stopped := g.flush(name)
		if stopped {
			return part
		}
		out = append(out, part...)
	}
	return append(out, g.termination()...)
}

// maxJudgedBytes bounds what judgeSegments remembers of one stream.
const maxJudgedBytes = 4 << 20

// judgeSegments scans values that are complete (a tool call's arguments, a
// value an event carries whole) and returns the edits that mask what the
// policy redacts in them. stopped means the stream must end: a finding the
// policy blocks, one it redacts that has no place or lies in signed
// reasoning, or a scan that failed with fail_open off.
//
// repeats says the values may repeat text the guard has already read piece
// by piece (the closing events of the Responses API): what was recorded for
// that text is not recorded a second time. It is acted on every time.
func (g *streamGuard) judgeSegments(segs []extract.Segment, sealedThinking, repeats bool) (edits []extract.Edit, stopped bool) {
	if g.leak != nil {
		for _, s := range segs {
			r := g.leak.scanner()
			if g.leakFound(append(r.feed(s.Text), r.end()...)) {
				return nil, true
			}
		}
	}
	if g.canary != "" {
		for _, s := range segs {
			if !strings.Contains(s.Text, g.canary) {
				continue
			}
			if !g.leaked {
				g.leaked = true
				g.findings = append(g.findings, canaryLeakFinding())
			}
			if g.canaryBlocks {
				g.stopReason = "system_prompt_leak"
				return nil, true
			}
		}
	}
	if g.rx != nil && g.judgeRemoteExec(segs) {
		return nil, true
	}
	if !g.scans() || len(segs) == 0 {
		return nil, false
	}

	// What was found in the same value before is not looked for again.
	type judged struct {
		f    scanner.Finding
		seen bool // remembered: recorded when it was first found
	}
	var found []judged
	var fresh []extract.Segment
	var freshAt []int
	for i, s := range segs {
		if s.Text == "" {
			continue
		}
		if known, ok := g.judged[s.Kind+"\x00"+s.Tool+"\x00"+s.Text]; ok {
			for _, f := range known {
				f.Seg, f.Role, f.Path = i, string(s.Role), s.Path
				found = append(found, judged{f, true})
			}
			continue
		}
		fresh = append(fresh, s)
		freshAt = append(freshAt, i)
	}
	var scanErr error
	if len(fresh) > 0 {
		got, err := g.scanSegments(fresh)
		if err != nil && !g.failOpen {
			g.stopReason = "scanner_unavailable"
			return nil, true
		}
		scanErr = err
		per := make([][]scanner.Finding, len(fresh))
		for _, f := range got {
			if f.Seg < 0 || f.Seg >= len(fresh) {
				continue
			}
			per[f.Seg] = append(per[f.Seg], f)
			f.Seg = freshAt[f.Seg]
			found = append(found, judged{f, false})
		}
		if err == nil {
			for k, s := range fresh {
				if g.judgedBytes+len(s.Text) > maxJudgedBytes {
					break
				}
				if g.judged == nil {
					g.judged = make(map[string][]scanner.Finding)
				}
				g.judged[s.Kind+"\x00"+s.Tool+"\x00"+s.Text] = per[k]
				g.judgedBytes += len(s.Text)
			}
		}
	}

	record := func(j judged) {
		if j.seen {
			return
		}
		if repeats && segs[j.f.Seg].Kind == extract.KindText {
			// The text of the answer was read as it streamed.
			for _, have := range g.findings {
				if have.Type == j.f.Type && have.Category == j.f.Category && have.Match == j.f.Match {
					return
				}
			}
		}
		g.findings = append(g.findings, j.f)
	}
	for _, j := range found {
		f := j.f
		switch {
		case g.blocks != nil && g.blocks(f):
			record(j)
			g.stopReason = "content_blocked_by_policy"
			return nil, true
		case g.redacts != nil && g.redacts(f):
			record(j)
			switch {
			case scanErr != nil:
				g.stopReason = "redaction_incomplete"
				scanner.RecordDegraded("redact_stream_incomplete_" + scanner.IncompleteReason(scanErr))
				return nil, true
			case !f.Placed() || !scanner.MaskableType(f.Type) || f.EndPos > len(segs[f.Seg].Text):
				g.stopReason = "redact_unplaced"
				return nil, true
			case sealedThinking && segs[f.Seg].Kind == extract.KindThinking:
				scanner.RecordDegraded("redact_stream_signed_thinking")
				g.stopReason = "redact_signed_thinking"
				return nil, true
			}
			edits = append(edits, extract.Edit{Seg: f.Seg, From: f.StartPos, To: f.EndPos, Replacement: scanner.MaskMarker(f)})
			if !j.seen {
				g.redacted++
			}
		}
	}
	return edits, false
}

// scanSegments runs the output scanners over segments.
func (g *streamGuard) scanSegments(segs []extract.Segment) ([]scanner.Finding, error) {
	if g.scanSegs != nil {
		return g.scanSegs(segs)
	}
	var all []scanner.Finding
	var firstErr error
	for i, s := range segs {
		found, err := g.scan([]byte(s.Text))
		if err != nil && firstErr == nil {
			firstErr = err
		}
		for _, f := range found {
			if s.Literal != "" && !scanner.MaskableType(f.Type) {
				// A number or a key of the arguments is read for values
				// only, as ScanSegments reads it.
				continue
			}
			f.Seg, f.Role, f.Path = i, string(s.Role), s.Path
			all = append(all, f)
		}
	}
	return all, firstErr
}

// scanText scans a window of a text channel: the answer's text as it always
// was, reasoning as what it is.
func (g *streamGuard) scanText(ch *streamChannel, window string) ([]scanner.Finding, error) {
	if g.scanSegs == nil || (ch.answer() && g.scan != nil) {
		return g.scan([]byte(window))
	}
	path := ch.path
	if path == "" {
		path = "stream"
	}
	kind := ch.kind
	if kind == "" {
		kind = extract.KindText
	}
	return g.scanSegs([]extract.Segment{{Role: extract.RoleAssistant, Kind: kind, Path: path, Text: window}})
}

// release scans what a channel holds and returns the text that can go out.
// final releases everything. stopped means the stream must end.
func (g *streamGuard) release(ch *streamChannel, final bool) (released string, stopped bool) {
	if g.holds(ch) {
		if !final {
			return "", false
		}
		ch.pending, ch.unheld = string(ch.doc), true
	}
	if final && g.judge(ch) {
		return "", true
	}
	window := ch.context + ch.pending
	ctxLen := len(ch.context)

	if g.canary != "" && strings.Contains(window, g.canary) {
		if !g.leaked {
			g.leaked = true
			g.findings = append(g.findings, canaryLeakFinding())
		}
		if g.canaryBlocks {
			g.stopReason = "system_prompt_leak"
			return "", true
		}
	}

	// holdFrom is where, in the window, text must be kept back because a
	// match reaching the end of it may still be growing.
	holdFrom := len(window)
	// open is where the run of characters at the end of the window starts,
	// when that run is short enough to be held whole (see defaultTokenHold).
	// A finding that reaches into it is not settled: more of the run may
	// make it longer ("…@mail.example" before ".com" has come), or make it
	// something else.
	open := len(window)
	if !final {
		if t := g.openRun(ch.pending); t >= 0 {
			open = ctxLen + t
		}
	}
	growing := func(f scanner.Finding) bool {
		return !final && (f.EndPos > open || f.EndPos == len(window))
	}
	type mask struct {
		from, to int
		with     string
	}
	var masks []mask

	if g.scans() && ch.pending != "" {
		found, err := g.scanText(ch, window)
		if err != nil && !g.failOpen {
			g.stopReason = "scanner_unavailable"
			return "", true
		}
		for _, f := range found {
			placed := f.EndPos > f.StartPos && f.EndPos <= len(window)
			if placed && f.EndPos <= ctxLen {
				continue // lies in text that already went out and was judged then
			}
			switch {
			case g.blocks != nil && g.blocks(f):
				if placed && growing(f) {
					// It reaches the end of what has arrived, so it may
					// be the start of something else: eleven digits of a
					// longer number, a host name that goes on. It is
					// kept back, and judged when more text has come.
					if f.StartPos < holdFrom {
						holdFrom = f.StartPos
					}
					continue
				}
				g.findings = append(g.findings, f)
				g.stopReason = "content_blocked_by_policy"
				return "", true
			case g.redacts != nil && g.redacts(f):
				if err != nil {
					// fail_open lets text through that the scanner could not
					// look at. It does not let text through that was to be
					// masked and was searched only in part: the stream ends.
					g.findings = append(g.findings, f)
					g.stopReason = "redaction_incomplete"
					scanner.RecordDegraded("redact_stream_incomplete_" + scanner.IncompleteReason(err))
					return "", true
				}
				if !placed || !scanner.MaskableType(f.Type) {
					// Found only in a transformed view of the text, or a
					// verdict on the text and not a span in it: there is
					// nowhere to put the mask, and sending it is not an option.
					g.findings = append(g.findings, f)
					g.stopReason = "redact_unplaced"
					return "", true
				}
				if growing(f) {
					if f.StartPos < holdFrom {
						holdFrom = f.StartPos
					}
					continue
				}
				if ch.sealed {
					// The provider signs this reasoning and the client
					// sends it back as it came. A mask would make the next
					// request fail on the signature, and sending the value
					// is what the policy forbids: the stream ends.
					g.findings = append(g.findings, f)
					scanner.RecordDegraded("redact_stream_signed_thinking")
					g.stopReason = "redact_signed_thinking"
					return "", true
				}
				from := f.StartPos
				if from < ctxLen {
					from = ctxLen
				}
				masks = append(masks, mask{from: from, to: f.EndPos, with: scanner.MaskMarker(f)})
				g.findings = append(g.findings, f)
			}
		}
	}

	// Masks that overlap are one stretch of text and become one mask, the
	// leftmost one's: applying one and dropping the other left the part
	// only the dropped one covered in the text that went out.
	sort.Slice(masks, func(i, j int) bool {
		if masks[i].from != masks[j].from {
			return masks[i].from < masks[j].from
		}
		return masks[i].to > masks[j].to
	})
	merged := masks[:0]
	for _, m := range masks {
		if n := len(merged); n > 0 && m.from < merged[n-1].to {
			if m.to > merged[n-1].to {
				merged[n-1].to = m.to
			}
			continue
		}
		merged = append(merged, m)
	}
	// A mask that reaches into the held part waits for the next round, and
	// so does the text it starts in: the hold moves back to where it begins.
	for i := len(merged) - 1; i >= 0; i-- {
		if merged[i].to > holdFrom && merged[i].from < holdFrom {
			holdFrom = merged[i].from
		}
	}
	// Masks go in from the right so earlier positions stay valid.
	for i := len(merged) - 1; i >= 0; i-- {
		m := merged[i]
		if m.to > holdFrom {
			continue // in the held part
		}
		with := m.with
		if g.sameLength {
			with = extract.FitMask(with, m.to-m.from)
		}
		window = window[:m.from] + with + window[m.to:]
		holdFrom += len(with) - (m.to - m.from)
		g.redacted++
	}
	pending := window[ctxLen:]

	cut := len(pending)
	if !final {
		cut = len(pending) - g.holdback
		if h := holdFrom - ctxLen; h < cut {
			cut = h
		}
		if cut < 0 {
			cut = 0
		}
		// A vault placeholder that has started and not closed stays whole.
		// The held text after the cut is enough to tell a placeholder from
		// any other bracket.
		if g.restore != nil {
			if open := strings.LastIndexByte(pending[:cut], '['); open >= 0 &&
				!strings.Contains(pending[open:cut], "]") && strings.HasPrefix(pending[open:], vaultPlaceholderOpen) {
				cut = open
			}
		}
		// A run of characters that has not ended stays whole (see
		// defaultTokenHold), as long as holding it cannot by itself fill
		// the buffer.
		if t := g.openRun(pending); t >= 0 && t < cut {
			cut = t
		}
		for cut > 0 && cut < len(pending) && !utf8.RuneStart(pending[cut]) {
			cut--
		}
	}

	released = pending[:cut]
	ch.pending = pending[cut:]
	ch.context = tailString(ch.context+released, streamContext)
	if len(ch.pending) > g.maxHeld {
		g.stopReason = "holdback_overflow"
		return "", true
	}
	if ch.sealed {
		// Signed reasoning goes back to the provider as it came. A
		// placeholder in it stays one.
		return released, false
	}
	for placeholder, original := range g.restore {
		if strings.Contains(released, placeholder) {
			released = strings.ReplaceAll(released, placeholder, original)
		}
	}
	return released, false
}

// openRunStart returns where the run of characters at the end of text
// starts: the position after the last break in it. It returns -1 when that
// run is longer than limit, and len(text) when the text ends in a break.
func openRunStart(text string, limit int) int {
	for i := len(text); i > 0; {
		r, size := utf8.DecodeLastRuneInString(text[:i])
		if runBreak(r) {
			return i
		}
		i -= size
		if len(text)-i > limit {
			return -1
		}
	}
	return 0
}

// openRun is openRunStart under the guard's limit.
func (g *streamGuard) openRun(text string) int {
	limit := g.tokenHold
	if limit > g.maxHeld {
		limit = g.maxHeld
	}
	return openRunStart(text, limit)
}

// runBreak reports whether a character ends a run: white space, or a
// character of a script that is written without spaces between words
// (Chinese, Japanese, Korean, Thai, Lao, Burmese, Khmer). Without the
// second part a paragraph in such a script would be one run, and held.
func runBreak(r rune) bool {
	switch {
	case r == ' ' || r == 0x0A || r == 0x09 || r == 0x0D:
		return true
	case r >= 0x2E80:
		return true
	case r >= 0x0E00 && r <= 0x109F, r >= 0x1780 && r <= 0x17FF:
		return true
	}
	return false
}

// take adds a piece of text to a channel. stopped means the stream must end.
func (g *streamGuard) take(ch *streamChannel, text string) (stopped bool) {
	if g.leakCheck(ch, text) {
		return true
	}
	if g.schema == nil || !ch.answer() {
		ch.pending += text
		return false
	}
	holding := g.schemaHold && !ch.unheld
	if !ch.docOver && len(ch.doc)+len(text) <= g.schemaMax {
		ch.doc = append(ch.doc, text...)
		if !holding {
			ch.pending += text
		}
		return false
	}
	if !ch.docOver {
		// More text than is kept to be judged. Where a mismatch only gets
		// recorded the stream goes on, unjudged and counted as such. Where
		// it withholds the answer, fail_open decides, as it does for text
		// the scanners could not look at.
		ch.docOver = true
		scanner.RecordDegraded("schema_stream_too_large")
		if holding {
			if !g.failOpen {
				g.stopReason = "schema_unjudged_too_large"
				return true
			}
			ch.pending, ch.unheld = string(ch.doc), true
		}
		ch.doc = nil
	}
	ch.pending += text
	return false
}

// leakCheck reads a piece of a channel's text for output_rules.prompt_leak
// as it arrives, before any of it is released: a canary is no longer than
// what the stream holds back. stopped means the stream must end.
func (g *streamGuard) leakCheck(ch *streamChannel, text string) (stopped bool) {
	if g.leak == nil || text == "" {
		return false
	}
	if ch.leak == nil {
		ch.leak = g.leak.scanner()
	}
	return g.leakFound(ch.leak.feed(text))
}

// leakEnd reads the last word of a channel that is over.
func (g *streamGuard) leakEnd(ch *streamChannel) (stopped bool) {
	if ch.leak == nil || ch.leakDone {
		return false
	}
	ch.leakDone = true
	return g.leakFound(ch.leak.end())
}

// leakFound records leak findings, once per category, and reports whether
// one of them ends the stream.
func (g *streamGuard) leakFound(found []scanner.Finding) (stopped bool) {
	for _, f := range found {
		if !g.leakSeen[f.Category] {
			if g.leakSeen == nil {
				g.leakSeen = map[string]bool{}
			}
			g.leakSeen[f.Category] = true
			g.findings = append(g.findings, f)
		}
		if g.leakBlocks != nil && g.leakBlocks(f.Category) {
			g.stopReason = "system_prompt_leak"
			stopped = true
		}
	}
	return stopped
}

// holds reports whether the channel's text is being kept back for the
// schema.
func (g *streamGuard) holds(ch *streamChannel) bool {
	return g.schema != nil && g.schemaHold && !ch.unheld && ch.answer()
}

// judge puts the whole text of a channel that has ended to the schema,
// once. stopped means the stream must end: the text was not accepted and
// the policy withholds such an answer, or it could not be judged and
// fail_open is off.
func (g *streamGuard) judge(ch *streamChannel) (stopped bool) {
	if g.schema == nil || ch.judged || !ch.answer() {
		return false
	}
	ch.judged = true
	if ch.docOver || strings.TrimSpace(string(ch.doc)) == "" {
		return false
	}
	f, bad, err := g.schema(string(ch.doc))
	ch.doc = nil
	if err != nil {
		scanner.RecordDegraded("schema_stream_unjudged")
		if !g.failOpen {
			g.stopReason = "scanner_unavailable"
			return true
		}
		return false
	}
	if !bad {
		return false
	}
	g.findings = append(g.findings, f)
	if g.blocks != nil && g.blocks(f) {
		g.stopReason = "schema_mismatch"
		return true
	}
	return false
}

// scanStreamText scans a piece of streamed model text the way a response
// body is scanned: as one assistant segment, so that the same value seen in
// several transformed views is reported once and with a position.
func scanStreamText(ctx context.Context, reg, outputOnly *scanner.Registry, text []byte, cfg scanner.PipelineConfig) ([]scanner.Finding, error) {
	segs := []extract.Segment{{Role: extract.RoleAssistant, Kind: "text", Path: "stream", Text: string(text)}}
	return scanStreamSegments(ctx, reg, outputOnly, segs, cfg)
}

// scanStreamSegments scans segments of a streamed answer with the scanners
// a buffered answer is scanned with: the request's and the ones that read
// answers only (links, source code).
func scanStreamSegments(ctx context.Context, reg, outputOnly *scanner.Registry, segs []extract.Segment, cfg scanner.PipelineConfig) ([]scanner.Finding, error) {
	found, err := reg.ScanSegments(ctx, segs, cfg)
	if outputOnly != nil {
		extra, extraErr := outputOnly.ScanSegments(ctx, segs, cfg)
		found = append(found, extra...)
		if err == nil {
			err = extraErr
		}
	}
	return found, err
}

// streamSegmentScanner is scanStreamSegments bound to a request, for
// streamGuard.scanSegs.
func streamSegmentScanner(ctx context.Context, reg, outputOnly *scanner.Registry, cfg scanner.PipelineConfig) func([]extract.Segment) ([]scanner.Finding, error) {
	return func(segs []extract.Segment) ([]scanner.Finding, error) {
		return scanStreamSegments(ctx, reg, outputOnly, segs, cfg)
	}
}

// tailString returns at most n trailing bytes of s, starting on a rune.
func tailString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	start := len(s) - n
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func (g *streamGuard) termination() []byte {
	return buildSSEErrorEvent(g.stopReason)
}

// attachStreamGuard puts the guard between the provider's stream and the
// client. done is called once, when the stream is over.
func attachStreamGuard(resp *http.Response, g *streamGuard, done func(*streamGuard)) {
	orig := resp.Body
	pr, pw := io.Pipe()
	resp.Body = pr
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")

	go func() {
		defer func() { _ = orig.Close() }()
		defer func() {
			if done != nil {
				done(g)
			}
		}()
		r := bufio.NewReaderSize(orig, 64<<10)
		var event []byte
		for {
			line, err := r.ReadBytes('\n')
			event = append(event, line...)
			blank := len(line) > 0 && len(bytes.TrimRight(line, "\r\n")) == 0
			if blank || (err != nil && len(event) > 0) {
				out, stop := g.event(event)
				// A fresh buffer each time: the guard keeps the last text
				// event of a channel as the template for what it flushes.
				event = nil
				if len(out) > 0 {
					if _, werr := pw.Write(out); werr != nil {
						return
					}
				}
				if stop {
					_ = pw.Close()
					return
				}
			}
			if err != nil {
				if tail := g.finish(); len(tail) > 0 {
					_, _ = pw.Write(tail)
				}
				if err == io.EOF {
					_ = pw.Close()
				} else {
					_ = pw.CloseWithError(err)
				}
				return
			}
		}
	}()
}
