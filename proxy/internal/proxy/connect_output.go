package proxy

import (
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
)

// A Connect stream answers Cursor's agent (agent.v1.AgentService/RunSSE):
// envelopes of protobuf messages, some of them compressed, under a
// text/event-stream content type that the bytes are not. The stream guard
// reads server-sent events, so this file reads the envelopes and hands
// their text to the same guard, with the same scanners and the same
// verdicts.
//
//   - The model's text comes in pieces, one message each
//     (extract.CursorDelta: the answer and the reasoning). The pieces are
//     put together per channel and released through the guard's hold-back,
//     so a value cut across two messages is found. A message goes out as it
//     came once all of its text has been released; until then it, and every
//     message after it, is kept back, so the order of the stream is the
//     upstream's. A mask is as long as what it covers (extract.FitMask) and
//     is written into the messages the text came in.
//   - Every other message is read whole: each text field of it (the walker
//     of the request side, extract.ExtractProto) is scanned the way a value
//     an event carries whole is (judgeSegments), and masked in place.
//     Before such a message goes out, the text held on every channel is
//     released: a message that is not a piece of text ends the pieces
//     before it.
//   - A finding the policy blocks ends the stream with a Connect
//     end-of-stream error (permission_denied). Nothing from the message
//     that held it, or after it, reaches the client.
//
// Tool calls are not read as tool calls. Cursor names a tool by the number
// of a protobuf field and not by a name, and without Cursor's schema that
// number cannot be turned into the names output_rules.tool_destinations and
// agents.provenance hold calls to. Their text is scanned like any other.
// Where a policy needs a call's tool (tool_destinations, and the provenance
// hold of an answer to a tainted request), the stream is refused before
// any of it goes out (connectGuard.failSafe).

const (
	// maxConnectMessage bounds one message, compressed and decompressed.
	maxConnectMessage = 4 << 20
	// maxConnectQueued bounds the messages kept back behind text that has
	// not been released.
	maxConnectQueued = 4 << 20
)

// connectItem is a message kept back.
type connectItem struct {
	env extract.ConnectEnvelope
	msg []byte // decompressed
	// channel is the channel of a piece of text, "" for a message without
	// text; msg[start:end] is the text.
	channel    string
	start, end int
}

type connectGuard struct {
	g *streamGuard
	// encoding is the stream's Connect-Content-Encoding.
	encoding string
	// refuse is the reason the stream is refused for before any of it goes
	// out; see failSafe.
	refuse string

	queue  []connectItem
	queued int
	// out holds, per channel, text the guard has released and that has not
	// been put back into its messages yet.
	out map[string]string
	// open is the channel that holds text.
	open string

	// What was read, for tests and the record.
	envelopes, messages, deltas, wholes int
}

func newConnectGuard(g *streamGuard, encoding string) *connectGuard {
	g.sameLength = true
	// A vault placeholder put back would change the length of the text,
	// and the messages carry it at its own length.
	g.restore = nil
	return &connectGuard{g: g, encoding: strings.ToLower(strings.TrimSpace(encoding)), out: make(map[string]string)}
}

// isConnectStream reports whether a response is a stream of Connect
// envelopes: its content type says so, or the request was a Connect
// streaming call and the answer claims to be an event stream (Cursor's
// RunSSE).
func isConnectStream(reqCT, respCT string) bool {
	if containsCI(respCT, "application/connect+proto") {
		return true
	}
	return containsCI(reqCT, "application/connect+proto") && containsCI(respCT, "text/event-stream")
}

// failSafe refuses the stream where the policy holds tool calls to their
// tool and the calls in it cannot be named.
//
//   - output_rules.tool_destinations: a call cannot be matched to an entry.
//     The stream is refused (tool_destinations_unchecked).
//   - agents.provenance, for an answer to a tainted request: a call cannot
//     be told high-risk or not, so each is taken to be. With action BLOCK
//     the stream is refused (tool_call_provenance); with WARN it goes on
//     and the finding is recorded.
func (c *connectGuard) failSafe(pol *policy.Policy, taint *provenanceTaint, scans bool) {
	if scans && pol.ToolDestinationRules() != nil {
		scanner.RecordDegraded("connect_tool_destinations_unchecked")
		c.refuse = "tool_destinations_unchecked"
		return
	}
	if taint == nil {
		return
	}
	f := taint.finding(extract.ToolCall{})
	f.Metadata["tool"] = "unnamed"
	c.g.findings = append(c.g.findings, f)
	if taint.blocks() {
		c.refuse = "tool_call_provenance"
		return
	}
	c.g.warned = true
}

// end is the end-of-stream message the client gets in place of the rest of
// a stream that was ended.
func (c *connectGuard) end() []byte {
	reason := c.g.stopReason
	if reason == "" {
		reason = "content_blocked_by_policy"
	}
	return extract.ConnectEndStreamError("permission_denied", "Response blocked by Tamga security policy ("+reason+")")
}

// stop ends the stream for reason, after out.
func (c *connectGuard) stop(out []byte, reason string) ([]byte, bool) {
	if c.g.stopReason == "" {
		c.g.stopReason = reason
	}
	return append(out, c.end()...), true
}

// decode returns the message of an envelope, decompressed.
func (c *connectGuard) decode(env extract.ConnectEnvelope) ([]byte, error) {
	if env.Flags&extract.ConnectFlagCompressed == 0 {
		return env.Message(), nil
	}
	if c.encoding == "" || c.encoding == "identity" {
		return nil, errInvalidContentEncoding
	}
	return decodeLayer(c.encoding, env.Message(), maxConnectMessage)
}

// message handles one envelope and returns what goes out for it. stop means
// the stream ends here; out then ends in the end-of-stream error.
func (c *connectGuard) message(env extract.ConnectEnvelope) (out []byte, stop bool) {
	c.envelopes++
	if env.Flags&extract.ConnectFlagEndStream != 0 {
		// The upstream's own end, with or without an error: what is held
		// goes out before it, and it goes as it came.
		if out, stop = c.closeChannels(); stop {
			return out, true
		}
		return append(out, env.Raw...), false
	}
	msg, err := c.decode(env)
	if err != nil {
		return c.unread(env, "connect_message_unreadable")
	}
	if channel, start, end, ok := extract.CursorDelta(msg); ok {
		return c.delta(env, msg, channel, start, end)
	}
	res, ok := extract.ExtractProto(msg, "application/proto")
	if !ok {
		return c.unread(env, "connect_message_unreadable")
	}
	c.messages++
	c.g.recognised++
	if len(res.Segments) == 0 {
		// Numbers only (token counts, timings): it keeps its place behind
		// text that is held.
		return c.enqueue(connectItem{env: env, msg: msg})
	}
	c.wholes++
	if out, stop = c.closeChannels(); stop {
		return out, true
	}
	segs := make([]extract.Segment, len(res.Segments))
	for i, s := range res.Segments {
		s.Role = extract.RoleAssistant
		segs[i] = s
	}
	edits, stopped := c.g.judgeSegments(segs, false, true)
	if stopped {
		return c.stop(out, "content_blocked_by_policy")
	}
	if len(edits) == 0 {
		return append(out, env.Raw...), false
	}
	masked, err := extract.RewriteProto(msg, res.Segments, edits)
	if err != nil {
		scanner.RecordDegraded("redact_stream_event_failed")
		return c.stop(out, "redact_stream_event")
	}
	return append(out, extract.ConnectEnvelopeOf(env.Flags&^extract.ConnectFlagCompressed, masked)...), false
}

// delta handles a piece of the model's text.
func (c *connectGuard) delta(env extract.ConnectEnvelope, msg []byte, channel string, start, end int) (out []byte, stop bool) {
	c.messages++
	c.deltas++
	c.g.recognised++
	if c.open != "" && c.open != channel {
		// The other channel's text is over: the reasoning ends where the
		// answer starts.
		if out, stop = c.closeChannels(); stop {
			return out, true
		}
	}
	c.open = channel
	ch := c.g.channel(channel)
	ch.kind = extract.KindText
	if channel == extract.CursorThinkingDelta {
		ch.kind = extract.KindThinking
	}
	if c.g.take(ch, string(msg[start:end])) {
		return c.stop(out, "content_blocked_by_policy")
	}
	more, stop := c.enqueue(connectItem{env: env, msg: msg, channel: channel, start: start, end: end})
	out = append(out, more...)
	if stop {
		return out, true
	}
	released, stopped := c.g.release(ch, false)
	if stopped {
		return c.stop(out, "content_blocked_by_policy")
	}
	c.out[channel] += released
	more, stop = c.drain()
	return append(out, more...), stop
}

// unread handles a message that cannot be read: one compressed with an
// encoding the guard does not know or that does not decompress, or bytes
// that are not a protobuf message. fail_open lets it through unread, after
// the text held before it; otherwise the stream ends.
func (c *connectGuard) unread(env extract.ConnectEnvelope, reason string) ([]byte, bool) {
	scanner.RecordDegraded("connect_message_unread")
	if !c.g.failOpen {
		return c.stop(nil, reason)
	}
	out, stop := c.closeChannels()
	if stop {
		return out, true
	}
	return append(out, env.Raw...), false
}

// enqueue keeps a message back behind the ones that are, and sends what
// can go.
func (c *connectGuard) enqueue(it connectItem) ([]byte, bool) {
	if c.queued+len(it.env.Raw) > maxConnectQueued {
		return c.stop(nil, "holdback_overflow")
	}
	c.queue = append(c.queue, it)
	c.queued += len(it.env.Raw)
	return c.drain()
}

// drain sends the messages at the head of the queue whose text has been
// released: as they came, or with the masks of the released text written
// over their text at its own length.
func (c *connectGuard) drain() ([]byte, bool) {
	var out []byte
	for len(c.queue) > 0 {
		it := c.queue[0]
		if it.channel != "" {
			n := it.end - it.start
			have := c.out[it.channel]
			if len(have) < n {
				break
			}
			text := have[:n]
			c.out[it.channel] = have[n:]
			if text != string(it.msg[it.start:it.end]) {
				if len(text) != n {
					return c.stop(out, "redact_stream_event")
				}
				msg := append([]byte(nil), it.msg...)
				copy(msg[it.start:it.end], text)
				out = append(out, extract.ConnectEnvelopeOf(it.env.Flags&^extract.ConnectFlagCompressed, msg)...)
			} else {
				out = append(out, it.env.Raw...)
			}
		} else {
			out = append(out, it.env.Raw...)
		}
		c.queued -= len(it.env.Raw)
		c.queue[0] = connectItem{}
		c.queue = c.queue[1:]
	}
	return out, false
}

// closeChannels releases all the text the channels hold, as the end of each,
// and sends every message kept back.
func (c *connectGuard) closeChannels() ([]byte, bool) {
	names := make([]string, 0, len(c.g.channels))
	for name := range c.g.channels {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ch := c.g.channels[name]
		if c.g.leakEnd(ch) {
			return c.stop(nil, "system_prompt_leak")
		}
		if ch.pending != "" {
			released, stopped := c.g.release(ch, true)
			if stopped {
				return c.stop(nil, "content_blocked_by_policy")
			}
			c.out[name] += released
		}
		// The next piece of text on this channel starts a new one.
		delete(c.g.channels, name)
	}
	c.open = ""
	out, stop := c.drain()
	if stop {
		return out, true
	}
	if len(c.queue) > 0 {
		// Text was released that does not fit back into its messages.
		scanner.RecordDegraded("redact_stream_event_failed")
		return c.stop(out, "redact_stream_event")
	}
	for name, rest := range c.out {
		if rest != "" {
			scanner.RecordDegraded("redact_stream_event_failed")
			return c.stop(out, "redact_stream_event")
		}
		delete(c.out, name)
	}
	return out, false
}

// attachConnectGuard puts the guard between the provider's Connect stream
// and the client. done is called once, when the stream is over.
func attachConnectGuard(resp *http.Response, c *connectGuard, done func(*streamGuard)) {
	orig := resp.Body
	pr, pw := io.Pipe()
	resp.Body = pr
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")

	go func() {
		defer func() { _ = orig.Close() }()
		defer func() {
			if done != nil {
				done(c.g)
			}
		}()
		write := func(b []byte) bool {
			if len(b) == 0 {
				return true
			}
			_, err := pw.Write(b)
			return err == nil
		}
		if c.refuse != "" {
			c.g.stopReason = c.refuse
			_ = write(c.end())
			_ = pw.Close()
			return
		}
		rd := &extract.ConnectReader{Max: maxConnectMessage}
		buf := make([]byte, 32<<10)
		for {
			n, err := orig.Read(buf)
			if n > 0 {
				rd.Feed(buf[:n])
				for {
					env, ok, rerr := rd.Next()
					if rerr != nil {
						c.tooLarge(rd, orig, pw)
						return
					}
					if !ok {
						break
					}
					out, stop := c.message(env)
					if !write(out) {
						return
					}
					if stop {
						_ = pw.Close()
						return
					}
				}
			}
			if err != nil {
				out, stop := c.closeChannels()
				if !stop && len(rd.Pending()) > 0 {
					// The stream ended inside an envelope.
					scanner.RecordDegraded("connect_message_unread")
					if c.g.failOpen {
						out = append(out, rd.Pending()...)
					} else {
						out, stop = c.stop(out, "connect_stream_truncated")
					}
				}
				_ = write(out)
				if stop || err == io.EOF {
					_ = pw.Close()
				} else {
					_ = pw.CloseWithError(err)
				}
				return
			}
		}
	}()
}

// tooLarge handles a message longer than the guard reads: fail_open sends
// the rest of the stream unread, after the text held before it; otherwise
// the stream ends.
func (c *connectGuard) tooLarge(rd *extract.ConnectReader, orig io.Reader, pw *io.PipeWriter) {
	scanner.RecordDegraded("connect_message_too_large")
	if !c.g.failOpen {
		out, _ := c.stop(nil, "connect_message_too_large")
		_, _ = pw.Write(out)
		_ = pw.Close()
		return
	}
	out, stop := c.closeChannels()
	if len(out) > 0 {
		if _, err := pw.Write(out); err != nil {
			return
		}
	}
	if stop {
		_ = pw.Close()
		return
	}
	if _, err := pw.Write(rd.Pending()); err != nil {
		return
	}
	_, err := io.Copy(pw, orig)
	_ = pw.CloseWithError(err)
}
