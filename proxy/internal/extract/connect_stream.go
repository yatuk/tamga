package extract

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// A Connect stream (connectrpc.com) is a sequence of envelopes: one byte of
// flags, four bytes of length (big endian) and the message. Flag 0x01 says
// the message is compressed with the stream's Connect-Content-Encoding;
// flag 0x02 marks the end-of-stream message, which is JSON and may carry an
// error. Cursor's agent backend answers RunSSE in such a stream, under a
// text/event-stream content type.

const (
	// ConnectFlagCompressed marks a message compressed with the stream's
	// Connect-Content-Encoding.
	ConnectFlagCompressed = 0x01
	// ConnectFlagEndStream marks the end-of-stream message.
	ConnectFlagEndStream = 0x02

	connectHeader = 5
)

// ErrConnectTooLarge is the error of an envelope whose message is longer
// than the reader takes.
var ErrConnectTooLarge = errors.New("extract: a Connect message is larger than the limit")

// ConnectEnvelope is one envelope of a Connect stream.
type ConnectEnvelope struct {
	Flags byte
	// Raw is the envelope as it came, header and message.
	Raw []byte
}

// Message returns the message of the envelope, as it came (compressed when
// Flags says so).
func (e ConnectEnvelope) Message() []byte { return e.Raw[connectHeader:] }

// ConnectReader cuts the envelopes of a Connect stream out of bytes that
// arrive in pieces: an envelope may be split across reads, and one read may
// hold several. It keeps at most one envelope's worth of bytes.
type ConnectReader struct {
	// Max is the most bytes one message may have, as it is sent.
	Max int
	buf []byte
}

// Feed adds bytes read from the stream.
func (r *ConnectReader) Feed(p []byte) { r.buf = append(r.buf, p...) }

// Next returns the next whole envelope. ok is false when more bytes are
// needed. err is ErrConnectTooLarge for a message longer than Max; the
// reader cannot go on after it.
func (r *ConnectReader) Next() (env ConnectEnvelope, ok bool, err error) {
	if len(r.buf) < connectHeader {
		return ConnectEnvelope{}, false, nil
	}
	n := binary.BigEndian.Uint32(r.buf[1:connectHeader])
	if uint64(n) > uint64(r.Max) {
		return ConnectEnvelope{}, false, ErrConnectTooLarge
	}
	end := connectHeader + int(n)
	if len(r.buf) < end {
		return ConnectEnvelope{}, false, nil
	}
	raw := append([]byte(nil), r.buf[:end]...)
	r.buf = append(r.buf[:0], r.buf[end:]...)
	return ConnectEnvelope{Flags: raw[0], Raw: raw}, true, nil
}

// Pending returns the bytes of an envelope that has not come whole.
func (r *ConnectReader) Pending() []byte { return r.buf }

// ConnectEnvelopeOf builds an envelope around a message.
func ConnectEnvelopeOf(flags byte, msg []byte) []byte {
	out := make([]byte, connectHeader, connectHeader+len(msg))
	out[0] = flags
	binary.BigEndian.PutUint32(out[1:connectHeader], uint32(len(msg)))
	return append(out, msg...)
}

// ConnectEndStreamError builds the end-of-stream envelope of a stream that
// ends in an error: {"error":{"code":…,"message":…}}.
func ConnectEndStreamError(code, message string) []byte {
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"code": code, "message": message}})
	return ConnectEnvelopeOf(ConnectFlagEndStream, body)
}

// Channels of Cursor's agent stream that carry text in pieces.
const (
	// CursorAnswerDelta is the channel of the answer's text.
	CursorAnswerDelta = "1.1"
	// CursorThinkingDelta is the channel of the reasoning.
	CursorThinkingDelta = "1.4"
)

// CursorDelta reports whether a message of Cursor's agent stream
// (agent.v1.AgentService/RunSSE) is a piece of the model's text, and where
// that text is in the message. The rule, read off the wire:
//
//   - the message has exactly one length-delimited field, field 1 (the
//     interaction update), and otherwise numbers only;
//   - that field holds exactly one length-delimited field, 1 for the
//     answer's text or 4 for the reasoning, and otherwise numbers only;
//   - that field holds exactly one length-delimited field, 1, which is
//     valid UTF-8: the text. Anything else in it is a number.
//
// channel is CursorAnswerDelta or CursorThinkingDelta; the text is
// msg[start:end]. A message this rule does not take is read as a whole
// message instead, so a piece of text it misses is still scanned.
func CursorDelta(msg []byte) (channel string, start, end int, ok bool) {
	f1, ok := onlyMessageField(msg, 0, len(msg))
	if !ok || f1.field != 1 {
		return "", 0, 0, false
	}
	f2, ok := onlyMessageField(msg, f1.start, f1.end)
	if !ok || (f2.field != 1 && f2.field != 4) {
		return "", 0, 0, false
	}
	f3, ok := onlyMessageField(msg, f2.start, f2.end)
	if !ok || f3.field != 1 || !utf8.Valid(msg[f3.start:f3.end]) {
		return "", 0, 0, false
	}
	if f2.field == 1 {
		channel = CursorAnswerDelta
	} else {
		channel = CursorThinkingDelta
	}
	return channel, f3.start, f3.end, true
}

type protoSpan struct {
	field      uint64
	start, end int
}

// onlyMessageField walks the message in buf[from:to] and returns its one
// length-delimited field. ok is false when the bytes do not parse or hold
// no such field or more than one.
func onlyMessageField(buf []byte, from, to int) (protoSpan, bool) {
	var found protoSpan
	have := false
	for off := from; off < to; {
		key, n := binary.Uvarint(buf[off:to])
		if n <= 0 || key>>3 == 0 {
			return protoSpan{}, false
		}
		off += n
		switch key & 7 {
		case 0:
			if _, n = binary.Uvarint(buf[off:to]); n <= 0 {
				return protoSpan{}, false
			}
			off += n
		case 1:
			off += 8
		case 5:
			off += 4
		case 2:
			l, n := binary.Uvarint(buf[off:to])
			if n <= 0 || l > uint64(to-off-n) || have {
				return protoSpan{}, false
			}
			off += n
			found, have = protoSpan{field: key >> 3, start: off, end: off + int(l)}, true
			off += int(l)
		default:
			return protoSpan{}, false
		}
		if off > to {
			return protoSpan{}, false
		}
	}
	return found, have
}

// FitMask returns a mask of exactly n bytes: rep, padded with '*', or n
// times '*' when rep is longer. A protobuf message keeps every length it
// had when a value is masked with it, as RewriteProto masks.
func FitMask(rep string, n int) string {
	if len(rep) > n {
		return strings.Repeat("*", n)
	}
	return rep + strings.Repeat("*", n-len(rep))
}
