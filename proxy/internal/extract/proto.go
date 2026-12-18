package extract

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A protobuf request carries its text in length-delimited fields. Without
// the schema the reader cannot know which field is a string, so it walks
// the wire format and takes a length-delimited field as text when its bytes
// are valid UTF-8 with no control characters but tab and line breaks, and
// otherwise as a nested message when they parse as one. What is neither
// (bytes, packed numbers) is not read. Cursor's agent requests are of this
// kind (application/proto, and application/connect+proto in Connect
// envelopes).
//
// The text is not tied to a role: every segment is user text. A value is
// masked in place with a mask of the same length (RewriteProto), so that no
// length prefix of the message changes.

// FormatProto is the format of a protobuf body read by ExtractProto.
const FormatProto = "proto"

// ErrProtoRewrite is the error of a protobuf rewrite that could not be
// confirmed: an edit outside a text field, or a result that no longer reads
// as the same fields.
var ErrProtoRewrite = errors.New("extract: the protobuf body could not be rewritten in place")

// EncodingProto marks a segment read out of a protobuf body.
const EncodingProto = "proto"

const (
	maxProtoDepth = 32
	// maxProtoSegments bounds the text fields read out of one body; past
	// it the body is scanned raw, which costs less per byte.
	maxProtoSegments = 50000
	protoEnvelopeHd  = 5
)

// isProto reports whether the segments were read out of a protobuf body.
func isProto(segs []Segment) bool {
	return len(segs) > 0 && segs[0].Encoding == EncodingProto
}

// IsProtoContentType reports whether a Content-Type names a protobuf body:
// a bare message, or Connect or gRPC envelopes.
func IsProtoContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch ct {
	case "application/proto", "application/protobuf", "application/x-protobuf",
		"application/connect+proto", "application/grpc", "application/grpc+proto", "application/grpc-web+proto":
		return true
	}
	return false
}

func protoEnveloped(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "connect+proto") || strings.Contains(ct, "grpc")
}

// ExtractProto returns the text fields of a protobuf body as segments, or
// false when the body does not parse: a bare message, or a sequence of
// envelopes for the Connect and gRPC content types. A compressed envelope
// cannot be read here, and neither can the body (ExtractProtoEncoded reads
// them).
func ExtractProto(body []byte, contentType string) (*Result, bool) {
	res, ok, _ := extractProto(body, contentType, nil)
	return res, ok
}

func extractProto(body []byte, contentType string, dec *envelopeDecoder) (*Result, bool, error) {
	res, ok, err := walkProtoBody(body, contentType, dec)
	if err != nil || !ok || len(res.Segments) > maxProtoSegments {
		return nil, false, err
	}
	return res, true, nil
}

func walkProtoBody(body []byte, contentType string, dec *envelopeDecoder) (*Result, bool, error) {
	res := &Result{Format: FormatProto}
	if !protoEnveloped(contentType) {
		if !walkProto(body, 0, len(body), "proto", 0, protoFrame{}, res) {
			return nil, false, nil
		}
		return res, true, nil
	}
	for i, off := 0, 0; off < len(body); i++ {
		if len(body)-off < protoEnvelopeHd {
			return nil, false, nil
		}
		flags := body[off]
		n := int(binary.BigEndian.Uint32(body[off+1 : off+protoEnvelopeHd]))
		start := off + protoEnvelopeHd
		if n < 0 || n > len(body)-start {
			return nil, false, nil
		}
		buf, from, to, encoding := body, start, start+n, EncodingProto
		if flags&1 != 0 {
			if dec == nil {
				return nil, false, nil
			}
			plain, err := dec.inflate(body[start : start+n])
			if err != nil {
				return nil, false, err
			}
			buf, from, to, encoding = plain, 0, len(plain), EncodingProtoCompressed
		} else if dec != nil {
			if err := dec.add(n); err != nil {
				return nil, false, err
			}
		}
		// Flag 0x02 is Connect's end-of-stream message, which a client
		// does not send: such a body is not read field by field.
		if flags&2 != 0 {
			return nil, false, nil
		}
		before := len(res.Segments)
		if !walkProto(buf, from, to, "proto["+strconv.Itoa(i)+"]", 0, protoFrame{}, res) {
			return nil, false, nil
		}
		for k := before; k < len(res.Segments); k++ {
			res.Segments[k].Encoding = encoding
		}
		off = start + n
	}
	return res, true, nil
}

// protoFrame places the bytes being walked in the body: byte k of them is
// written at base + k*2^hex in it, as hex digits hex times over. Cursor
// sends its agent message as a hex string of protobuf inside a field.
type protoFrame struct {
	base, hex int
}

func (f protoFrame) at(k int) int { return f.base + k<<f.hex }

// walkProto reads the message in buf[from:to] and appends its text fields.
// It reports false when the bytes are not a well-formed message.
func walkProto(buf []byte, from, to int, path string, depth int, fr protoFrame, res *Result) bool {
	if depth > maxProtoDepth {
		return false
	}
	var found []Segment
	for off := from; off < to; {
		key, n := binary.Uvarint(buf[off:to])
		if n <= 0 {
			return false
		}
		off += n
		field, wire := key>>3, key&7
		if field == 0 {
			return false
		}
		p := path + "." + strconv.FormatUint(field, 10)
		switch wire {
		case 0:
			_, n = binary.Uvarint(buf[off:to])
			if n <= 0 {
				return false
			}
			off += n
		case 1:
			off += 8
		case 5:
			off += 4
		case 2:
			l, n := binary.Uvarint(buf[off:to])
			if n <= 0 || l > uint64(to-off-n) {
				return false
			}
			off += n
			end := off + int(l)
			found = append(found, protoField(buf, off, end, p, depth, fr)...)
			off = end
		default:
			return false
		}
		if off > to {
			return false
		}
	}
	res.Segments = append(res.Segments, found...)
	return true
}

// protoField returns the text of a length-delimited field buf[off:end]: a
// nested message's text fields, a hex string's message, or the field
// itself as text.
func protoField(buf []byte, off, end int, p string, depth int, fr protoFrame) []Segment {
	sub := buf[off:end]
	if len(sub) >= 8 && len(sub)%2 == 0 && fr.hex < 2 && isHexDigits(sub) {
		dec := make([]byte, len(sub)/2)
		if _, err := hex.Decode(dec, sub); err == nil {
			nested := &Result{}
			if walkProto(dec, 0, len(dec), p+"#hex", depth+1, protoFrame{base: fr.at(off), hex: fr.hex + 1}, nested) && len(nested.Segments) > 0 {
				return nested.Segments
			}
		}
	}
	// A field is read as a message when it parses as one, and as text when
	// its bytes are valid UTF-8 with a letter or a digit, both ways when
	// both hold: the reader cannot tell a string whose bytes happen to
	// parse (or were built to parse) from a nested message, and a provider
	// that knows the schema reads it one of the two ways. A field that is
	// neither, but holds a run of printable characters, is read as text too.
	var out []Segment
	nested := &Result{}
	if walkProto(buf, off, end, p, depth+1, fr, nested) {
		out = nested.Segments
		if !utf8.Valid(sub) || !hasWord(sub) {
			return out
		}
	} else if !utf8.Valid(sub) && !printableRun(sub, 4) {
		return nil
	}
	if !hasWord(sub) && utf8.Valid(sub) && !printableRun(sub, 1) {
		return out
	}
	return append(out, Segment{Role: RoleUser, Kind: KindText, Path: p, Text: string(sub),
		Start: fr.at(off), End: fr.at(end), Encoding: EncodingProto, HexLevels: fr.hex})
}

// hasWord reports whether b holds an ASCII letter or digit, or any
// character past ASCII.
func hasWord(b []byte) bool {
	for _, c := range b {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 {
			return true
		}
	}
	return false
}

// printableRun reports whether b holds n printable ASCII bytes in a row.
func printableRun(b []byte, n int) bool {
	run := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			run++
			if run >= n {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// covered returns how many bytes of text the segments hold.
func covered(segs []Segment) int {
	n := 0
	for _, s := range segs {
		n += len(s.Text)
	}
	return n
}

func isHexDigits(b []byte) bool {
	for _, c := range b {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// RewriteProto applies edits to the text fields of a protobuf body, each
// replacement the same length in bytes as what it replaces, so the message
// keeps every length it had. A replacement of another length is cut or
// padded with '*'. The result is read back to confirm that it parses into
// the same fields.
func RewriteProto(body []byte, segs []Segment, edits []Edit) ([]byte, error) {
	contentType := "application/proto"
	if len(segs) > 0 && strings.HasPrefix(segs[0].Path, "proto[") {
		contentType = "application/connect+proto"
	}
	out := append([]byte(nil), body...)
	for _, e := range edits {
		if e.Seg < 0 || e.Seg >= len(segs) || segs[e.Seg].Encoding != EncodingProto {
			return nil, ErrProtoRewrite
		}
		s := segs[e.Seg]
		if e.From < 0 || e.To > len(s.Text) || e.From > e.To {
			return nil, ErrProtoRewrite
		}
		n := e.To - e.From
		rep := e.Replacement
		if len(rep) > n {
			rep = strings.Repeat("*", n)
		} else {
			rep += strings.Repeat("*", n-len(rep))
		}
		b := []byte(rep)
		for range s.HexLevels {
			b = []byte(hex.EncodeToString(b))
		}
		copy(out[s.Start+e.From<<s.HexLevels:s.Start+e.To<<s.HexLevels], b)
	}
	back, ok := ExtractProto(out, contentType)
	if !ok || len(back.Segments) != len(segs) {
		return nil, ErrProtoRewrite
	}
	for i := range segs {
		if back.Segments[i].Path != segs[i].Path || back.Segments[i].Start != segs[i].Start {
			return nil, ErrProtoRewrite
		}
	}
	return out, nil
}
