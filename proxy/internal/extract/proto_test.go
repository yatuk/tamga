package extract

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// pbField appends one length-delimited field.
func pbField(b []byte, field int, v []byte) []byte {
	b = binary.AppendUvarint(b, uint64(field)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

func pbVarint(b []byte, field int, v uint64) []byte {
	b = binary.AppendUvarint(b, uint64(field)<<3)
	return binary.AppendUvarint(b, v)
}

func pbEnvelope(flags byte, msg []byte) []byte {
	b := []byte{flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(len(msg)))
	return append(b, msg...)
}

// sampleProto is a message with a text field, a nested message with text
// and a number, and a bytes field that is not text.
func sampleProto() []byte {
	inner := pbField(nil, 1, []byte("Fix the bug in calc.py; mail dev.user@example.com"))
	inner = pbVarint(inner, 2, 5)
	msg := pbField(nil, 1, []byte("conversation-1"))
	msg = pbField(msg, 2, inner)
	msg = pbField(msg, 3, []byte{0x00, 0x01, 0xff})
	return msg
}

func TestExtractProto_TextFields(t *testing.T) {
	body := sampleProto()
	res, ok := ExtractProto(body, "application/proto")
	if !ok {
		t.Fatal("a well-formed message was not read")
	}
	// The nested message's bytes are valid UTF-8 too, so it is also read
	// as text (the third segment).
	if len(res.Segments) != 3 {
		t.Fatalf("segments = %+v, want 3", res.Segments)
	}
	for _, s := range res.Segments {
		if string(body[s.Start:s.End]) != s.Text || s.Role != RoleUser || s.Encoding != EncodingProto {
			t.Errorf("segment %+v does not point at its text", s)
		}
	}
	if res.Segments[1].Path != "proto.2.1" {
		t.Errorf("nested path = %q", res.Segments[1].Path)
	}
}

func TestExtractProto_Envelopes(t *testing.T) {
	body := append(pbEnvelope(0, sampleProto()), pbEnvelope(0, pbField(nil, 1, []byte("second message")))...)
	res, ok := ExtractProto(body, "application/connect+proto")
	if !ok || len(res.Segments) != 4 || res.Segments[3].Path != "proto[1].1" {
		t.Fatalf("envelopes not read: ok=%v %+v", ok, res)
	}
	// A compressed envelope cannot be read here: the body is then scanned raw.
	if _, ok := ExtractProto(pbEnvelope(1, []byte{0x1f, 0x8b}), "application/connect+proto"); ok {
		t.Error("a compressed envelope was taken as read")
	}
	if _, ok := ExtractProto([]byte{0, 0, 0, 9, 9}, "application/connect+proto"); ok {
		t.Error("a truncated envelope was taken as read")
	}
	if _, ok := ExtractProto([]byte{0x0a, 0x05, 'a'}, "application/proto"); ok {
		t.Error("a truncated message was taken as read")
	}
}

func TestRewriteProto_SameLength(t *testing.T) {
	body := sampleProto()
	res, _ := ExtractProto(body, "application/proto")
	s := res.Segments[1]
	from := len("Fix the bug in calc.py; mail ")
	to := from + len("dev.user@example.com")
	out, err := RewriteChecked("local", body, res.Segments, []Edit{{Seg: 1, From: from, To: to, Replacement: "[email_REDACTED]"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(body) {
		t.Fatalf("length changed: %d -> %d", len(body), len(out))
	}
	got := string(out[s.Start:s.End])
	if want := "Fix the bug in calc.py; mail [email_REDACTED]****"; got != want {
		t.Errorf("masked text = %q, want %q", got, want)
	}
	back, ok := ExtractProto(out, "application/proto")
	if !ok || len(back.Segments) != len(res.Segments) {
		t.Fatal("the masked body no longer reads")
	}
	// A short value gets a mask of its own length.
	out, err = RewriteProto(body, res.Segments, []Edit{{Seg: 0, From: 0, To: 4, Replacement: "[email_REDACTED]"}})
	if err != nil || string(out[res.Segments[0].Start:res.Segments[0].Start+4]) != "****" {
		t.Errorf("short mask: %v %q", err, out)
	}
}

func TestIsProtoContentType(t *testing.T) {
	for ct, want := range map[string]bool{
		"application/proto":                 true,
		"application/connect+proto":         true,
		"application/grpc":                  true,
		"Application/Proto; charset=binary": true,
		"application/json":                  false,
		"text/plain":                        false,
	} {
		if IsProtoContentType(ct) != want {
			t.Errorf("%q: got %v", ct, !want)
		}
	}
}

// Cursor sends its agent message as hex digits in a string field. The text
// inside is read, and masked in place as hex digits of the mask.
func TestExtractProto_HexMessage(t *testing.T) {
	inner := pbField(nil, 1, pbField(nil, 4, []byte("Reply to dev.user@example.com when done.")))
	body := pbField(nil, 1, []byte(hex.EncodeToString(inner)))
	body = pbField(body, 2, []byte("c128f0d3-e6d9-45c6-a909-67d97c9a09f7"))
	res, ok := ExtractProto(body, "application/proto")
	// The inner message is printable, so it is read both as a message and
	// as text; the id field is text.
	if !ok || len(res.Segments) != 3 {
		t.Fatalf("not read: ok=%v %+v", ok, res)
	}
	s := res.Segments[0]
	if s.Path != "proto.1#hex.1.4" || s.Text != "Reply to dev.user@example.com when done." || s.HexLevels != 1 {
		t.Fatalf("hex segment = %+v", s)
	}
	from := len("Reply to ")
	out, err := RewriteProto(body, res.Segments, []Edit{{Seg: 0, From: from, To: from + len("dev.user@example.com"), Replacement: "[email_REDACTED]"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(body) {
		t.Fatalf("length changed")
	}
	back, ok := ExtractProto(out, "application/proto")
	if !ok || back.Segments[0].Text != "Reply to [email_REDACTED]**** when done." {
		t.Errorf("masked = %+v", back)
	}
}

// What a provider could read as text is read as text: a field with control
// characters, and a field whose bytes also parse as a message.
func TestExtractProto_EveryReadingIsScanned(t *testing.T) {
	card := "4111 1111 1111 1111"
	for name, field := range map[string]string{
		"a control character":  "names the test card " + card + "\x00",
		"an escape sequence":   "\x1b[0m names the test card " + card,
		"a C1 character":       "names the test card " + card + "\u0085",
		"a replacement char":   "names the test card " + card + " \uFFFD",
		"bytes that parse too": "\"(" + "Please store my payment card for later:!" + " " + card,
	} {
		res, ok := ExtractProto(pbField(nil, 1, []byte(field)), "application/proto")
		if !ok {
			t.Fatalf("%s: not read", name)
		}
		found := false
		for _, s := range res.Segments {
			if strings.Contains(s.Text, card) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the card is in no segment: %+v", name, res.Segments)
		}
	}
	// A client does not send Connect's end-of-stream message: the body is
	// then scanned raw.
	body := append(pbEnvelope(0, pbField(nil, 1, []byte("hello there"))), pbEnvelope(2, pbField(nil, 1, []byte(card)))...)
	if _, ok := ExtractProto(body, "application/connect+proto"); ok {
		t.Error("an end-of-stream envelope from a client was read past")
	}
}

// Past maxProtoSegments a body is scanned raw.
func TestExtractProto_TooManyFields(t *testing.T) {
	var body []byte
	for i := 0; i <= maxProtoSegments; i++ {
		body = pbField(body, 1, []byte("abcd"))
	}
	if _, ok := ExtractProto(body, "application/proto"); ok {
		t.Error("a body of more fields than the limit was read")
	}
}
