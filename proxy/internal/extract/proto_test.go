package extract

import (
	"encoding/binary"
	"encoding/hex"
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
	if len(res.Segments) != 2 {
		t.Fatalf("segments = %+v, want 2", res.Segments)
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
	if !ok || len(res.Segments) != 3 || res.Segments[2].Path != "proto[1].1" {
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
	if !ok || len(back.Segments) != 2 {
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
	if !ok || len(res.Segments) != 2 {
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
