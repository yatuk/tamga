package extract

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func pbLen(field int, b []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(field)<<3|2)
	out = binary.AppendUvarint(out, uint64(len(b)))
	return append(out, b...)
}

func pbNum(field int, v uint64) []byte {
	out := binary.AppendUvarint(nil, uint64(field)<<3)
	return binary.AppendUvarint(out, v)
}

func TestConnectReader_EnvelopesSplitAcrossReads(t *testing.T) {
	msgs := [][]byte{[]byte("first"), {}, bytes.Repeat([]byte("x"), 300), []byte(`{}`)}
	var wire []byte
	for i, m := range msgs {
		flags := byte(0)
		if i == len(msgs)-1 {
			flags = ConnectFlagEndStream
		}
		wire = append(wire, ConnectEnvelopeOf(flags, m)...)
	}
	for _, step := range []int{1, 2, 3, 5, 7, len(wire)} {
		r := &ConnectReader{Max: 1 << 10}
		var got [][]byte
		var flags []byte
		for off := 0; off < len(wire); off += step {
			r.Feed(wire[off:min(off+step, len(wire))])
			for {
				env, ok, err := r.Next()
				if err != nil {
					t.Fatalf("step %d: %v", step, err)
				}
				if !ok {
					break
				}
				got = append(got, env.Message())
				flags = append(flags, env.Flags)
			}
		}
		if len(got) != len(msgs) || len(r.Pending()) != 0 {
			t.Fatalf("step %d: %d messages and %d bytes left, want %d and 0", step, len(got), len(r.Pending()), len(msgs))
		}
		for i := range msgs {
			if !bytes.Equal(got[i], msgs[i]) {
				t.Fatalf("step %d: message %d is %q", step, i, got[i])
			}
		}
		if flags[len(flags)-1] != ConnectFlagEndStream {
			t.Fatalf("step %d: the end-of-stream flag was lost", step)
		}
	}
}

func TestConnectReader_RefusesAMessagePastTheLimit(t *testing.T) {
	r := &ConnectReader{Max: 16}
	r.Feed(ConnectEnvelopeOf(0, bytes.Repeat([]byte("y"), 17))[:5])
	if _, _, err := r.Next(); !errors.Is(err, ErrConnectTooLarge) {
		t.Fatalf("err = %v, want ErrConnectTooLarge as soon as the header is in", err)
	}
}

func TestCursorDelta(t *testing.T) {
	piece := func(field int, text string) []byte {
		inner := append(pbLen(1, []byte(text)), pbNum(2, 1)...)
		return append(pbLen(1, pbLen(field, inner)), pbNum(25, 1797576202413)...)
	}
	for _, tc := range []struct {
		name    string
		msg     []byte
		channel string
		text    string
	}{
		{"a piece of the answer", piece(1, " world"), CursorAnswerDelta, " world"},
		{"a piece of the reasoning", piece(4, "The user"), CursorThinkingDelta, "The user"},
		// Text that would parse as a message is still the text.
		{"text that parses as protobuf", piece(1, "\x0a\x01a"), CursorAnswerDelta, "\x0a\x01a"},
		{"an empty piece", piece(1, ""), CursorAnswerDelta, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch, s, e, ok := CursorDelta(tc.msg)
			if !ok || ch != tc.channel || string(tc.msg[s:e]) != tc.text {
				t.Fatalf("got %q %q %v, want %q %q", ch, tc.msg[s:e], ok, tc.channel, tc.text)
			}
		})
	}
	for _, tc := range []struct {
		name string
		msg  []byte
	}{
		{"numbers only", pbLen(1, pbLen(8, pbNum(1, 3)))},
		{"another update", pbLen(1, pbLen(2, append(pbLen(1, []byte("call-1")), pbLen(2, pbLen(8, pbLen(1, []byte("/a.py"))))...)))},
		{"another top-level field", pbLen(4, pbLen(1, pbLen(1, []byte("text"))))},
		{"two text fields", pbLen(1, pbLen(1, append(pbLen(1, []byte("a")), pbLen(3, []byte("b"))...)))},
		{"not UTF-8", pbLen(1, pbLen(1, pbLen(1, []byte{0xff, 0xfe})))},
		{"truncated", pbLen(1, pbLen(1, pbLen(1, []byte("text"))))[:6]},
	} {
		t.Run(tc.name+" is not a piece", func(t *testing.T) {
			if ch, _, _, ok := CursorDelta(tc.msg); ok {
				t.Fatalf("taken as a piece of %q", ch)
			}
		})
	}
}

func TestFitMask(t *testing.T) {
	for _, tc := range []struct {
		rep  string
		n    int
		want string
	}{
		{"[email_REDACTED]", 23, "[email_REDACTED]*******"},
		{"[email_REDACTED]", 16, "[email_REDACTED]"},
		{"[aws_access_key_REDACTED]", 20, "********************"},
	} {
		if got := FitMask(tc.rep, tc.n); got != tc.want {
			t.Errorf("FitMask(%q, %d) = %q, want %q", tc.rep, tc.n, got, tc.want)
		}
	}
}
