package extract

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"testing"
)

func gz(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func env(flags byte, payload []byte) []byte {
	b := []byte{flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:5], uint32(len(payload)))
	return append(b, payload...)
}

func protoStr(field int, v string) []byte {
	b := binary.AppendUvarint(nil, uint64(field)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

func TestExtractProtoEncoded(t *testing.T) {
	const ct = "application/connect+proto"
	body := append(env(0, protoStr(1, "first message")), env(1, gz(t, protoStr(1, "second message")))...)

	if _, ok := ExtractProto(body, ct); ok {
		t.Fatal("ExtractProto must not read a compressed envelope")
	}
	res, ok, err := ExtractProtoEncoded(body, ct, "gzip", 1<<20)
	if err != nil || !ok || len(res.Segments) != 2 {
		t.Fatalf("ok=%v err=%v res=%+v", ok, err, res)
	}
	if res.Segments[0].Encoding != EncodingProto || res.Segments[1].Encoding != EncodingProtoCompressed {
		t.Errorf("encodings %q, %q", res.Segments[0].Encoding, res.Segments[1].Encoding)
	}
	if res.Segments[1].Text != "second message" || res.Segments[1].Path != "proto[1].1" {
		t.Errorf("segment %+v", res.Segments[1])
	}
	if !HasCompressed(res.Segments) || HasCompressed(res.Segments[:1]) {
		t.Error("HasCompressed")
	}
	// What was read out of compressed data is not written back.
	if _, err := RewriteChecked("openai", body, res.Segments, []Edit{{Seg: 1, From: 0, To: 6, Replacement: "XXXXXX"}}); !errors.Is(err, ErrCompressedEnvelope) {
		t.Errorf("rewrite error %v, want ErrCompressedEnvelope", err)
	}

	for _, enc := range []string{"", "identity", "br", "zstd", "snappy"} {
		if _, _, err := ExtractProtoEncoded(body, ct, enc, 1<<20); !errors.Is(err, ErrEnvelopeEncoding) {
			t.Errorf("encoding %q: error %v, want ErrEnvelopeEncoding", enc, err)
		}
	}
	// Nothing compressed, nothing to name.
	if res, ok, err := ExtractProtoEncoded(env(0, protoStr(1, "plain")), ct, "", 1<<20); err != nil || !ok || len(res.Segments) != 1 {
		t.Errorf("plain stream: ok=%v err=%v", ok, err)
	}

	bomb := env(1, gz(t, make([]byte, 4<<20)))
	var big EnvelopeTooLargeError
	if _, _, err := ExtractProtoEncoded(bomb, ct, "gzip", 1<<20); !errors.As(err, &big) || big.Actual <= 1<<20 {
		t.Errorf("bomb: error %v", err)
	}
	if _, ok, err := ExtractProtoEncoded(env(1, []byte("not gzip")), ct, "gzip", 1<<20); ok || err != nil {
		t.Errorf("bad gzip: ok=%v err=%v, want unparsed", ok, err)
	}
}
