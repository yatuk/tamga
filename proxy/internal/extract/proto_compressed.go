package extract

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strings"
)

// Connect and gRPC can compress each message of a stream on its own. The
// envelope's flag bit 0x01 says the message is compressed, and a request
// header names how: Connect-Content-Encoding for Connect, Grpc-Encoding for
// gRPC. The body then carries gzip data where the text would be, and a
// scanner that reads the bytes sees none of it.
//
// ExtractProtoEncoded reads gzip. The text of a compressed message is
// scanned like any other, but it is not written back: the segments are
// marked EncodingProtoCompressed, and a rewrite of them fails with
// ErrCompressedEnvelope, so a request that would have to be masked there is
// blocked and never forwarded unmasked. Any other encoding, or a compressed
// message with no encoding named, is ErrEnvelopeEncoding: it cannot be read.

// EncodingProtoCompressed marks a segment read out of a compressed message
// of a Connect or gRPC stream.
const EncodingProtoCompressed = "proto-compressed"

var (
	// ErrEnvelopeEncoding is the error for a compressed envelope whose
	// encoding is not gzip, or is not named.
	ErrEnvelopeEncoding = errors.New("extract: unsupported per-message compression")
	// ErrCompressedEnvelope is the error of a rewrite that would change text
	// read out of a compressed envelope.
	ErrCompressedEnvelope = errors.New("extract: the text was read out of a compressed message and cannot be rewritten")
)

// EnvelopeTooLargeError is the error for a stream whose messages unpack to
// more than the limit.
type EnvelopeTooLargeError struct{ Actual int }

func (e EnvelopeTooLargeError) Error() string { return "decompressed envelopes exceed the limit" }

// envelopeDecoder unpacks the compressed messages of one body and counts
// what the messages hold, so that the total stays under the limit.
type envelopeDecoder struct {
	gzip  bool
	max   int
	total int
}

func (d *envelopeDecoder) add(n int) error {
	d.total += n
	if d.total > d.max {
		return EnvelopeTooLargeError{Actual: d.total}
	}
	return nil
}

// inflate returns the message in raw. An unreadable gzip stream is an error
// that is not one of the two above: the body cannot be read.
func (d *envelopeDecoder) inflate(raw []byte) ([]byte, error) {
	if !d.gzip {
		return nil, ErrEnvelopeEncoding
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errEnvelopeGzip
	}
	room := d.max - d.total
	out, err := io.ReadAll(io.LimitReader(zr, int64(room)+1))
	_ = zr.Close()
	if len(out) > room {
		return nil, EnvelopeTooLargeError{Actual: d.total + len(out)}
	}
	if err != nil {
		return nil, errEnvelopeGzip
	}
	d.total += len(out)
	return out, nil
}

var errEnvelopeGzip = errors.New("extract: a compressed message is not valid gzip")

// ExtractProtoEncoded is ExtractProto for a request that may compress the
// messages of its envelopes. encoding is the value of Connect-Content-Encoding
// or Grpc-Encoding, and maxBytes is the limit for what the messages hold once
// unpacked. ok is false when the body does not parse, a message that is not
// valid gzip included. err is ErrEnvelopeEncoding or an EnvelopeTooLargeError
// when the body cannot be read at all and the request should be refused.
func ExtractProtoEncoded(body []byte, contentType, encoding string, maxBytes int) (res *Result, ok bool, err error) {
	dec := &envelopeDecoder{gzip: isGzipName(encoding), max: maxBytes}
	res, ok, err = extractProto(body, contentType, dec)
	if errors.Is(err, errEnvelopeGzip) {
		return nil, false, nil
	}
	return res, ok, err
}

func isGzipName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "gzip", "x-gzip":
		return true
	}
	return false
}

// HasCompressed reports whether any segment was read out of a compressed
// envelope.
func HasCompressed(segs []Segment) bool {
	for _, s := range segs {
		if s.Encoding == EncodingProtoCompressed {
			return true
		}
	}
	return false
}
