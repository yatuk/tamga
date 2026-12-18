package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const maxContentEncodingLayers = 2

var (
	errUnsupportedContentEncoding = errors.New("unsupported content encoding")
	errInvalidContentEncoding     = errors.New("invalid content encoding payload")
)

type decodedTooLargeError struct {
	actual int
}

func (e decodedTooLargeError) Error() string { return "decoded body exceeds limit" }

// parseContentEncodings returns the non-identity Content-Encoding tokens in
// the order they were applied (RFC 9110 §8.4). Returns nil when the request
// carries no encoding or only "identity".
func parseContentEncodings(values []string) []string {
	var out []string
	for _, h := range values {
		for _, tok := range strings.Split(h, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || t == "identity" {
				continue
			}
			out = append(out, t)
		}
	}
	return out
}

// decodeRequestBody decodes a compressed request body (zstd, gzip, deflate)
// before strict JSON checking and scanning, applying maxBytes to the decoded
// size of every layer so a decompression bomb cannot exceed the route's body
// limit. decoded is true when at least one encoding layer was decoded (and the
// caller must strip Content-Encoding before forwarding the decoded bytes).
func decodeRequestBody(h http.Header, raw []byte, maxBytes int) (body []byte, decoded bool, err error) {
	encs := parseContentEncodings(h.Values("Content-Encoding"))
	if len(encs) == 0 {
		return raw, false, nil
	}
	if len(encs) > maxContentEncodingLayers {
		return nil, false, errUnsupportedContentEncoding
	}
	for _, enc := range encs {
		switch enc {
		case "zstd", "gzip", "x-gzip", "deflate":
		default:
			return nil, false, errUnsupportedContentEncoding
		}
	}
	if len(raw) == 0 {
		return raw, true, nil
	}
	cur := raw
	// Decode in reverse order of application.
	for i := len(encs) - 1; i >= 0; i-- {
		next, decErr := decodeLayer(encs[i], cur, maxBytes)
		if decErr != nil {
			return nil, false, decErr
		}
		cur = next
	}
	return cur, true, nil
}

func decodeLayer(enc string, raw []byte, maxBytes int) (out []byte, err error) {
	// A decoder reads bytes a client wrote. One that panics on a crafted
	// frame (GO-2026-6865 was one) answers 400, not a dropped connection.
	defer func() {
		if recover() != nil {
			out, err = nil, errInvalidContentEncoding
		}
	}()
	return decodeLayerUnguarded(enc, raw, maxBytes)
}

func decodeLayerUnguarded(enc string, raw []byte, maxBytes int) ([]byte, error) {
	limit := int64(maxBytes) + 1
	switch enc {
	case "zstd":
		// The decoder allocates the window a frame declares before it
		// decodes a byte. 8 MiB is what common encoders declare (Grok CLI
		// does); a frame that declares more is refused. The output is
		// bounded by limit below, not by the window.
		dec, err := zstd.NewReader(bytes.NewReader(raw),
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(8<<20),
			zstd.WithDecoderLowmem(true),
		)
		if err != nil {
			return nil, errInvalidContentEncoding
		}
		defer dec.Close()
		out, err := io.ReadAll(io.LimitReader(dec, limit))
		if len(out) > maxBytes {
			return nil, decodedTooLargeError{actual: len(out)}
		}
		if err != nil {
			return nil, errInvalidContentEncoding
		}
		return out, nil

	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, errInvalidContentEncoding
		}
		out, readErr := io.ReadAll(io.LimitReader(gr, limit))
		if len(out) > maxBytes {
			_ = gr.Close()
			return nil, decodedTooLargeError{actual: len(out)}
		}
		closeErr := gr.Close()
		if readErr != nil || closeErr != nil {
			return nil, errInvalidContentEncoding
		}
		return out, nil

	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			out, readErr := io.ReadAll(io.LimitReader(zr, limit))
			if len(out) > maxBytes {
				_ = zr.Close()
				return nil, decodedTooLargeError{actual: len(out)}
			}
			closeErr := zr.Close()
			if readErr != nil || closeErr != nil {
				return nil, errInvalidContentEncoding
			}
			return out, nil
		}
		if !errors.Is(err, zlib.ErrHeader) {
			return nil, errInvalidContentEncoding
		}
		// Some HTTP clients send raw RFC 1951 deflate without a zlib wrapper.
		fr := flate.NewReader(bytes.NewReader(raw))
		out, readErr := io.ReadAll(io.LimitReader(fr, limit))
		if len(out) > maxBytes {
			_ = fr.Close()
			return nil, decodedTooLargeError{actual: len(out)}
		}
		closeErr := fr.Close()
		if readErr != nil || closeErr != nil {
			return nil, errInvalidContentEncoding
		}
		return out, nil

	default:
		return nil, errUnsupportedContentEncoding
	}
}

func writeUnsupportedContentEncoding(w http.ResponseWriter, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(http.StatusUnsupportedMediaType)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "tamga_unsupported_content_encoding",
			"message":    "Unsupported Content-Encoding; supported encodings are zstd, gzip, deflate and identity.",
			"type":       "unsupported_media_type",
			"request_id": requestID,
		},
	})
}

func writeInvalidContentEncoding(w http.ResponseWriter, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "tamga_invalid_content_encoding",
			"message":    "Request body could not be decoded with the declared Content-Encoding.",
			"type":       "invalid_request_error",
			"request_id": requestID,
		},
	})
}

// isUpgradeRequest reports whether r asks to switch protocols: an Upgrade
// header, or "upgrade" among the Connection tokens. An offer of HTTP/2 over
// cleartext (h2c) alone is not one: a server may ignore it and answer in
// HTTP/1.1, which dropH2CUpgrade does.
func isUpgradeRequest(r *http.Request) bool {
	dropH2CUpgrade(r)
	if r.Header.Get("Upgrade") != "" {
		return true
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// writeUpgradeRefused answers a protocol upgrade with 426: the proxy reads
// HTTP requests only.
func writeUpgradeRefused(w http.ResponseWriter, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(http.StatusUpgradeRequired)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "tamga_upgrade_not_supported",
			"message":    "Tamga scans HTTP requests only; WebSocket and other protocol upgrades are refused. Send the request over HTTP.",
			"type":       "invalid_request_error",
			"request_id": requestID,
		},
	})
}

// dropH2CUpgrade removes an h2c upgrade offer (Upgrade: h2c, HTTP2-Settings
// and their Connection tokens), so the request goes on in HTTP/1.1.
func dropH2CUpgrade(r *http.Request) {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "h2c") || len(r.Header.Values("Upgrade")) != 1 {
		return
	}
	r.Header.Del("Upgrade")
	r.Header.Del("HTTP2-Settings")
	var keep []string
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			t := strings.TrimSpace(tok)
			if t != "" && !strings.EqualFold(t, "upgrade") && !strings.EqualFold(t, "http2-settings") {
				keep = append(keep, t)
			}
		}
	}
	r.Header.Del("Connection")
	if len(keep) > 0 {
		r.Header.Set("Connection", strings.Join(keep, ", "))
	}
}
