package proxy

import (
	"encoding/json"
	"mime"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
)

// A body that has content and that no scanner can read any text in is a
// request the proxy cannot say anything about. When the policy sets
// scan.unreadable_request (policy/request_unreadable.go), the handler makes a
// finding of type request_unreadable for it, and the setting decides.

// X-Tamga-Request-Unreadable names the reason on a request that got the
// finding.
const requestUnreadableHeader = "X-Tamga-Request-Unreadable"

const (
	// binarySample is how much of a body is looked at.
	binarySample = 64 << 10
	// binaryMinTextShare is the least share of the sample's bytes that must
	// be printable UTF-8 for the body to count as text. Text in any script
	// is far above it; compressed, encrypted or packed data is far below.
	binaryMinTextShare = 0.7
)

// rawUnreadable returns the reason a body that is neither JSON nor protobuf
// has no readable text: scanner.RequestBinary, or "" when it reads as text,
// is empty, or is a multipart upload (files are judged by the attachments
// section).
func rawUnreadable(contentType string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if mt, _, err := mime.ParseMediaType(contentType); err == nil && strings.HasPrefix(mt, "multipart/") {
		return ""
	} else if err != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "multipart/") {
		return ""
	}
	sample := body
	if len(sample) > binarySample {
		sample = sample[:binarySample]
	}
	if textShare(sample) < binaryMinTextShare {
		return scanner.RequestBinary
	}
	return ""
}

// textShare returns the share of b's bytes that are in printable UTF-8 runes
// (tab and line breaks count). A byte of invalid UTF-8 counts as not text.
func textShare(b []byte) float64 {
	text := 0
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
		case r == '\t' || r == '\n' || r == '\r', unicode.IsPrint(r):
			text += n
		}
		i += n
	}
	return float64(text) / float64(len(b))
}

// requestUnreadableFinding returns the finding for a body that could not be
// read, and false when the policy does not set scan.unreadable_request.
func requestUnreadableFinding(pol *policy.Policy, reason string) (scanner.Finding, bool) {
	if reason == "" {
		return scanner.Finding{}, false
	}
	if _, set := pol.RequestUnreadableAction(); !set {
		return scanner.Finding{}, false
	}
	return scanner.Finding{
		Type:       scanner.RequestUnreadableType,
		Category:   reason,
		Severity:   "medium",
		Confidence: 1,
	}, true
}

// envelopeEncoding is the per-message compression a Connect or gRPC request
// names: Connect-Content-Encoding, or Grpc-Encoding.
func envelopeEncoding(h http.Header, contentType string) string {
	if strings.Contains(strings.ToLower(contentType), "connect") {
		return h.Get("Connect-Content-Encoding")
	}
	return h.Get("Grpc-Encoding")
}

func writeUnsupportedEnvelopeEncoding(w http.ResponseWriter, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(http.StatusUnsupportedMediaType)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "tamga_unsupported_content_encoding",
			"message":    "Unsupported per-message compression in a Connect or gRPC body; the only encoding Tamga reads is gzip, named in Connect-Content-Encoding or Grpc-Encoding.",
			"type":       "unsupported_media_type",
			"request_id": requestID,
		},
	})
}
