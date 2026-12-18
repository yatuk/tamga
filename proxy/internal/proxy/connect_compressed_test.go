package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/yatuk/tamga/internal/config"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
)

// Connect streams whose messages are gzip-compressed, and request bodies
// that no scanner can read. Cursor's agent sends the first kind; before, the
// compressed bytes were scanned as they were and everything in them passed.

func connectProxy(t *testing.T, mutate func(*policy.Policy)) (string, *recordingUpstream) {
	t.Helper()
	fake := &recordingUpstream{}
	upstream := httptest.NewServer(fake)
	t.Cleanup(upstream.Close)
	u, _ := url.Parse(upstream.URL)
	pol, err := policy.LoadFromFile("../../tamga-policy.yaml")
	if err != nil {
		t.Fatalf("shipped policy: %v", err)
	}
	if mutate != nil {
		mutate(pol)
	}
	reg := testRegistry()
	reg.Register(scanner.NewJailbreakScanner())
	reg.Register(scanner.NewContentModerationScanner())
	srv := httptest.NewServer(NewHandler(HandlerConfig{
		Registry:     reg,
		GetPolicy:    func() *policy.Policy { return pol },
		UpstreamURLs: map[string]*url.URL{"openai": u, "gemini": u, "local": u},
		Config:       &config.Config{},
	}))
	t.Cleanup(srv.Close)
	return srv.URL, fake
}

func gzipOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func envelope(flags byte, payload []byte) []byte {
	b := []byte{flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:5], uint32(len(payload)))
	return append(b, payload...)
}

// compressedStream is a Connect stream of one gzip-compressed message that
// holds the text, and the same message as it is before compression.
func compressedStream(t *testing.T, text string) []byte {
	t.Helper()
	// Deflate stores a short text as it is. A long repeated lead-in makes it
	// compress the message, so the text is no longer visible in the bytes.
	plain, _ := cursorAppend(t, strings.Repeat("Please read the file and fix the bug. ", 40)+text)
	return envelope(1, gzipOf(t, plain))
}

func postConnectBody(t *testing.T, base, path string, body []byte, header map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(body))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)
	return resp, got
}

const connectPath = "/local/aiserver.v1.BidiService/BidiAppend"

func connectHeaders(encoding string) map[string]string {
	h := map[string]string{"Content-Type": "application/connect+proto", "Connect-Protocol-Version": "1"}
	if encoding != "" {
		h["Connect-Content-Encoding"] = encoding
	}
	return h
}

func TestConnectCompressedEnvelope(t *testing.T) {
	t.Run("a test card inside gzip is refused", func(t *testing.T) {
		base, fake := connectProxy(t, nil)
		wire := compressedStream(t, "Add a comment that names the test card 4111 1111 1111 1111.")
		resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders("gzip"))
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(got), "credit_card") {
			t.Fatalf("status %d, want 403 for a credit_card finding: %.300s", resp.StatusCode, got)
		}
		if _, sent := fake.last(); sent != nil {
			t.Fatal("the request reached the provider")
		}
	})
	t.Run("an e-mail address inside gzip is refused, not forwarded unmasked", func(t *testing.T) {
		base, fake := connectProxy(t, nil)
		wire := compressedStream(t, "Reply to dev.user@example.com when done.")
		resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders("gzip"))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %.300s", resp.StatusCode, got)
		}
		if fb := resp.Header.Get("X-Tamga-Redact-Fallback"); fb != "block:compressed_envelope" {
			t.Errorf("X-Tamga-Redact-Fallback %q", fb)
		}
		if _, sent := fake.last(); sent != nil {
			t.Fatal("the request reached the provider")
		}
	})
	t.Run("harmless text is forwarded byte for byte", func(t *testing.T) {
		base, fake := connectProxy(t, nil)
		wire := compressedStream(t, "calc.py has a bug: add returns a - b. Fix it.")
		resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders("gzip"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %.300s", resp.StatusCode, got)
		}
		if m := resp.Header.Get("X-Tamga-Scan-Mode"); m != "segments" {
			t.Errorf("scan mode %q, want segments", m)
		}
		if _, sent := fake.last(); !bytes.Equal(sent, wire) {
			t.Errorf("the provider got another body")
		}
	})
	t.Run("a compressed message after a plain one is read too", func(t *testing.T) {
		base, fake := connectProxy(t, nil)
		plain, _ := cursorAppend(t, "Fix the failing test.")
		wire := append(envelope(0, plain), compressedStream(t, "Names the test card 4111 1111 1111 1111.")...)
		if resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders("gzip")); resp.StatusCode != http.StatusForbidden || !strings.Contains(string(got), "credit_card") {
			t.Fatalf("status %d, want 403 for a credit_card finding: %.300s", resp.StatusCode, got)
		}
		if _, sent := fake.last(); sent != nil {
			t.Fatal("the request reached the provider")
		}
	})
	t.Run("gRPC names its encoding in Grpc-Encoding", func(t *testing.T) {
		base, _ := connectProxy(t, nil)
		wire := compressedStream(t, "Add a comment that names the test card 4111 1111 1111 1111.")
		h := map[string]string{"Content-Type": "application/grpc", "Grpc-Encoding": "gzip"}
		if resp, got := postConnectBody(t, base, connectPath, wire, h); resp.StatusCode != http.StatusForbidden || !strings.Contains(string(got), "credit_card") {
			t.Fatalf("status %d, want 403 for a credit_card finding: %.300s", resp.StatusCode, got)
		}
	})
	for name, enc := range map[string]string{"brotli": "br", "zstd": "zstd", "snappy": "snappy", "an unknown one": "rot13", "none named": "", "identity": "identity"} {
		t.Run(name+" is refused with 415", func(t *testing.T) {
			base, fake := connectProxy(t, nil)
			wire := compressedStream(t, "calc.py has a bug: add returns a - b. Fix it.")
			resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders(enc))
			if resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Fatalf("status %d, want 415: %.300s", resp.StatusCode, got)
			}
			if !strings.Contains(string(got), "tamga_unsupported_content_encoding") {
				t.Errorf("body %.200s", got)
			}
			if _, sent := fake.last(); sent != nil {
				t.Fatal("the request reached the provider")
			}
		})
	}
	t.Run("a compression bomb is 413", func(t *testing.T) {
		base, fake := connectProxy(t, nil)
		// 8 MiB of zeros weighs a few kilobytes and is over the 1 MiB limit.
		wire := envelope(1, gzipOf(t, make([]byte, 8<<20)))
		if len(wire) > 64<<10 {
			t.Fatalf("test body is %d bytes, too big to be a bomb", len(wire))
		}
		resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders("gzip"))
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status %d, want 413: %.300s", resp.StatusCode, got)
		}
		if _, sent := fake.last(); sent != nil {
			t.Fatal("the request reached the provider")
		}
	})
	t.Run("many messages that add up past the limit are 413", func(t *testing.T) {
		base, _ := connectProxy(t, nil)
		part := envelope(1, gzipOf(t, protoText(1, strings.Repeat("a", 600<<10))))
		wire := append(append([]byte(nil), part...), part...)
		if resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders("gzip")); resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status %d, want 413: %.300s", resp.StatusCode, got)
		}
	})
	t.Run("a message that is not gzip is an unreadable request", func(t *testing.T) {
		base, fake := connectProxy(t, func(p *policy.Policy) { p.Scan.UnreadableRequest = "BLOCK" })
		wire := envelope(1, []byte("this is not gzip data at all, just text"))
		resp, got := postConnectBody(t, base, connectPath, wire, connectHeaders("gzip"))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %.300s", resp.StatusCode, got)
		}
		if r := resp.Header.Get("X-Tamga-Request-Unreadable"); r != "proto_unparsed" {
			t.Errorf("X-Tamga-Request-Unreadable %q", r)
		}
		if _, sent := fake.last(); sent != nil {
			t.Fatal("the request reached the provider")
		}
	})
}

func TestUnreadableRequest(t *testing.T) {
	random := make([]byte, 4096)
	rand.New(rand.NewSource(7)).Read(random)
	octet := map[string]string{"Content-Type": "application/octet-stream"}

	t.Run("a random binary body is refused under BLOCK", func(t *testing.T) {
		base, fake := connectProxy(t, func(p *policy.Policy) { p.Scan.UnreadableRequest = "BLOCK" })
		resp, got := postConnectBody(t, base, "/local/v1/audio", random, octet)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %.300s", resp.StatusCode, got)
		}
		if r := resp.Header.Get("X-Tamga-Request-Unreadable"); r != "binary" {
			t.Errorf("X-Tamga-Request-Unreadable %q", r)
		}
		if _, sent := fake.last(); sent != nil {
			t.Fatal("the request reached the provider")
		}
	})
	t.Run("a policy without the setting forwards it as before", func(t *testing.T) {
		base, fake := connectProxy(t, func(p *policy.Policy) { p.Scan.UnreadableRequest = "" })
		resp, got := postConnectBody(t, base, "/local/v1/audio", random, octet)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %.300s", resp.StatusCode, got)
		}
		if r := resp.Header.Get("X-Tamga-Request-Unreadable"); r != "" {
			t.Errorf("X-Tamga-Request-Unreadable %q, want none", r)
		}
		if _, sent := fake.last(); !bytes.Equal(sent, random) {
			t.Error("the provider got another body")
		}
	})
	t.Run("WARN forwards it with the reason", func(t *testing.T) {
		base, fake := connectProxy(t, func(p *policy.Policy) { p.Scan.UnreadableRequest = "WARN" })
		resp, got := postConnectBody(t, base, "/local/v1/audio", random, octet)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %.300s", resp.StatusCode, got)
		}
		if r := resp.Header.Get("X-Tamga-Request-Unreadable"); r != "binary" {
			t.Errorf("X-Tamga-Request-Unreadable %q", r)
		}
		if _, sent := fake.last(); !bytes.Equal(sent, random) {
			t.Error("the provider got another body")
		}
	})
	t.Run("a protobuf body that does not parse is refused", func(t *testing.T) {
		base, _ := connectProxy(t, func(p *policy.Policy) { p.Scan.UnreadableRequest = "BLOCK" })
		resp, got := postConnectBody(t, base, connectPath, []byte("\xff\xff\xff\xffnot protobuf"), map[string]string{"Content-Type": "application/proto"})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %.300s", resp.StatusCode, got)
		}
		if r := resp.Header.Get("X-Tamga-Request-Unreadable"); r != "proto_unparsed" {
			t.Errorf("X-Tamga-Request-Unreadable %q", r)
		}
	})
	t.Run("a binary body with a JSON type is still the strict JSON check", func(t *testing.T) {
		base, _ := connectProxy(t, nil)
		resp, got := postConnectBody(t, base, "/local/v1/chat/completions", random, map[string]string{"Content-Type": "application/json"})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d, want 400: %.300s", resp.StatusCode, got)
		}
		if !strings.Contains(string(got), "tamga_invalid_json") {
			t.Errorf("body %.200s", got)
		}
		if r := resp.Header.Get("X-Tamga-Request-Unreadable"); r != "" {
			t.Errorf("X-Tamga-Request-Unreadable %q, want none", r)
		}
	})
	t.Run("text, an empty body and an upload are not unreadable", func(t *testing.T) {
		base, _ := connectProxy(t, nil)
		for name, c := range map[string]struct {
			ct   string
			body []byte
		}{
			"plain text":      {"text/plain", []byte("Summarise the release notes, please.")},
			"turkish text":    {"text/plain; charset=utf-8", []byte("Çalışma notlarını özetle, lütfen. ğüşiöçĞÜŞİÖÇ")},
			"a form":          {"application/x-www-form-urlencoded", []byte("prompt=hello+world&n=1")},
			"an empty body":   {"application/octet-stream", nil},
			"a binary upload": {"multipart/form-data; boundary=xyz", append(append([]byte("--xyz\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n"), random...), []byte("\r\n--xyz--\r\n")...)},
		} {
			resp, got := postConnectBody(t, base, "/local/v1/audio", c.body, map[string]string{"Content-Type": c.ct})
			if resp.StatusCode != http.StatusOK {
				t.Errorf("%s: status %d: %.200s", name, resp.StatusCode, got)
			}
			if r := resp.Header.Get("X-Tamga-Request-Unreadable"); r != "" {
				t.Errorf("%s: X-Tamga-Request-Unreadable %q, want none", name, r)
			}
		}
	})
}
