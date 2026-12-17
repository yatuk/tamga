package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yatuk/tamga/internal/config"
	"github.com/yatuk/tamga/internal/policy"
)

const bedrockOutputPolicy = `
version: "1.0"
output_rules:
  enabled: true
  redact_on: [email]
  streaming:
    enabled: true
providers:
  allowed: [bedrock]
`

// bedrockProxy is a proxy whose Bedrock route is answered by one fixed
// response. hits counts the requests that reached it.
func bedrockProxy(t *testing.T, policyYAML, contentType string, status int, body []byte, cfg *config.Config) (proxyURL string, hits *atomic.Int32) {
	t.Helper()
	hits = new(atomic.Int32)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(upstream.Close)
	u, _ := url.Parse(upstream.URL)
	pol := mustPolicy(t, policyYAML)
	if cfg == nil {
		cfg = &config.Config{}
	}
	mux := http.NewServeMux()
	RegisterRoutes(mux, HandlerConfig{
		Registry:     testRegistry(),
		GetPolicy:    func() *policy.Policy { return pol },
		UpstreamURLs: map[string]*url.URL{"bedrock": u},
		Config:       cfg,
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, hits
}

func converse(t *testing.T, proxyURL string) (*http.Response, string) {
	t.Helper()
	body := `{"messages":[{"role":"user","content":[{"text":"hello"}]}]}`
	resp, err := http.Post(proxyURL+"/bedrock/model/anthropic.claude-3-haiku-20240307-v1:0/converse", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// The Converse API answers {"output":{"message":{"content":[{"text":...}]}}},
// a shape the output scan did not read: an address in it reached the caller.
func TestBedrockConverseAnswerIsMasked(t *testing.T) {
	answer := `{"output":{"message":{"role":"assistant","content":[{"text":"Write to jane.doe@example.com today."}]}},"stopReason":"end_turn","usage":{"inputTokens":3,"outputTokens":2,"totalTokens":5}}`
	proxyURL, _ := bedrockProxy(t, bedrockOutputPolicy, "application/json", http.StatusOK, []byte(answer), nil)
	resp, body := converse(t, proxyURL)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "jane.doe@example.com") {
		t.Fatalf("the address reached the caller: %s", body)
	}
	var got struct {
		Output struct {
			Message struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
		StopReason string `json:"stopReason"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("the answer is no longer JSON: %v: %s", err, body)
	}
	if len(got.Output.Message.Content) != 1 || got.Output.Message.Content[0].Text != "Write to [email_REDACTED] today." || got.StopReason != "end_turn" {
		t.Fatalf("answer = %s", body)
	}
}

// Bedrock's streamed answers are AWS event streams. The stream guard cannot
// read them, so with output_rules.streaming on they were forwarded unread. They
// are now refused unless output_rules.fail_open is set, as a buffered answer
// whose scan did not finish is.
func TestBedrockEventStreamIsWithheldUnlessFailOpen(t *testing.T) {
	frames := []byte("\x00\x00\x00\x10\x00\x00\x00\x00binary jane.doe@example.com frames")
	const eventStream = "application/vnd.amazon.eventstream"

	t.Run("streaming on", func(t *testing.T) {
		proxyURL, _ := bedrockProxy(t, bedrockOutputPolicy, eventStream, http.StatusOK, frames, nil)
		resp, body := converse(t, proxyURL)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if !strings.Contains(body, "tamga_scan_unavailable") || strings.Contains(body, "jane.doe") {
			t.Fatalf("body = %s", body)
		}
		if resp.Header.Get("Retry-After") == "" || resp.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("headers = %v", resp.Header)
		}
	})

	t.Run("fail_open", func(t *testing.T) {
		proxyURL, _ := bedrockProxy(t, strings.Replace(bedrockOutputPolicy, "  enabled: true\n  redact_on", "  enabled: true\n  fail_open: true\n  redact_on", 1),
			eventStream, http.StatusOK, frames, nil)
		resp, body := converse(t, proxyURL)
		if resp.StatusCode != http.StatusOK || body != string(frames) {
			t.Fatalf("status %d, body %q", resp.StatusCode, body)
		}
	})

	t.Run("streaming off", func(t *testing.T) {
		// Streamed answers are scanned only with output_rules.streaming on.
		off := strings.Replace(bedrockOutputPolicy, "  streaming:\n    enabled: true\n", "", 1)
		proxyURL, _ := bedrockProxy(t, off, eventStream, http.StatusOK, frames, nil)
		resp, body := converse(t, proxyURL)
		if resp.StatusCode != http.StatusOK || body != string(frames) {
			t.Fatalf("status %d, body %q", resp.StatusCode, body)
		}
	})

	t.Run("an error is not an event stream", func(t *testing.T) {
		proxyURL, _ := bedrockProxy(t, bedrockOutputPolicy, "application/json", http.StatusBadRequest,
			[]byte(`{"message":"The provided model identifier is invalid."}`), nil)
		resp, body := converse(t, proxyURL)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "model identifier") {
			t.Fatalf("status %d, body %s", resp.StatusCode, body)
		}
	})
}

// Once the retries are used up, a provider's 429 and 500 reach the caller as
// they are, with the headers and the body, so the client library can act on
// them. They were turned into the proxy's own 502.
func TestRoundTrip_LastRateLimitAndServerErrorPassThrough(t *testing.T) {
	for _, tt := range []struct {
		status int
		header string
		body   string
	}{
		{http.StatusTooManyRequests, "2", `{"message":"Too many requests"}`},
		{http.StatusInternalServerError, "", `{"message":"An internal server error occurred."}`},
	} {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tt.header != "" {
					w.Header().Set("Retry-After", tt.header)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			rt := &resilientTransport{
				base:       defaultStreamingTransport(),
				upstreams:  map[string]*url.URL{"bedrock": u},
				providers:  []string{"bedrock"},
				maxRetries: 1,
				breaker:    newProviderCircuitBreaker(100, 10*time.Second),
			}
			body := []byte(`{}`)
			req, _ := http.NewRequest(http.MethodPost, "http://proxy/model/m/converse", bytes.NewReader(body))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip error: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tt.status || string(got) != tt.body || resp.Header.Get("Retry-After") != tt.header {
				t.Fatalf("status %d, Retry-After %q, body %s", resp.StatusCode, resp.Header.Get("Retry-After"), got)
			}
			if hits.Load() != 2 {
				t.Fatalf("the provider was asked %d times, want the call and one retry", hits.Load())
			}
		})
	}

	// The statuses that mean the provider could not be reached stay the
	// proxy's own 502.
	t.Run("503", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		rt := &resilientTransport{
			base:      defaultStreamingTransport(),
			upstreams: map[string]*url.URL{"bedrock": u},
			providers: []string{"bedrock"},
			breaker:   newProviderCircuitBreaker(100, 10*time.Second),
		}
		req, _ := http.NewRequest(http.MethodPost, "http://proxy/model/m/converse", strings.NewReader(`{}`))
		if resp, err := rt.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
			t.Fatalf("a 503 was handed to the caller: %d", resp.StatusCode)
		}
	})
}

// The binary registers the routes with RegisterRoutes. The circuit breaker
// settings of the configuration did nothing there: the default of 3 failures
// applied whatever TAMGA_BREAKER_FAILURE_THRESHOLD said.
func TestRegisterRoutes_BreakerFollowsTheConfiguration(t *testing.T) {
	proxyURL, hits := bedrockProxy(t, bedrockOutputPolicy, "application/json", http.StatusInternalServerError,
		[]byte(`{"message":"An internal server error occurred."}`), &config.Config{BreakerFailureThreshold: 5})
	for i := 1; i <= 5; i++ {
		if resp, body := converse(t, proxyURL); resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("request %d: status %d: %s", i, resp.StatusCode, body)
		}
	}
	if hits.Load() != 5 {
		t.Fatalf("the provider was asked %d times, want 5", hits.Load())
	}
	// The sixth finds the circuit open.
	if resp, _ := converse(t, proxyURL); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("sixth request: status %d, want 502", resp.StatusCode)
	}
	if hits.Load() != 5 {
		t.Fatalf("an open circuit still reached the provider: %d", hits.Load())
	}
}

