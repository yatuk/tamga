package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A client that cancels a request it no longer needs (Cursor's agent drops
// its streams) is no failure of the provider's: the breaker stays closed and
// the next request is forwarded.
func TestResilientTransport_CancelledRequestsDoNotOpenTheBreaker(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(release)
	u, _ := url.Parse(srv.URL)
	rt := &resilientTransport{
		base:       defaultStreamingTransport(),
		upstreams:  map[string]*url.URL{"local": u},
		providers:  []string{"local"},
		maxRetries: 1,
		breaker:    newProviderCircuitBreaker(2, time.Minute),
	}
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://proxy/slow", strings.NewReader(`{}`))
		if resp, err := rt.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
		}
		cancel()
	}
	req, _ := http.NewRequest(http.MethodPost, "http://proxy/fast", strings.NewReader(`{}`))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("the breaker opened on cancelled requests: %v", err)
	}
	_ = resp.Body.Close()
}
