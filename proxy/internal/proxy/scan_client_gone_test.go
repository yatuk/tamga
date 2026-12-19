package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yatuk/tamga/internal/config"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
)

// clientGoneScanner is a scan during which the client closes the request.
type clientGoneScanner struct{ cancel context.CancelFunc }

func (clientGoneScanner) Name() string { return "client_gone" }
func (s clientGoneScanner) Scan(ctx context.Context, _ []byte) ([]scanner.Finding, error) {
	s.cancel()
	<-ctx.Done()
	return nil, ctx.Err()
}

// An agent that gives up on a turn while it is scanned is not refused: the
// request is not forwarded, no 503 is written, and it is not logged as a
// refusal. A scan that fails with the client still there is refused as
// before (TestScanError_BlockRefusesTheRequest).
func TestScanError_ClientGoneIsNotARefusal(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registry := testRegistry()
	registry.Register(clientGoneScanner{cancel: cancel})
	pol := mustPolicy(t, scanErrorPolicy+"scan:\n  on_error: block\n")
	h := NewHandler(HandlerConfig{
		Registry:     registry,
		GetPolicy:    func() *policy.Policy { return pol },
		UpstreamURLs: map[string]*url.URL{"openai": u},
		Config:       &config.Config{},
	})
	req := httptest.NewRequest(http.MethodPost, "/openai/v1/chat/completions", strings.NewReader(benignChat)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code == http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "tamga_scan_unavailable") {
		t.Fatalf("a request the client closed was answered as refused: %d %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("the closed request reached the provider %d times", got)
	}
}
