package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/yatuk/tamga/internal/api"
	"github.com/yatuk/tamga/internal/apikeys"
	"github.com/yatuk/tamga/internal/attachment"
	"github.com/yatuk/tamga/internal/budget"
	"github.com/yatuk/tamga/internal/cache"
	"github.com/yatuk/tamga/internal/classifier"
	"github.com/yatuk/tamga/internal/config"
	"github.com/yatuk/tamga/internal/errkind"
	"github.com/yatuk/tamga/internal/events"
	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/ratelimit"
	"github.com/yatuk/tamga/internal/scanner"
	"github.com/yatuk/tamga/internal/scanner/proximity"
	"github.com/yatuk/tamga/internal/telemetry"
	"github.com/yatuk/tamga/internal/upstream"
	"github.com/yatuk/tamga/internal/vault"
	"github.com/yatuk/tamga/internal/webhooks"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// LLM provider target URLs (path is taken from the incoming request after prefix strip).
// The Bedrock / Azure / local entries can be overridden with TAMGA_<PROVIDER>_URL env vars
// at startup (see providerBaseURL) so self-hosted and regional deployments work without code changes.
var providerURLs = map[string]*url.URL{
	"openai":    mustParseURL("https://api.openai.com"),
	"anthropic": mustParseURL("https://api.anthropic.com"),
	"gemini":    mustParseURL("https://generativelanguage.googleapis.com"),
	"azure":     mustParseURL("https://YOUR-RESOURCE.openai.azure.com"),
	"bedrock":   mustParseURL("https://bedrock-runtime.us-east-1.amazonaws.com"),
	"mistral":   mustParseURL("https://api.mistral.ai"),
	"local":     mustParseURL("http://127.0.0.1:11434"),
}

// providerBaseURL returns the concrete base URL for provider, honouring
// environment overrides so customers can point at a regional Azure
// OpenAI resource, a self-hosted Ollama/vLLM endpoint, or a VPC Bedrock
// runtime without recompiling the binary.
func providerBaseURL(provider string) *url.URL {
	override := strings.TrimSpace(envLookup("TAMGA_" + strings.ToUpper(provider) + "_URL"))
	if override != "" {
		if u, err := url.Parse(override); err == nil && u.Host != "" {
			return u
		}
	}
	if u, ok := providerURLs[provider]; ok {
		return u
	}
	return nil
}

// ProviderURLOverrides returns the routes whose upstream the operator set
// with TAMGA_<PROVIDER>_URL, as providerBaseURL would use them. A provider
// pool on such a route may point at the same host: the operator already
// trusts it.
func ProviderURLOverrides() map[string]*url.URL {
	out := map[string]*url.URL{}
	for provider := range providerURLs {
		override := strings.TrimSpace(envLookup("TAMGA_" + strings.ToUpper(provider) + "_URL"))
		if override == "" {
			continue
		}
		if u, err := url.Parse(override); err == nil && u.Host != "" {
			out[provider] = u
		}
	}
	return out
}

// envLookup exists so tests can monkey-patch env reads if needed.
var envLookup = func(k string) string { return os.Getenv(k) }

var defaultProviderBreaker = newProviderCircuitBreaker(3, 10*time.Second)

// parseURL wraps url.Parse and returns an error for invalid URLs.
// Prefer this over mustParseURL for runtime URL parsing.
func parseURL(raw string) (*url.URL, error) {
	return url.Parse(raw)
}

// mustParseURL returns the parsed URL or a nil value on error.
// Only suitable for compile-time constant URLs; for runtime parsing
// use parseURL() which returns the error explicitly.
func mustParseURL(raw string) *url.URL {
	u, _ := url.Parse(raw)
	return u
}

type HandlerConfig struct {
	Registry *scanner.Registry
	// Keys verifies X-Tamga-Key on the proxy path (optional; without it no
	// key verifies).
	Keys apikeys.Store
	// Classifier is the inline prompt-injection classifier (optional). It is
	// asked only when the policy turns it on (scan.classifier).
	Classifier *classifier.Guard
	// Topics is the classifier service's banned-topic model (optional). It
	// is asked only when the policy turns topics on.
	Topics *classifier.TopicGuard
	// GetPolicy returns the current policy (hot-reload safe).
	GetPolicy func() *policy.Policy
	RateLimit *ratelimit.Limiter
	Config    *config.Config
	// Bus publishes scan/block/hint events (optional; nil disables publishing).
	Bus *events.Bus
	// Alerts posts to the notify URLs of the policy rules a request matched
	// (optional; nil posts nothing). Saved destinations are not reached
	// through here: the same dispatcher hears of decisions on the Bus.
	Alerts *webhooks.Dispatcher
	// UpstreamURLs overrides default LLM API hosts (e.g. httptest.Server in integration tests).
	UpstreamURLs map[string]*url.URL
	// Breaker holds shared provider circuit breaker state across requests.
	Breaker *providerCircuitBreaker
	// UpstreamTransport is a shared *http.Transport used for all upstream
	// LLM provider requests. It must be created once at startup (via
	// defaultStreamingTransport) and never mutated per-request, so that
	// TCP connections and TLS sessions are reused across requests.
	UpstreamTransport *http.Transport
	// Budget tracks token + USD spend. Optional; when set, pre-request checks
	// reject traffic for orgs over their policy-configured daily caps.
	Budget *budget.Budget
	// Cache is the optional prompt→response cache (Phase 3C).
	Cache *cache.Cache
	// ScanState names what the scanners work from that is neither in the
	// policy nor fixed by the build: the patterns stored through the API
	// (optional). It goes into the cache key, so it must depend on content
	// only and be the same on every replica that scans with the same
	// patterns. It is called once per cacheable request.
	ScanState func() string
	// UpstreamRegistry holds policy-defined provider pools (FAZ2 fallback + circuit breaker).
	UpstreamRegistry *upstream.Registry
	// PricingResolver provides DB-backed USD-per-1M rates (5-min cache).
	// When nil, the proxy falls back to the hardcoded pricePer1MTokens map.
	PricingResolver PricingResolver
	// ScannerPool is the bounded WorkerPool used when ScannerPipelineMode is "workerpool".
	// May be nil for other modes.
	ScannerPool *scanner.WorkerPool
	// OutputOnlyRegistry holds scanners that should only run on response
	// bodies (output), never on request bodies (input). The code leak scanner
	// is registered here because code in prompts is expected — only leaked
	// code in LLM responses is suspicious.
	OutputOnlyRegistry *scanner.Registry
	// ScannerClient is an optional gRPC client that delegates scanning to a
	// remote scanner-service (fail-open). When nil or when Enabled() returns
	// false, the local Registry is used instead — this is the default and
	// preserves backward compatibility.
	ScannerClient *scanner.GRPCScannerClient
	// ProxyBoundRegistry holds the scanners that cannot be delegated to the
	// scanner-service because they depend on state only the proxy has: the
	// live policy (custom entities, competitors), runtime patterns, and the
	// per-request headers and audit-log projection behind operator_state.
	// When ScannerClient is in use these still run in-process and their
	// findings are merged with the remote ones. Unused otherwise — Registry
	// already contains them.
	ProxyBoundRegistry *scanner.Registry
	// VaultStore persists reversible PII tokenization mappings (encrypted at
	// rest). Nil when the vault feature is not configured; the handler also
	// keeps the mapping in a request-scoped variable, so same-process
	// round-trips work even when this is nil.
	VaultStore *vault.Store
	// Attachments reads the text of the files a request carries (the
	// analyzer's Extract call), when the policy's attachments section asks
	// for it. Nil, or an analyzer that is not reachable, makes every such
	// file an attachment_unreadable finding of category extract_failed.
	Attachments attachment.Extractor
}

// RegisterRoutes registers proxy routes on mux (health + provider prefixes).
func RegisterRoutes(mux *http.ServeMux, cfg HandlerConfig) {
	// The binary registers the routes without going through NewHandler, so the
	// circuit breaker is made here: TAMGA_BREAKER_FAILURE_THRESHOLD and
	// TAMGA_BREAKER_COOLDOWN_MS read nothing otherwise.
	if cfg.Breaker == nil {
		cfg.Breaker = newProviderCircuitBreaker(
			breakerFailureThreshold(cfg.Config),
			breakerCooldown(cfg.Config),
		)
	}
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "tamga-proxy"})
	})

	// IP allowlist middleware (KVKK/BDDK compliance). When empty, wrap is a no-op.
	var wrap func(http.HandlerFunc) http.HandlerFunc
	if cfg.Config != nil && cfg.Config.IPAllowlist != "" {
		ipMW := NewIPAllowlistMiddleware(cfg.Config.IPAllowlist, cfg.Config.TrustedProxies)
		wrap = func(h http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				ipMW(http.HandlerFunc(h)).ServeHTTP(w, r)
			}
		}
	} else {
		wrap = func(h http.HandlerFunc) http.HandlerFunc { return h }
	}

	if cfg.Config != nil && cfg.Config.KeyInPath {
		mux.HandleFunc("/k/", wrap(func(w http.ResponseWriter, r *http.Request) {
			handleKeyInPath(w, r, cfg)
		}))
	}

	mux.HandleFunc("/v1/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "openai", "", cfg)
	}))

	mux.HandleFunc("/openai/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "openai", "/openai", cfg)
	}))

	mux.HandleFunc("/anthropic/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "anthropic", "/anthropic", cfg)
	}))

	// Multi-provider routes added in Dalga 3B. Each strips the provider
	// prefix before forwarding so callers can keep using the vendor's
	// own path layout (e.g. /gemini/v1beta/models/...:generateContent).
	// TAMGA_<PROVIDER>_URL can override the upstream at startup so
	// customers can point Azure OpenAI at their own resource or swap
	// the local route between Ollama, vLLM and LM Studio.
	mux.HandleFunc("/gemini/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "gemini", "/gemini", cfg)
	}))
	mux.HandleFunc("/azure/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "azure", "/azure", cfg)
	}))
	mux.HandleFunc("/bedrock/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "bedrock", "/bedrock", cfg)
	}))
	mux.HandleFunc("/mistral/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "mistral", "/mistral", cfg)
	}))
	mux.HandleFunc("/local/", wrap(func(w http.ResponseWriter, r *http.Request) {
		handleProxy(w, r, "local", "/local", cfg)
	}))
}

// NewHandler creates the main HTTP handler that proxies LLM API calls.
// Routes (Instawork-style provider prefixes + OpenAI drop-in /v1):
//   - /v1/...           → OpenAI api.openai.com (transparent path)
//   - /openai/...       → OpenAI, "/openai" stripped
//   - /anthropic/...    → Anthropic api.anthropic.com, "/anthropic" stripped
func NewHandler(cfg HandlerConfig) http.Handler {
	if cfg.Breaker == nil {
		cfg.Breaker = newProviderCircuitBreaker(
			breakerFailureThreshold(cfg.Config),
			breakerCooldown(cfg.Config),
		)
	}
	mux := http.NewServeMux()
	RegisterRoutes(mux, cfg)
	return mux
}

func handleProxy(w http.ResponseWriter, r *http.Request, provider, stripPrefix string, cfg HandlerConfig) {
	start := time.Now()
	requestID := uuid.Must(uuid.NewV7()).String()
	requestIDShort := requestID
	if len(requestIDShort) > 8 {
		requestIDShort = requestIDShort[:8]
	}

	// preflightTokens is set during the daily token quota check and later
	// consumed by ModifyResponse to record budget for streaming responses
	// that cannot extract real usage from the provider payload.
	var preflightTokens int

	// Start a top-level span for the proxy request. When telemetry is
	// disabled this is a no-op with ~5ns overhead. The trace id is surfaced
	// on the response as X-Tamga-Trace-Id so operators can correlate logs
	// with OTLP backends.
	// OpenTelemetry GenAI semantic conventions
	// https://opentelemetry.io/docs/specs/semconv/gen-ai/
	ctx, span := telemetry.Tracer().Start(r.Context(), "proxy.request",
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("tamga.request_id", requestID),
			attribute.String("tamga.provider", provider),
			attribute.String("gen_ai.system", provider),
			attribute.String("gen_ai.operation.name", "chat"),
			attribute.String("http.method", r.Method),
			attribute.String("http.path", r.URL.Path),
			attribute.String("http.route", r.URL.Path),
		),
	)
	defer span.End()
	r = r.WithContext(ctx)
	if traceID := telemetry.TraceIDFromContext(ctx); traceID != "" {
		w.Header().Set("X-Tamga-Trace-Id", traceID)
	}

	logger := log.With().
		Str("component", "proxy").
		Str("request_id", requestID).
		Str("request_id_short", requestIDShort).
		Str("provider", provider).
		Logger()

	// A WebSocket handshake (or any protocol upgrade) would turn the request
	// into a tunnel: what crosses it after the handshake is neither scanned
	// nor logged, and the handshake itself has no body to scan. It is
	// refused, so the client sends its requests over HTTP. Codex opens a
	// WebSocket to the Responses API first and falls back on this answer.
	if isUpgradeRequest(r) {
		logger.Warn().Str("upgrade", r.Header.Get("Upgrade")).Msg("protocol upgrade refused")
		writeUpgradeRefused(w, requestID)
		return
	}

	pol := cfg.GetPolicy()
	if pol == nil {
		logger.Error().Msg("policy is nil")
		span.SetStatus(codes.Error, "policy_unavailable")
		writePolicyError(w, requestID, http.StatusServiceUnavailable, "policy_unavailable", "Tamga policy is not loaded")
		return
	}

	who, authErr, authMsg := authenticate(r, cfg)
	if authErr != "" {
		logger.Warn().Str("event", authErr).Str("client_ip", clientIP(r, trustedProxies(cfg))).Msg("proxy request refused: key")
		span.SetStatus(codes.Error, authErr)
		writePolicyError(w, requestID, http.StatusUnauthorized, authErr, authMsg)
		return
	}
	if who.verified() {
		logger = logger.With().Str("key_id", who.KeyID).Logger()
		span.SetAttributes(attribute.String("tamga.key_id", who.KeyID))
	}

	if !pol.ProviderAllowed(provider) {
		logger.Warn().Str("provider", provider).Msg("provider blocked by policy")
		span.SetStatus(codes.Error, "provider_not_allowed")
		writePolicyError(w, requestID, http.StatusForbidden, "provider_not_allowed", "Provider is not allowed by Tamga policy")
		return
	}

	// provider_accounts: the account the request uses, and the key sent in
	// place of the caller's (provider_accounts.go).
	accountKey, refused := applyProviderAccounts(w, r, pol, provider, who, requestID, logger)
	if refused != "" {
		span.SetStatus(codes.Error, refused)
		return
	}

	if cfg.Budget != nil {
		orgID := orgIDForRequest(r, cfg)
		if over, reason := cfg.Budget.Over(orgID); over {
			logger.Warn().Str("reason", reason).Str("org_id", orgID).Msg("daily budget exceeded — blocked")
			writePolicyError(w, requestID, http.StatusPaymentRequired, "budget_exceeded", "Daily "+reason+" exceeded for organisation")
			return
		}
	}

	if cfg.RateLimit != nil {
		_, rlSpan := telemetry.Tracer().Start(ctx, "rate_limit.check")
		res := cfg.RateLimit.Check(rateLimitKeyForRequest(r, who, trustedProxies(cfg)))
		if res.Limit > 0 {
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(res.Limit))
			if res.Allowed {
				w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
			} else {
				w.Header().Set("X-RateLimit-Remaining", "0")
				if res.RetryAfterS > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(res.RetryAfterS))
				}
			}
		}
		if !res.Allowed {
			switch cfg.RateLimit.ActionOnExceed() {
			case policy.ActionBlock:
				logger.Warn().Msg("rate limit exceeded — blocked")
				rlSpan.SetStatus(codes.Error, "rate_limit_exceeded")
				rlSpan.End()
				writeRateLimitJSON(w, requestID, http.StatusTooManyRequests)
				return
			case policy.ActionWarn:
				logger.Warn().Msg("rate limit exceeded — forwarding (WARN)")
			case policy.ActionLog:
				logger.Debug().Msg("rate limit exceeded — forwarding (LOG)")
			default:
				rlSpan.SetStatus(codes.Error, "rate_limit_exceeded")
				rlSpan.End()
				writeRateLimitJSON(w, requestID, http.StatusTooManyRequests)
				return
			}
		}
		rlSpan.End()
	}

	// Daily token quota check (pre-flight).
	// NOTE: rate_limit.action_on_exceed is shared between per-minute and daily
	// token enforcement. This is a known design decision — banks may want
	// per-minute=BLOCK but per-day=WARN. Splitting into separate actions
	// is deferred to a future phase.
	if cfg.RateLimit != nil {
		apiKey := rateLimitKeyForRequest(r, who, trustedProxies(cfg))
		preflightTokens = estimateRequestTokens(r)
		tokRes := cfg.RateLimit.CheckDailyTokenQuota(apiKey, preflightTokens)
		if tokRes.TokensLimit > 0 {
			w.Header().Set("X-Tamga-Tokens-Used-Today", strconv.FormatInt(tokRes.TokensUsed, 10))
			w.Header().Set("X-Tamga-Tokens-Limit", strconv.FormatInt(tokRes.TokensLimit, 10))
			if tokRes.TokensRemain > 0 {
				w.Header().Set("X-Tamga-Tokens-Remaining", strconv.FormatInt(tokRes.TokensRemain, 10))
			}
			if tokRes.ResetAtUTC != "" {
				w.Header().Set("X-Tamga-Quota-Reset", tokRes.ResetAtUTC)
			}
		}
		if !tokRes.Allowed {
			// CheckActionOnExceed mirrors the per-minute logic.
			switch cfg.RateLimit.ActionOnExceed() {
			case policy.ActionBlock:
				logger.Warn().Msg("daily token quota exceeded — blocked")
				writeDailyTokenQuotaJSON(w, requestID, tokRes)
				return
			case policy.ActionWarn:
				logger.Warn().Msg("daily token quota exceeded — forwarding (WARN)")
			case policy.ActionLog:
				logger.Debug().Msg("daily token quota exceeded — forwarding (LOG)")
			default:
				writeDailyTokenQuotaJSON(w, requestID, tokRes)
				return
			}
		}
	}

	configMax := 0
	if cfg.Config != nil {
		configMax = cfg.Config.MaxBodyBytes
	}
	maxBodyBytes := pol.ResolveMaxBodyBytes(provider, configMax)

	if r.ContentLength > 0 && r.ContentLength > int64(maxBodyBytes) {
		_ = r.Body.Close()
		logger.Warn().
			Int("max_body_bytes", maxBodyBytes).
			Int64("content_length", r.ContentLength).
			Msg("payload too large (Content-Length)")
		writeBodyTooLarge(w, requestID, int(r.ContentLength), maxBodyBytes)
		return
	}

	limited := io.LimitReader(r.Body, int64(maxBodyBytes)+1)
	body, err := io.ReadAll(limited)
	_ = r.Body.Close()
	if err != nil {
		logger.Error().Err(err).Msg("failed to read request body")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Tamga-Request-Id", requestID)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{
				"message":    "failed to read request body",
				"type":       "bad_request",
				"request_id": requestID,
			},
		})
		return
	}
	if len(body) > maxBodyBytes {
		logger.Warn().
			Int("max_body_bytes", maxBodyBytes).
			Int("actual_body_bytes", len(body)).
			Msg("payload too large")
		writeBodyTooLarge(w, requestID, len(body), maxBodyBytes)
		return
	}

	bodyDecoded := false
	if len(r.Header.Values("Content-Encoding")) > 0 {
		decoded, wasDecoded, decErr := decodeRequestBody(r.Header, body, maxBodyBytes)
		if decErr != nil {
			var tooLarge decodedTooLargeError
			switch {
			case errors.As(decErr, &tooLarge):
				logger.Warn().
					Int("max_body_bytes", maxBodyBytes).
					Int("decoded_body_bytes", tooLarge.actual).
					Msg("decoded payload too large")
				writeBodyTooLarge(w, requestID, tooLarge.actual, maxBodyBytes)
			case errors.Is(decErr, errUnsupportedContentEncoding):
				logger.Warn().
					Str("content_encoding", r.Header.Get("Content-Encoding")).
					Msg("unsupported request Content-Encoding")
				writeUnsupportedContentEncoding(w, requestID)
			default:
				logger.Warn().
					Str("content_encoding", r.Header.Get("Content-Encoding")).
					Msg("invalid compressed request body")
				writeInvalidContentEncoding(w, requestID)
			}
			return
		}
		body = decoded
		bodyDecoded = wasDecoded
	}

	w.Header().Set("X-Tamga-Max-Body-Bytes", strconv.Itoa(maxBodyBytes))
	w.Header().Set("X-Tamga-Body-Bytes", strconv.Itoa(len(body)))

	// A JSON body that two parsers can read differently cannot be scanned
	// with confidence: the provider may act on a value the scanners never saw.
	//
	// segs is set when the body is a request shape the extractor knows. The
	// scanners then read the decoded text of each message, with its role,
	// instead of the JSON bytes. Anything else is scanned raw, as before.
	var segs []extract.Segment
	// attFindings are what the policy's attachments section found about
	// the files of the request (attachments.go); judged with the scanners'.
	var attFindings []scanner.Finding
	// unreadable is why the body has content and no readable text, or empty
	// (request_unreadable.go).
	unreadable := ""
	if isJSONBody(r, body) {
		if strictErr := extract.CheckStrict(body); strictErr != nil {
			extract.RecordMalformed(strictErr.Reason)
			logger.Warn().
				Str("reason", strictErr.Reason).
				Int("offset", strictErr.Offset).
				Str("on_malformed", pol.OnMalformedJSON()).
				Msg("ambiguous JSON body")
			if pol.OnMalformedJSON() == policy.MalformedBlock {
				writeInvalidJSON(w, requestID, strictErr)
				return
			}
		} else if res, ok := extract.Extract(provider, body); ok && (len(res.Segments) > 0 || len(res.Attachments) > 0) {
			segs = res.Segments
			for _, blockType := range res.Unknown {
				extract.RecordUnknownBlock(blockType)
			}
			segs, attFindings = readAttachments(ctx, w, cfg.Attachments, pol, requestID, segs, res.Attachments)
			if len(segs) == 0 {
				// Files and nothing else to read: scanned raw, as before.
				segs = nil
			}
		}
	} else if ct := r.Header.Get("Content-Type"); extract.IsProtoContentType(ct) {
		// A protobuf body (Cursor's agent, Connect, gRPC) is read by its
		// text fields. Envelopes compressed with gzip are unpacked to be
		// read, under the body limit; another compression cannot be read and
		// is refused. A body that does not parse is scanned raw.
		res, ok, encErr := extract.ExtractProtoEncoded(body, ct, envelopeEncoding(r.Header, ct), maxBodyBytes)
		var tooLarge extract.EnvelopeTooLargeError
		switch {
		case errors.As(encErr, &tooLarge):
			logger.Warn().
				Int("max_body_bytes", maxBodyBytes).
				Int("decoded_body_bytes", tooLarge.Actual).
				Msg("decompressed Connect or gRPC messages too large")
			writeBodyTooLarge(w, requestID, tooLarge.Actual, maxBodyBytes)
			return
		case errors.Is(encErr, extract.ErrEnvelopeEncoding):
			logger.Warn().
				Str("encoding", envelopeEncoding(r.Header, ct)).
				Msg("unsupported per-message compression")
			writeUnsupportedEnvelopeEncoding(w, requestID)
			return
		}
		switch {
		case !ok:
			unreadable = scanner.RequestProtoUnparsed
		case len(res.Segments) > 0:
			segs = res.Segments
		}
	} else {
		unreadable = rawUnreadable(r.Header.Get("Content-Type"), body)
	}
	if f, ok := requestUnreadableFinding(pol, unreadable); ok {
		attFindings = append(attFindings, f)
		w.Header().Set(requestUnreadableHeader, unreadable)
	}
	if len(body) > 0 {
		scanMode := "raw"
		if segs != nil {
			scanMode = "segments"
		}
		extract.RecordScanMode(scanMode)
		w.Header().Set("X-Tamga-Scan-Mode", scanMode)
	}

	scanCtx, scanSpan := telemetry.Tracer().Start(ctx, "scanner.scan_all",
		trace.WithAttributes(
			attribute.Int("scanner.count", cfg.Registry.Count()),
			attribute.Int("body.size_bytes", len(body)),
		),
	)
	pipelineCfg := scanner.PipelineConfig{
		Mode:       scanner.PipelineMode(cfg.Config.ScannerPipelineMode),
		Timeout:    time.Duration(cfg.Config.ScannerPipelineTimeoutMs) * time.Millisecond,
		Pool:       cfg.ScannerPool,
		LoadShed:   cfg.Config.ScannerLoadShed,
		RequestCtx: buildRequestContext(r, requestID, pol),
	}
	scanWith := func(reg *scanner.Registry) ([]scanner.Finding, error) {
		if segs != nil {
			return reg.ScanSegments(scanCtx, segs, pipelineCfg)
		}
		// A body the extractor does not know is scanned as one text, and
		// its findings settled as a segment's are (scanner.ScanRaw).
		return reg.ScanRaw(scanCtx, body, pipelineCfg)
	}
	var findings []scanner.Finding
	if cfg.ScannerClient != nil && cfg.ScannerClient.Enabled() {
		if segs != nil {
			// The remote service takes one text, so it is asked once per
			// segment and each finding stays with the segment it was
			// found in. What needs more than one segment (an instruction
			// split over two, what follows from the roles) is decided
			// here, as ScanSegments does it: scanner.ScanSegmentsRemote.
			findings, err = cfg.Registry.ScanSegmentsRemote(scanCtx, segs, cfg.ScannerClient.Scan)
		} else {
			findings, err = cfg.ScannerClient.Scan(scanCtx, body)
			if err == nil {
				findings = scanner.SettleRaw(findings, body)
			}
		}
		if err != nil {
			// By kind only, here and below: an error from a scanner or from
			// the service that runs them can quote the text it was sent.
			logger.Warn().Str("error_kind", errkind.Of(err)).Msg("gRPC scanner failed, falling back to local registry")
			findings, err = scanWith(cfg.Registry)
		} else if cfg.ProxyBoundRegistry != nil && cfg.ProxyBoundRegistry.Count() > 0 {
			// The remote service only runs the stateless scanners. Policy- and
			// request-bound scanners run here, with the request context.
			local, localErr := scanWith(cfg.ProxyBoundRegistry)
			findings = append(findings, local...)
			err = localErr
		}
	} else {
		findings, err = scanWith(cfg.Registry)
	}
	findings = append(findings, attFindings...)
	scanSpan.SetAttributes(attribute.Int("scanner.findings_count", len(findings)))
	scanSpan.End()
	// scanIncomplete names why the scan did not cover the whole request, and
	// is empty when it did. A verdict that rewrites the text needs it below.
	scanIncomplete := scanner.IncompleteReason(err)
	if err != nil && r.Context().Err() != nil {
		// The client closed the request while it was being scanned (an
		// agent that gave up on a turn, or retried it). Nothing is
		// forwarded and there is nobody to answer: this is not a refusal,
		// and is not logged or counted as one.
		logger.Info().Str("reason", scanIncomplete).Msg("client closed the request during the scan; nothing forwarded")
		return
	}
	if err != nil {
		// The proxy fails open here: findings from the scanners that did run
		// are still enforced, but the caller and the operator are told the
		// verdict was reached with reduced coverage.
		logger.Error().Str("reason", scanIncomplete).Str("error_kind", errkind.Of(err)).Msg("scanner error")
		w.Header().Set("X-Tamga-Scan-Degraded", "true")
		span.SetAttributes(attribute.Bool("tamga.scan_degraded", true))
		if pol.BlockOnScanError(carriesToolContent(segs)) {
			// scan.on_error: block — a verdict reached with scanners missing
			// is not one this policy accepts.
			logger.Warn().Msg("scan incomplete and scan.on_error is block: request refused")
			writeScanUnavailable(w, requestID)
			return
		}
	}

	scanDuration := time.Since(start)
	api.ObserveScan(durationMs(scanDuration))
	logger.Debug().
		Int64("scan_ms", scanDuration.Milliseconds()).
		Int("findings", len(findings)).
		Msg("scan complete")

	// ── Proximity scoring (post-scan, pre-policy) ──────────────────────
	// Boost confidence for findings where contextual keywords appear near
	// the matched pattern (e.g. "credit card" near a 16-digit number).
	if segs != nil {
		scoreProximityBySegment(segs, findings)
	} else {
		proximity.ScoreProximity(string(body), findings)
	}

	_, polSpan := telemetry.Tracer().Start(ctx, "policy.evaluate")

	// The role that policy exceptions are evaluated with. A verified key
	// carries its own. Without one, X-Tamga-Role is an unauthenticated request
	// header, so it only counts when the operator has declared a trusted
	// gateway in front of the proxy (TAMGA_TRUST_ROLE_HEADER). Otherwise a
	// caller could claim any role and waive the rule it trips.
	userRole := who.Role
	userID := r.Header.Get("X-Tamga-User-Id")
	strictMode := false
	if cfg.Config != nil {
		strictMode = cfg.Config.StrictMode
		if !who.verified() && cfg.Config.TrustRoleHeader {
			userRole = r.Header.Get("X-Tamga-Role")
		}
	}
	if userRole == "" && r.Header.Get("X-Tamga-Role") != "" && len(pol.Exceptions) > 0 {
		logger.Warn().
			Str("event", "role_header_ignored").
			Str("claimed_role", r.Header.Get("X-Tamga-Role")).
			Msg("X-Tamga-Role ignored: set TAMGA_TRUST_ROLE_HEADER=true only behind an authenticating gateway")
	}

	var action policy.Action
	var exceptionMatches []policy.ExceptionMatch
	action, exceptionMatches = pol.EvaluateWithRole(findings, userRole, strictMode)

	// ── Inline classifier ───────────────────────────────────────────────
	// The rules are exact and fast; what they cannot do is recognise an
	// attack by its meaning. When they have not already blocked the request,
	// a local model reads the text that came from outside the application.
	// Its findings can only make the verdict stricter.
	// The scores of a shadow model, when the service runs one; recorded with
	// the request, never part of its verdict.
	var classifierRecord *events.ClassifierRecord
	var classifierScores map[int]float64
	if set, on := pol.ClassifierSettings(); on && segs != nil && action != policy.ActionBlock {
		var res classifyOutcome
		if cfg.Classifier == nil {
			res.err = errClassifierNotConfigured
		} else {
			_, clsSpan := telemetry.Tracer().Start(ctx, "classifier.score")
			res = classifySegments(ctx, cfg.Classifier, set, requestID, segs, findings)
			clsSpan.SetAttributes(attribute.Int("classifier.texts", res.asked), attribute.Int("classifier.findings", len(res.findings)))
			clsSpan.End()
		}
		classifierRecord = res.record
		classifierScores = res.scores
		switch {
		case res.err != nil && set.Shadow:
			// In shadow mode the classifier is part of no verdict: a
			// failure costs the record of this request's scores, nothing
			// more.
			logger.Warn().Str("error_kind", errkind.Of(res.err)).Msg("classifier unavailable (shadow mode: the request goes on)")
		case res.err != nil:
			// The policy asked for a second opinion and did not get one.
			scanner.RecordDegraded("classifier")
			logger.Warn().Str("error_kind", errkind.Of(res.err)).Msg("classifier unavailable")
			w.Header().Set("X-Tamga-Scan-Degraded", "classifier")
			span.SetAttributes(attribute.Bool("tamga.scan_degraded", true))
			if pol.BlockOnScanError(carriesToolContent(segs)) {
				logger.Warn().Msg("classifier unavailable and scan.on_error is block: request refused")
				polSpan.End()
				writeScanUnavailable(w, requestID)
				return
			}
		case res.partial:
			scanner.RecordDegraded("classifier_partial")
			w.Header().Set("X-Tamga-Classifier", "partial")
		case res.asked > 0:
			w.Header().Set("X-Tamga-Classifier", "ok")
		}
		if len(res.findings) > 0 {
			findings = append(findings, res.findings...)
			action, exceptionMatches = pol.EvaluateWithRole(findings, userRole, strictMode)
		}
	}

	// ── Banned topics ───────────────────────────────────────────────────
	// The operator's own list of subjects, matched by meaning. Asked, like
	// the classifier, only when nothing has blocked the request yet, under
	// a deadline of its own; a failure is a failed scan (scan.on_error).
	if set, on := pol.TopicSettings(); on && segs != nil && action != policy.ActionBlock {
		var res topicOutcome
		if cfg.Topics == nil {
			res.err = errTopicsNotConfigured
		} else {
			_, topSpan := telemetry.Tracer().Start(ctx, "classifier.topics")
			res = topicSegments(ctx, cfg.Topics, set, requestID, segs)
			topSpan.SetAttributes(attribute.Int("topics.texts", res.asked), attribute.Int("topics.findings", len(res.findings)))
			topSpan.End()
		}
		switch {
		case res.err != nil:
			scanner.RecordDegraded("topics")
			logger.Warn().Str("error_kind", errkind.Of(res.err)).Msg("topic model unavailable")
			markDegraded(w, "topics")
			span.SetAttributes(attribute.Bool("tamga.scan_degraded", true))
			if pol.BlockOnScanError(carriesToolContent(segs)) {
				logger.Warn().Msg("topic model unavailable and scan.on_error is block: request refused")
				polSpan.End()
				writeScanUnavailable(w, requestID)
				return
			}
		case res.partial:
			scanner.RecordDegraded("topics_partial")
			w.Header().Set("X-Tamga-Topics", "partial")
		case res.asked > 0:
			w.Header().Set("X-Tamga-Topics", "ok")
		}
		if len(res.findings) > 0 {
			findings = append(findings, res.findings...)
			action, exceptionMatches = pol.EvaluateWithRole(findings, userRole, strictMode)
		}
	}

	// Audit-log each applied exception.
	for _, match := range exceptionMatches {
		logger.Info().
			Str("event", "exception_applied").
			Str("rule", match.Rule).
			Str("role", match.Role).
			Str("user_id", userID).
			Str("reason", match.Reason).
			Msg("policy exception applied")
	}

	// REDACT and STRIP (and the vault's tokenisation, which runs under them)
	// rewrite the text and send the result on as the protected version. That
	// is only true when the scan read all of it. A scan that was cut short —
	// a scanner at its findings cap or out of its time budget, the deadline,
	// a scanner that failed on part of the text — leaves matches nobody
	// found, and the rewritten body would carry them unmasked next to the
	// masked ones.
	//
	// scan.on_error: pass does not cover this. It says a request may go on
	// unscanned, and be marked as such, when a scanner fails; it does not say
	// that text the policy promised to mask may go on half masked. So the
	// request is refused whatever on_error says. Masking on past the cap was
	// considered and not done: it would cover the cap only, not the budget or
	// the deadline, and it needs a second code path for one case of three.
	if scanIncomplete != "" && (action == policy.ActionRedact || action == policy.ActionStrip) {
		verb := "redact"
		if action == policy.ActionStrip {
			verb = "strip"
		}
		logger.Warn().Str("action", string(action)).Str("reason", scanIncomplete).
			Msg("scan incomplete and the verdict rewrites the text: request refused")
		scanner.RecordDegraded(verb + "_incomplete_" + scanIncomplete)
		span.SetAttributes(attribute.Bool("tamga.blocked", true))
		polSpan.SetAttributes(attribute.String("policy.action", string(action)))
		polSpan.End()
		writeRewriteIncomplete(w, requestID, scanIncomplete)
		return
	}

	// vaultMapping holds placeholder->original for reversible tokenization when
	// the vault feature is on. Kept in this request scope (the ModifyResponse
	// closure reads it) so same-process round-trips restore without Redis.
	var vaultMapping map[string]string
	vaultOn := pol != nil && pol.Vault != nil && pol.Vault.Enabled

	// The redaction is worked out here, before the action is acted on, for a
	// request scanned by segment and for one scanned raw alike. If it cannot
	// be done — a value found only in a normalised view has no position to
	// cut at, a finding under a REDACT rule is a verdict on the text and not
	// a span in it, or the rewritten body does not read back as intended —
	// the request is blocked: sending it on unredacted is the one outcome
	// REDACT must never have. See redact.go.
	actionOf := func(f scanner.Finding) policy.Action { return pol.FindingAction(f, userRole, strictMode) }
	var redactedBody []byte
	var redactTargeted []scanner.Finding
	if action == policy.ActionRedact {
		masked, mapping, targets, reason, rwErr := redactRequest(provider, body, segs, findings, actionOf, vaultOn)
		if rwErr != nil {
			// By kind: the error names a path in the body, and a path
			// holds the body's own keys.
			logger.Error().Str("error_kind", errkind.Of(rwErr)).Msg("redaction could not be applied")
		}
		if reason == "" {
			redactedBody, vaultMapping, redactTargeted = masked, mapping, targets
		}
		if reason != "" {
			logger.Warn().Str("reason", reason).Msg("REDACT not possible, blocking instead")
			scanner.RecordDegraded("redact_" + reason)
			w.Header().Set("X-Tamga-Redact-Fallback", "block:"+reason)
			action = policy.ActionBlock
		}
	}

	// STRIP is worked out here for the same reason: if the segments cannot
	// be replaced, or something else in the request needed redacting and
	// could not be, the request is blocked.
	var stripped stripResult
	if action == policy.ActionStrip {
		res, stripErr := stripSegments(provider, body, segs, findings, actionOf, pol.StripSpares, vaultOn, newFieldStripper(scanCtx, pol, cfg.Registry, pipelineCfg))
		if stripErr != nil {
			reason := stripFailure(stripErr)
			logger.Warn().Str("error_kind", errkind.Of(stripErr)).Str("reason", reason).Msg("STRIP not possible, blocking instead")
			scanner.RecordDegraded("strip_" + reason)
			w.Header().Set("X-Tamga-Strip-Fallback", "block:"+reason)
			action = policy.ActionBlock
		} else {
			stripped = res
			vaultMapping = res.mapping
		}
	}

	// ROUTE sends the request to an internal pool as written (route.go). A
	// finding whose own rule says STRIP is still stripped on the way, and
	// when that cannot be done the request is blocked, as it is without
	// ROUTE. The pool is looked up here, before anything is sent: a ROUTE
	// that cannot be carried out blocks the request, and nothing below
	// sends it to the provider instead.
	//
	// routeName is the pool the verdict named and stays set when the pool
	// could not take the request; routeFailed then says why.
	routeName, routeFailed := "", ""
	var routePool *upstream.ProviderPool
	if action == policy.ActionRoute {
		routeName = pol.RoutePool()
		strips := false
		for _, f := range findings {
			if actionOf(f) == policy.ActionStrip {
				strips = true
				break
			}
		}
		if strips && scanIncomplete != "" {
			// As for a STRIP verdict above: text is not sent stripped in part.
			logger.Warn().Str("action", string(action)).Str("reason", scanIncomplete).
				Msg("scan incomplete and the routed request was to be stripped: request refused")
			scanner.RecordDegraded("strip_incomplete_" + scanIncomplete)
			span.SetAttributes(attribute.Bool("tamga.blocked", true))
			polSpan.SetAttributes(attribute.String("policy.action", string(action)))
			polSpan.End()
			writeRewriteIncomplete(w, requestID, scanIncomplete)
			return
		}
		if strips {
			res, stripErr := stripSegments(provider, body, segs, findings, stripOnly(actionOf), pol.StripSpares, false, newFieldStripper(scanCtx, pol, cfg.Registry, pipelineCfg))
			if stripErr != nil {
				reason := stripFailure(stripErr)
				logger.Warn().Str("error_kind", errkind.Of(stripErr)).Str("reason", reason).Msg("STRIP not possible on a routed request, blocking instead")
				scanner.RecordDegraded("strip_" + reason)
				w.Header().Set("X-Tamga-Strip-Fallback", "block:"+reason)
				action = policy.ActionBlock
				routeName = ""
			} else {
				stripped = res
				body = res.body
			}
		}
		// Offline mode calls nothing, so it needs no pool.
		mock := cfg.Config != nil && cfg.Config.MockUpstream
		if action == policy.ActionRoute && !mock {
			if routePool, routeFailed = routePoolFor(cfg, provider, routeName); routePool == nil {
				logger.Warn().Str("pool", routeName).Str("reason", routeFailed).
					Msg("ROUTE not possible, blocking instead: the request is not sent to the provider")
				upstream.RecordRouteUnavailable(routeName, routeFailed)
				action = policy.ActionBlock
			} else {
				body = rewriteModel(body, routePool.Model())
			}
		}
	}

	polSpan.SetAttributes(attribute.String("policy.action", string(action)))
	polSpan.SetAttributes(attribute.Int("policy.exceptions_applied", len(exceptionMatches)))
	polSpan.End()
	applyFindingActionTaken(findings, action)
	inputRisk := scanner.CalculateRisk(findings)
	outputRisk := scanner.RiskScore{
		Level:      "none",
		Score:      0,
		Percentage: 0,
		Breakdown:  map[string]float64{},
	}
	model := extractModelFromBody(body)
	if model != "" {
		span.SetAttributes(attribute.String("gen_ai.request.model", model))
	}
	// What the response tells the proxy is collected here and goes out with
	// the request's event, which is published when the request is over.
	outcome := &requestOutcome{policyName: pol.Name, policyVersion: pol.Version, verified: who.verified(), routePool: routeName, classifier: classifierRecord}
	ctx = withOutcome(ctx, outcome)
	// A decision on the response is published from the upstream callbacks,
	// which have this context and not the request.
	ctx = withOutputEventMeta(ctx, r, model)
	// Whatever was decided, the rules that matched are told. PASS is not a
	// decision against the request, so it tells nobody.
	if action != policy.ActionPass {
		notifyRuleWebhooks(cfg, pol, r, requestID, provider, model, findings, action, inputRisk)
	}
	redactedCount := 0
	var redactedTypes []string
	vaultActive := false

	switch action {
	case policy.ActionBlock:
		primary := primaryFinding(findings)
		cats := uniqueCategories(findings)
		logger.Warn().
			Int("findings", len(findings)).
			Int64("total_ms", time.Since(start).Milliseconds()).
			Str("action", "BLOCK").
			Str("type", primary.Type).
			Str("category", primary.Category).
			Str("model", model).
			Strs("categories", cats).
			Int("input_risk", inputRisk.Percentage).
			Int("output_risk", outputRisk.Percentage).
			Str("risk_level", inputRisk.Level).
			Msg("✗ BLOCK request blocked")

		setRiskHeaders(w.Header(), inputRisk, outputRisk)
		setConfidenceHeaders(w.Header(), findings)
		if routeFailed != "" {
			// No rule blocked it: it was to be routed and could not be.
			writeRouteUnavailable(w, requestID, routeFailed)
		} else {
			writeSecurityBlock(w, requestID, findings)
		}
		span.SetAttributes(attribute.Bool("tamga.blocked", true))
		publishEvent(ctx, cfg, r, requestID, provider, body, findings, action, "request_blocked",
			durationMs(scanDuration), durationMs(time.Since(start)), inputRisk, outputRisk)
		return

	case policy.ActionRedact:
		// The body was rewritten above, and a REDACT that could not be
		// carried out became a BLOCK there: redactedBody is set here. With
		// the vault on, PII and custom entities went out as numbered
		// placeholders that are put back in the response (ModifyResponse /
		// mock path); everything else is masked for good.
		redactFindings := filterRedactFindings(redactTargeted)
		redactedCount = scanner.PlacedRedactions(redactTargeted)
		redactedTypes = uniqueRedactCategoriesInOrder(redactFindings)
		body = redactedBody
		vaultActive = len(vaultMapping) > 0
		if vaultActive && cfg.VaultStore != nil && cfg.VaultStore.Enabled() {
			if err := cfg.VaultStore.Save(scanCtx, requestID, vaultMapping); err != nil {
				logger.Warn().Err(err).Msg("vault: encrypted store save failed; using in-memory mapping")
			}
		}
		logger.Info().
			Int("findings", len(findings)).
			Int64("total_ms", time.Since(start).Milliseconds()).
			Str("action", "REDACT").
			Bool("vault", vaultActive).
			Str("model", model).
			Strs("types", redactedTypes).
			Int("input_risk", inputRisk.Percentage).
			Str("risk_level", inputRisk.Level).
			Msg("↻ REDACT content redacted")

	case policy.ActionStrip:
		body = stripped.body
		redactedCount = stripped.redacted
		vaultActive = len(vaultMapping) > 0
		if vaultActive && cfg.VaultStore != nil && cfg.VaultStore.Enabled() {
			if err := cfg.VaultStore.Save(scanCtx, requestID, vaultMapping); err != nil {
				logger.Warn().Err(err).Msg("vault: encrypted store save failed; using in-memory mapping")
			}
		}
		w.Header().Set("X-Tamga-Stripped-Count", strconv.Itoa(stripped.stripped))
		logger.Warn().
			Int("findings", len(findings)).
			Int("stripped_segments", stripped.stripped).
			Int("stripped_fields", stripped.fields).
			Int("redacted", stripped.redacted).
			Int64("total_ms", time.Since(start).Milliseconds()).
			Str("action", "STRIP").
			Str("model", model).
			Int("input_risk", inputRisk.Percentage).
			Str("risk_level", inputRisk.Level).
			Msg("✂ STRIP content removed — request forwarded")

	case policy.ActionRoute:
		// The body was prepared above: stripped where a rule says so, and
		// naming the pool's model.
		if stripped.stripped > 0 {
			w.Header().Set("X-Tamga-Stripped-Count", strconv.Itoa(stripped.stripped))
		}
		if routedModel := extractModelFromBody(body); routedModel != "" {
			model = routedModel
		}
		logger.Info().
			Int("findings", len(findings)).
			Int("stripped_segments", stripped.stripped).
			Int("stripped_fields", stripped.fields).
			Int64("total_ms", time.Since(start).Milliseconds()).
			Str("action", "ROUTE").
			Str("pool", routeName).
			Str("model", model).
			Int("input_risk", inputRisk.Percentage).
			Str("risk_level", inputRisk.Level).
			Msg("ROUTE request sent to the internal pool")

	case policy.ActionWarn:
		logger.Warn().
			Int("findings", len(findings)).
			Int64("total_ms", time.Since(start).Milliseconds()).
			Str("action", "WARN").
			Str("model", model).
			Int("input_risk", inputRisk.Percentage).
			Str("risk_level", inputRisk.Level).
			Msg("⚠ WARN security warning — request forwarded")

	case policy.ActionLog:
		logger.Debug().
			Int("findings", len(findings)).
			Str("action", "LOG").
			Msg("log-only findings — request forwarded")

	case policy.ActionPass:
		// no-op
	}

	// output_rules.prompt_leak compares the answer with the system prompt as
	// the provider gets it, before the canary below is added to it.
	leak := newPromptLeak(pol, provider, body)
	// agents.provenance (provenance.go): a request whose conversation holds
	// tool content the policy does not trust has the high-risk tool calls of
	// its answer withheld or recorded. The client is told the request is
	// tainted before the answer comes, streamed or not.
	var taint *provenanceTaint
	if set, on := pol.ProvenanceSettings(); on {
		if taint = requestTaint(set, segs, findings, classifierScores); taint != nil {
			w.Header().Set("X-Tamga-Provenance", "tainted")
		}
	}
	// agents.remote_exec (remote_exec.go): the answer's shell-like tool
	// calls are read for a command that downloads code and runs it, with
	// output_rules on or off. nil when it is off or the request offers the
	// model no tool.
	rx := remoteExecFor(r.Context(), pol, body)

	// Canary: inject a unique token into the outgoing system prompt so a later
	// appearance in the response reveals a system-prompt leak. Must happen
	// before forwarding/signing since it changes the body.
	var canaryToken string
	if pol != nil && pol.Canary.CanaryAppliesTo(provider) {
		// One token per organisation and key, not per request: a token that
		// changed every time made every request body unique, which defeated
		// the response cache and the provider's prompt cache.
		token := canaryTokenFor(cfg, orgIDForRequest(r, cfg), who.KeyID)
		if newBody, ok := injectCanary(body, provider, token); ok {
			body = newBody
			canaryToken = token
		}
	}

	// Demo-safe offline mode: never call real providers.
	if cfg.Config != nil && cfg.Config.MockUpstream {
		setRiskHeaders(w.Header(), inputRisk, outputRisk)
		setConfidenceHeaders(w.Header(), findings)
		if action == policy.ActionRoute {
			w.Header().Set(routedToHeader, routeName)
		}
		mockWriteResponse(w, r, requestID, requestIDShort, provider, action, redactedCount, redactedTypes, body, vaultMapping)
		publishEvent(ctx, cfg, r, requestID, provider, body, findings, action, "request_scanned",
			durationMs(scanDuration), durationMs(time.Since(start)), inputRisk, outputRisk)
		return
	}

	target, ok := resolveProviderTarget(provider, cfg.UpstreamURLs)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Tamga-Request-Id", requestID)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{
				"message":    "unknown provider",
				"type":       "bad_request",
				"request_id": requestID,
			},
		})
		return
	}
	// Retries stay on the provider the caller addressed. Failing over to a
	// different vendor would forward the caller's credentials (Authorization /
	// x-api-key) to a host they were not issued for, and the request path and
	// body are vendor-specific anyway. Same-vendor failover is configured
	// explicitly through providers.pools, where each endpoint has its own key.
	upstreamProviders := []string{provider}
	var providerPool *upstream.ProviderPool
	var upstreamHooks upstream.Hooks
	if cfg.UpstreamRegistry != nil {
		providerPool = cfg.UpstreamRegistry.Pool(provider)
		upstreamHooks = cfg.UpstreamRegistry.Hooks()
	}
	// A routed request has one way out: the internal pool. The route's own
	// pool and the provider's host are not used for it (resilientTransport
	// refuses to send a routed request without its pool).
	routed := action == policy.ActionRoute
	if routed {
		providerPool = routePool
	}
	// A routed request was answered by the organisation's own servers: the
	// provider's price list does not apply, and its cost is not known.
	price := func(model string, inTok, outTok int) (float64, bool) {
		if routed {
			return 0, false
		}
		return priceFor(cfg.PricingResolver, provider, model, inTok, outTok)
	}
	unpriced := func(model string) {
		if !routed {
			warnUnpriced(provider, model)
		}
	}

	// Phase 3C — the cache key, worked out once on the body that is about to
	// be sent so the lookup and the store below agree on it. It names who the
	// answer is for (see cache.Identity) and stays empty when the request may
	// not use the cache: no provider credential and no verified key, or a
	// vaulted request, whose placeholders mean something to this request only.
	cacheEnabled := cfg.Cache != nil && pol != nil && pol.Cache != nil && pol.Cache.Enabled
	cacheKey := ""
	cacheScan := ""
	// A tainted request is not answered from the cache, nor is its answer
	// stored: a hit is served without the answer being read again.
	if cacheEnabled && r.Method == http.MethodPost && !vaultActive && taint == nil {
		proxySigns := false
		if provider == "bedrock" {
			_, proxySigns = bedrockCredentials()
		}
		// The key also names the rules the answer is scanned under (see
		// cache_generation.go): pol is the policy this request was decided
		// with and its answer will be scanned with. A policy that cannot be
		// named leaves the key empty.
		identity := cfg.Cache.Identity(r, who.KeyID, proxySigns)
		if generation := policyDigest(pol); generation != "" && identity.OK() {
			cacheScan = cacheScanState(cfg)
			cacheKey = cache.Key(cache.KeyParts{
				// For an anonymous request the organisation is only a claim;
				// Verified keeps it away from every entry a key produced.
				Org:      orgIDForRequest(r, cfg),
				Verified: who.verified(),
				Identity: identity,
				Provider: provider,
				Model:    extractModelFromBody(body),
				Path:     r.URL.Path,
				Query:    r.URL.RawQuery,
				Body:     body,
				Policy:   generation,
				Scan:     cacheScan,
				Route:    routeName,
			})
		}
	}

	upCtx, upSpan := telemetry.Tracer().Start(ctx, "upstream.request",
		trace.WithSpanKind(trace.SpanKindClient),
	)
	defer upSpan.End()

	// streamDone is closed when a guarded stream's guard has finished.
	var streamDone chan struct{}
	rev := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host

			p := req.URL.Path
			if stripPrefix != "" {
				p = strings.TrimPrefix(p, stripPrefix)
				if !strings.HasPrefix(p, "/") {
					p = "/" + p
				}
			}
			req.URL.Path = p

			req.Body = io.NopCloser(bytes.NewReader(body))
			req.ContentLength = int64(len(body))
			req.Header.Del("Transfer-Encoding")
			if bodyDecoded {
				req.Header.Del("Content-Encoding")
			}
			// The answer has to be readable here: the output scan, the vault
			// and the canary all look inside it. The caller's Accept-Encoding
			// is not passed on, so the transport asks for gzip on its own
			// account and hands the answer over decoded.
			req.Header.Del("Accept-Encoding")
			// X-Tamga-* request headers are instructions to the proxy
			// (identity, operator state). They are not the provider's
			// business, so none of them leave the network.
			for name := range req.Header {
				if strings.HasPrefix(strings.ToLower(name), "x-tamga-") {
					req.Header.Del(name)
				}
			}
			req.Header.Set("X-Tamga-Request-Id", requestID)
			req.Header.Set("Content-Length", strconv.Itoa(len(body)))
			if accountKey != "" {
				setProviderCredential(req, provider, accountKey)
			}

			// Bedrock speaks SigV4, not bearer tokens, so we re-sign
			// every request with the host's IAM credentials. When
			// creds are missing we forward untouched — useful for
			// smoke tests and for customers who terminate SigV4 at a
			// VPC endpoint / AWS SigV4 sidecar.
			if provider == "bedrock" {
				if creds, ok := bedrockCredentials(); ok {
					signBedrockRequest(req, body, creds, time.Now().UTC())
				}
			}
		},
		Transport: &resilientTransport{
			base:          upstreamTransportOrDefault(cfg),
			upstreams:     cfg.UpstreamURLs,
			providers:     upstreamProviders,
			maxRetries:    maxUpstreamRetries(cfg.Config),
			breaker:       cfg.Breaker,
			providerPool:  providerPool,
			upstreamHooks: upstreamHooks,
			routed:        routed,
		},
		// Flush SSE chunks to the client promptly (OpenAI/Anthropic streaming).
		FlushInterval: 100 * time.Millisecond,
		ModifyResponse: func(resp *http.Response) error {
			upSpan.SetAttributes(
				attribute.Int("http.status_code", resp.StatusCode),
			)
			if p := resp.Header.Get("X-Tamga-Upstream-Provider"); p != "" {
				upSpan.SetAttributes(attribute.String("upstream.provider", p))
			}
			resp.Header.Set("X-Tamga-Request-Id", requestID)
			if routed {
				resp.Header.Set(routedToHeader, routeName)
			}
			resp.Header.Set("X-Tamga-Scan-Ms", strconv.FormatInt(scanDuration.Milliseconds(), 10))
			resp.Header.Set("X-Tamga-Scan-Latency-Ms", strconv.FormatInt(scanDuration.Milliseconds(), 10))
			resp.Header.Set("X-Tamga-Scanner-Version", scanner.ScannerVersion)
			setRiskHeaders(resp.Header, inputRisk, outputRisk)
			setConfidenceHeaders(resp.Header, findings)
			if (action == policy.ActionRedact || action == policy.ActionStrip) && redactedCount > 0 {
				resp.Header.Set("X-Tamga-Redacted-Count", strconv.Itoa(redactedCount))
			}
			if p := resp.Header.Get("X-Tamga-Upstream-Provider"); p != "" {
				resp.Header.Set("X-Tamga-Upstream-Provider", p)
			}
			ct := resp.Header.Get("Content-Type")
			go publishOutputScanHint(ctx, cfg, requestID, provider, ct)

			prov := ProviderFor(provider)
			// A server-sent-event stream is not collected to be worked on;
			// the stream guard does the same work as the text goes by.
			streamScan := pol != nil && pol.OutputRules != nil && pol.OutputRules.Enabled &&
				pol.OutputRules.Streaming != nil && pol.OutputRules.Streaming.Enabled
			// A Connect stream (Cursor's agent) is read by envelope, by the
			// same guard (connect_output.go).
			connectStream := isConnectStream(r.Header.Get("Content-Type"), ct) && resp.StatusCode < 300
			encoded := false
			if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
				encoded = true
			}
			// What agents.remote_exec cannot read is not kept back for it.
			// An encoded answer is refused below when the policy may block.
			rx := rx
			if resp.StatusCode >= 300 {
				rx = nil
			} else if rx != nil && (unreadableAnswer(ct) || (encoded && !rx.blocks())) {
				scanner.RecordDegraded("remote_exec_answer_unread")
				rx = nil
			}
			// agents.remote_exec reads a server-sent-event stream's tool
			// calls; a Connect stream's are not named (connect_output.go).
			rxStream := rx != nil && !connectStream && containsCI(ct, "text/event-stream")
			guardStream := (containsCI(ct, "text/event-stream") || connectStream) && resp.StatusCode < 300 &&
				(streamScan || vaultActive || canaryToken != "" || taint != nil || rxStream)
			outputOn := pol != nil && pol.OutputRules != nil && pol.OutputRules.Enabled
			// Bedrock's streamed answers are AWS event streams: binary
			// frames with the text inside base64 or JSON, which the stream
			// guard cannot read. With output_rules.streaming on, the answer
			// is not forwarded unread unless output_rules.fail_open is set,
			// as for a buffered answer whose scan did not finish.
			if streamScan && resp.StatusCode < 300 && isAWSEventStream(ct) && !pol.OutputRules.FailOpen {
				_ = resp.Body.Close()
				recordOutput(ctx, nil, policy.ActionBlock, false)
				scanner.RecordDegraded("output_unscanned")
				resp.StatusCode = http.StatusServiceUnavailable
				blockBody := outputUnscannedBody(requestID)
				resp.Body = io.NopCloser(bytes.NewReader(blockBody))
				resp.ContentLength = int64(len(blockBody))
				resp.Header.Set("Content-Type", "application/json")
				resp.Header.Set("Content-Length", strconv.Itoa(len(blockBody)))
				resp.Header.Set("X-Tamga-Output-Action", string(policy.ActionBlock))
				resp.Header.Set("Retry-After", "1")
				return nil
			}
			// An answer that arrives encoded anyway (the provider was not
			// asked to) cannot be read. When something is set to read it,
			// it is not forwarded unread.
			if encoded && (outputOn || vaultActive || canaryToken != "" || taint != nil || (rx.blocks() && !connectStream)) {
				return errUnreadableResponse
			}
			// The answer to a tainted request, and one agents.remote_exec
			// reads, is read for its tool calls even when output_rules does
			// not read answers; only for them.
			forceBuffer := vaultActive && !guardStream
			provenanceOnly := (taint != nil || rx != nil) && !outputOn && !forceBuffer && !isStreamContentType(ct) && !connectStream
			var respBody []byte
			var respBuffered bool
			// Read for agents.remote_exec alone, by a policy that cannot
			// block: nothing it does may change or delay the answer more than
			// a header needs.
			watchOnly := provenanceOnly && taint == nil && !rx.blocks() && canaryToken == ""
			brokenOff := false
			if watchOnly && geminiListStream(r.URL.Path, ct) {
				// The client reads this list as it comes: a copy is read when
				// it is over, and the request's event waits for that.
				provenanceOnly = false
				done := make(chan struct{})
				streamDone = done
				resp.Body = &answerCopy{body: resp.Body, done: func(raw []byte) {
					defer close(done)
					if raw == nil {
						scanner.RecordDegraded("remote_exec_answer_too_large")
						return
					}
					if found, act := answerRemoteExec(rx, provider, raw); len(found) > 0 {
						recordOutput(ctx, found, act, false)
						publishOutputEvent(ctx, cfg, requestID, provider, found, act, 0)
					}
				}}
			} else if watchOnly {
				respBody, resp.Body, respBuffered, brokenOff = readForCalls(resp.Body)
			} else if !connectStream {
				var errWrap error
				respBody, respBuffered, errWrap = wrapResponseForOutputScan(resp, pol, forceBuffer || provenanceOnly)
				if errWrap != nil {
					return errWrap
				}
			}
			if provenanceOnly && !respBuffered && !brokenOff {
				// Larger than an answer is read whole: it goes out unread,
				// and says so, as an answer past output_rules.buffer_bytes does.
				resp.Header.Set("X-Tamga-Output-Scan", "skipped-too-large")
				if taint != nil {
					scanner.RecordDegraded("provenance_answer_too_large")
				} else {
					scanner.RecordDegraded("remote_exec_answer_too_large")
				}
			}
			// outputClean stays true only while nothing was found in the
			// response; it gates the cache write further down.
			outputClean := true

			// Canary: force-buffer (if needed) and scan the response for the
			// injected token. Its presence means the system prompt leaked.
			if canaryToken != "" && !guardStream {
				if !respBuffered {
					raw, rerr := io.ReadAll(io.LimitReader(resp.Body, int64(canaryMaxScanBytes)+1))
					if rerr == nil {
						if len(raw) > canaryMaxScanBytes {
							// Too large to scan safely — forward intact, skip.
							resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), resp.Body))
						} else {
							_ = resp.Body.Close()
							resp.Body = io.NopCloser(bytes.NewReader(raw))
							respBody = raw
							respBuffered = true
						}
					}
				}
				if respBuffered && detectCanary(string(respBody), canaryToken) {
					leak := canaryLeakFinding()
					outputClean = false
					resp.Header.Set("X-Tamga-System-Prompt-Leak", "true")
					recordOutput(ctx, []scanner.Finding{leak}, policy.ActionBlock, false)
					go publishOutputEvent(ctx, cfg, requestID, provider, []scanner.Finding{leak}, policy.ActionBlock, 0)
					if pol.Canary != nil && pol.Canary.BlockOnLeak {
						resp.StatusCode = http.StatusForbidden
						blockBody := []byte(`{"error":{"message":"Response blocked: system prompt leak detected","type":"system_prompt_leak","request_id":"` + requestID + `"}}`)
						resp.Body = io.NopCloser(bytes.NewReader(blockBody))
						resp.ContentLength = int64(len(blockBody))
						resp.Header.Set("Content-Type", "application/json")
						resp.Header.Set("Content-Length", strconv.Itoa(len(blockBody)))
						return nil
					}
				}
			}
			// Streaming budget estimate: when the response isn't buffered
			// (SSE / NDJSON), real usage extraction isn't possible. Record
			// the pre-flight token estimate so streaming traffic counts
			// against the daily budget instead of silently bypassing it.
			if !respBuffered && cfg.Budget != nil && preflightTokens > 0 {
				orgID := orgIDForRequest(r, cfg)
				model := extractModelFromBody(body)
				// Conservative: treat all preflight tokens as input since
				// output tokens are unknown for streams.
				costUSD, priced := price(model, preflightTokens, 0)
				if !priced {
					unpriced(model)
				}
				cfg.Budget.Record(orgID, preflightTokens, costUSD)
				resp.Header.Set("X-Tamga-Tokens-Estimated", strconv.Itoa(preflightTokens))
			}
			if guardStream {
				g := newStreamGuard()
				if streamScan {
					pipeCfg := scanner.PipelineConfig{
						Mode:     scanner.PipelineMode(cfg.Config.ScannerPipelineMode),
						Timeout:  time.Duration(cfg.Config.ScannerPipelineTimeoutMs) * time.Millisecond,
						Pool:     cfg.ScannerPool,
						LoadShed: cfg.Config.ScannerLoadShed,
					}
					g.scan = func(text []byte) ([]scanner.Finding, error) {
						return scanStreamText(ctx, cfg.Registry, cfg.OutputOnlyRegistry, text, pipeCfg)
					}
					g.blocks = func(f scanner.Finding) bool {
						return pol.EvaluateOutput([]scanner.Finding{f}) == policy.ActionBlock
					}
					g.redacts = pol.OutputRedacts
					g.failOpen = pol.OutputRules.FailOpen
					if n := pol.OutputRules.Streaming.MaxBufferBytes; n > 0 {
						g.maxHeld = n
					}
					// Reasoning and tool-call arguments are scanned as what
					// they are; one tool call's arguments are kept back up
					// to what a buffered answer may be.
					g.scanSegs = withToolDestinations(pol, streamSegmentScanner(ctx, cfg.Registry, cfg.OutputOnlyRegistry, pipeCfg))
					if n := pol.OutputRules.BufferBytes; n > 0 {
						g.argsMax = n
					}
					configureStreamSchema(ctx, g, pol, body)
					if leak != nil {
						g.leak = leak
						g.leakBlocks = pol.PromptLeakBlocks
					}
					resp.Header.Set("X-Tamga-Stream-Scan", "enabled")
				}
				if vaultActive {
					g.restore = vaultMapping
				}
				g.taint = taint
				if rxStream {
					g.rx = rx
				}
				if canaryToken != "" {
					g.canary = canaryToken
					g.canaryBlocks = pol.Canary != nil && pol.Canary.BlockOnLeak
				}
				streamStart := time.Now()
				// The guard finishes on its own goroutine, just after the
				// last byte went to the client. The request's event waits
				// for it (streamDone), so it has what the guard found.
				done := make(chan struct{})
				streamDone = done
				finished := func(g *streamGuard) {
					defer close(done)
					if streamScan && g.recognised == 0 {
						// An event stream in a shape the guard has no rule
						// for went through unread.
						scanner.RecordDegraded("stream_unrecognised")
					}
					if len(g.findings) == 0 {
						if g.stopReason != "" {
							// Ended without a finding: the scanner failed, the
							// buffer filled, or the answer was too long to be
							// held to its schema. It was not read to the end,
							// and it is recorded as the buffered answer in that
							// state is.
							recordOutput(ctx, nil, policy.ActionBlock, false)
							return
						}
						if streamScan && g.recognised > 0 {
							recordOutput(ctx, nil, policy.ActionPass, true)
						}
						return
					}
					// What is recorded is what was acted on: a stream that was
					// ended, text that was masked, a high-risk tool call that
					// agents.provenance only warns about. The one finding
					// recorded without any of them is a schema mismatch the
					// policy lets through.
					act := policy.ActionPass
					switch {
					case g.stopReason != "" || g.leaked:
						act = policy.ActionBlock
					case g.redacted > 0:
						act = policy.ActionRedact
					case g.warned:
						act = policy.ActionWarn
					case g.rxLogged:
						act = policy.ActionLog
					}
					recordOutput(ctx, g.findings, act, streamScan)
					publishOutputEvent(ctx, cfg, requestID, provider, g.findings, act, time.Since(streamStart))
				}
				if connectStream {
					c := newConnectGuard(g, resp.Header.Get("Connect-Content-Encoding"))
					c.failSafe(pol, taint, streamScan)
					attachConnectGuard(resp, c, finished)
					return nil
				}
				attachStreamGuard(resp, g, finished)
				return nil
			}
			if !respBuffered && pol != nil && pol.OutputRules != nil && pol.OutputRules.Enabled &&
				pol.OutputRules.Streaming != nil && pol.OutputRules.Streaming.Enabled &&
				isStreamContentType(ct) {
				attachStreamingOutputScanner(resp, pol, cfg.Registry, cfg, provider, requestID, ctx)
				resp.Header.Set("X-Tamga-Stream-Scan", "enabled")
				return nil
			}
			// Budget tracking: extract token usage from the provider payload.
			// The same counts and cost go on the request's event, budget or not.
			if respBuffered {
				inTok, outTok := prov.ExtractUsage(respBody)
				if inTok+outTok > 0 {
					orgID := orgIDForRequest(r, cfg)
					model := extractModelFromBody(body)
					costUSD, priced := price(model, inTok, outTok)
					outcome.setUsage(inTok, outTok)
					if priced {
						outcome.setCost(costUSD)
					}
					if cfg.Budget != nil {
						cfg.Budget.Record(orgID, inTok+outTok, costUSD)
					}
					resp.Header.Set("X-Tamga-Tokens-In", strconv.Itoa(inTok))
					resp.Header.Set("X-Tamga-Tokens-Out", strconv.Itoa(outTok))
					// No header rather than a zero the client would read as free.
					if priced {
						resp.Header.Set("X-Tamga-Cost-USD", strconv.FormatFloat(costUSD, 'f', 6, 64))
					} else {
						unpriced(model)
					}
					span.SetAttributes(
						attribute.Int("gen_ai.usage.input_tokens", inTok),
						attribute.Int("gen_ai.usage.output_tokens", outTok),
						attribute.Float64("tamga.cost_usd", costUSD),
					)
				}
			}
			// outputWithheld is set when the answer was replaced by a refusal
			// that is not the 403 of an output block.
			outputWithheld := false
			// The high-risk tool calls of the answer to a tainted request
			// (agents.provenance), with the action the policy gives them.
			var provFindings []scanner.Finding
			provAction := policy.ActionPass
			if taint != nil && respBuffered && resp.StatusCode < 300 {
				if provFindings = answerProvenance(taint, provider, respBody); len(provFindings) > 0 {
					provAction = taint.set.Action
					resp.Header.Set("X-Tamga-Tool-Provenance", strings.ToLower(string(provAction)))
				}
			}
			// The tool calls of the answer that download code and run it
			// (agents.remote_exec), with the action the policy gives them.
			var rxFindings []scanner.Finding
			rxAction := policy.ActionPass
			if rx != nil && respBuffered && resp.StatusCode < 300 {
				if rxFindings, rxAction = answerRemoteExec(rx, provider, respBody); len(rxFindings) > 0 {
					resp.Header.Set(remoteExecHeader, strings.ToLower(string(rxAction)))
				}
			}
			if respBuffered && len(respBody) > 0 && !provenanceOnly {
				winMs := 0
				if pol.OutputRules != nil {
					winMs = pol.OutputRules.ScanWindowMs
				}
				if winMs <= 0 {
					winMs = 200
				}
				outPipeCfg := scanner.PipelineConfig{
					Mode:     scanner.PipelineMode(cfg.Config.ScannerPipelineMode),
					Timeout:  time.Duration(cfg.Config.ScannerPipelineTimeoutMs) * time.Millisecond,
					Pool:     cfg.ScannerPool,
					LoadShed: cfg.Config.ScannerLoadShed,
				}
				res, err := scanResponseBody(withPromptLeak(withAnswerSchema(ctx, pol, body), leak), cfg.Registry, cfg.OutputOnlyRegistry, pol, prov, respBody, winMs, outPipeCfg)
				if len(provFindings) > 0 {
					res.findings = append(res.findings, provFindings...)
					if outputActionRank(string(provAction)) > outputActionRank(string(res.action)) {
						res.action = provAction
					}
				}
				if len(rxFindings) > 0 {
					res.findings = append(res.findings, rxFindings...)
					if outputActionRank(string(rxAction)) > outputActionRank(string(res.action)) {
						res.action = rxAction
					}
				}
				if err == nil && len(res.findings) == 0 {
					recordOutput(ctx, nil, policy.ActionPass, true)
				}
				if err != nil {
					// An incomplete scan cannot vouch for the body, so it
					// is not cacheable either.
					outputClean = false
					resp.Header.Set("X-Tamga-Scan-Degraded", "true")
				}
				if err != nil && res.action != policy.ActionBlock && !(pol.OutputRules != nil && pol.OutputRules.FailOpen) {
					// The answer was not read to the end and nothing found so
					// far stops it. output_rules.fail_open decides, as it
					// does for a stream: unless it is set, an answer the scan
					// could not vouch for is not sent.
					outputWithheld = true
					recordOutput(ctx, nil, policy.ActionBlock, false)
					scanner.RecordDegraded("output_unscanned")
					resp.StatusCode = http.StatusServiceUnavailable
					blockBody := outputUnscannedBody(requestID)
					resp.Body = io.NopCloser(bytes.NewReader(blockBody))
					resp.ContentLength = int64(len(blockBody))
					resp.Header.Set("Content-Type", "application/json")
					resp.Header.Set("Content-Length", strconv.Itoa(len(blockBody)))
					resp.Header.Set("X-Tamga-Output-Action", string(policy.ActionBlock))
					resp.Header.Set("Retry-After", "1")
				} else if len(res.findings) > 0 {
					outputClean = false
					resp.Header.Set("X-Tamga-Output-Findings", strconv.Itoa(len(res.findings)))
					resp.Header.Set("X-Tamga-Output-Action", string(res.action))
					if hasPromptLeak(res.findings) {
						resp.Header.Set("X-Tamga-System-Prompt-Leak", "true")
					}
					if res.incomplete != "" {
						// The answer was to be masked and its scan was cut
						// short (scanResponseBody). An answer masked in part
						// is not sent: the client gets the same 503 a request
						// in that state gets, with the reason.
						outputWithheld = true
						resp.StatusCode = http.StatusServiceUnavailable
						blockBody := rewriteIncompleteBody(requestID, res.incomplete,
							"The scan of the response was cut short, so it could not be masked completely. It was not forwarded.")
						resp.Body = io.NopCloser(bytes.NewReader(blockBody))
						resp.ContentLength = int64(len(blockBody))
						resp.Header.Set("Content-Type", "application/json")
						resp.Header.Set("Content-Length", strconv.Itoa(len(blockBody)))
						resp.Header.Del("Content-Encoding")
						if rewriteRetryable(res.incomplete) {
							resp.Header.Set("Retry-After", "1")
						}
					} else if res.action == policy.ActionBlock {
						// Replace body with a block JSON; keep status 200→403.
						resp.StatusCode = http.StatusForbidden
						blockBody := []byte(`{"error":{"message":"Response blocked by Tamga output policy","type":"output_policy_block","request_id":"` + requestID + `"}}`)
						if provAction == policy.ActionBlock {
							blockBody = provenanceBlockBody(requestID)
						} else if rxAction == policy.ActionBlock {
							blockBody = remoteExecBlockBody(requestID)
						}
						resp.Body = io.NopCloser(bytes.NewReader(blockBody))
						resp.ContentLength = int64(len(blockBody))
						resp.Header.Set("Content-Type", "application/json")
						resp.Header.Set("Content-Length", strconv.Itoa(len(blockBody)))
					} else if res.action == policy.ActionRedact && res.redacted != nil {
						// The masked response replaces the original; the vault
						// restore below then works on the masked body.
						respBody = res.redacted
						resp.Body = io.NopCloser(bytes.NewReader(respBody))
						resp.ContentLength = int64(len(respBody))
						resp.Header.Set("Content-Length", strconv.Itoa(len(respBody)))
						resp.Header.Set("X-Tamga-Output-Redacted-Count", strconv.Itoa(res.redactedCount))
					}
					// Publish the output scan finding into the event bus.
					recordOutput(ctx, res.findings, res.action, true)
					go publishOutputEvent(ctx, cfg, requestID, provider, res.findings, res.action, res.elapsed)
				}
			}
			if provenanceOnly && len(provFindings)+len(rxFindings) > 0 {
				// output_rules does not read answers: the tool calls were the
				// one thing read in this one.
				outputClean = false
				callFindings := append(append([]scanner.Finding(nil), provFindings...), rxFindings...)
				callAction := provAction
				if outputActionRank(string(rxAction)) > outputActionRank(string(callAction)) {
					callAction = rxAction
				}
				resp.Header.Set("X-Tamga-Output-Findings", strconv.Itoa(len(callFindings)))
				resp.Header.Set("X-Tamga-Output-Action", string(callAction))
				if callAction == policy.ActionBlock {
					resp.StatusCode = http.StatusForbidden
					blockBody := provenanceBlockBody(requestID)
					if provAction != policy.ActionBlock {
						blockBody = remoteExecBlockBody(requestID)
					}
					resp.Body = io.NopCloser(bytes.NewReader(blockBody))
					resp.ContentLength = int64(len(blockBody))
					resp.Header.Set("Content-Type", "application/json")
					resp.Header.Set("Content-Length", strconv.Itoa(len(blockBody)))
				}
				recordOutput(ctx, callFindings, callAction, false)
				go publishOutputEvent(ctx, cfg, requestID, provider, callFindings, callAction, 0)
			}
			// Phase 3C — cache successful responses for later exact-match hits.
			// This runs after the output scan on purpose: a cache hit is served
			// without rescanning, so only a response that produced no output
			// findings (and no canary leak) may be stored. Never cache while
			// vaulting: respBody still holds placeholders, and caching them
			// would serve tokenized bodies on later hits. cacheKey is empty
			// for a vaulted request and for one that names no caller. A
			// compressed body is not stored either: a hit is served without
			// the Content-Encoding that would let the client read it. And
			// nothing is stored when the rules changed while the provider
			// was answering: the scan above may not have been the one the
			// key names.
			// An answer read only for its tool calls (provenanceOnly) is not
			// stored: output_rules did not read it, as it does not read one
			// that is not buffered.
			if respBuffered && !provenanceOnly && outputClean && cacheKey != "" && resp.StatusCode == http.StatusOK &&
				resp.Header.Get("Content-Encoding") == "" && cacheRulesUnchanged(cfg, pol, cacheScan) {
				// The policy's TTL is held to the ceiling here, where the
				// entry is written, whatever validation let through.
				ttl, clamped := cache.EffectiveTTL(pol.Cache.TTLSeconds)
				if clamped && cacheTTLWarned.Swap(int64(pol.Cache.TTLSeconds)) != int64(pol.Cache.TTLSeconds) {
					log.Warn().Str("component", "proxy").
						Int("ttl_seconds", pol.Cache.TTLSeconds).
						Int("ceiling_seconds", int(cache.MaxTTL/time.Second)).
						Msg("cache.ttl_seconds is above the ceiling; entries are kept for the ceiling")
				}
				cfg.Cache.Set(&cache.Entry{
					Key:         cacheKey,
					Provider:    provider,
					Model:       extractModelFromBody(body),
					Body:        append([]byte(nil), respBody...),
					ContentType: resp.Header.Get("Content-Type"),
					TTL:         ttl,
				})
			}
			// Vault restore: swap placeholders back to originals before the
			// response reaches the client. Skipped when an output-policy block
			// already replaced the body with a 403, or the answer was withheld:
			// restoring would put the original answer back in its place.
			if vaultActive && respBuffered && resp.StatusCode != http.StatusForbidden && !outputWithheld {
				mapping := vaultMapping
				if len(mapping) == 0 && cfg.VaultStore != nil && cfg.VaultStore.Enabled() {
					if loaded, lerr := cfg.VaultStore.Load(ctx, requestID); lerr == nil {
						mapping = loaded
					}
				}
				if len(mapping) > 0 {
					restored := vault.Restore(respBody, mapping)
					resp.Body = io.NopCloser(bytes.NewReader(restored))
					resp.ContentLength = int64(len(restored))
					resp.Header.Set("Content-Length", strconv.Itoa(len(restored)))
					resp.Header.Set("X-Tamga-Vault", "restored")
				}
				if cfg.VaultStore != nil {
					cfg.VaultStore.Delete(ctx, requestID)
				}
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			upSpan.RecordError(err)
			upSpan.SetStatus(codes.Error, err.Error())
			log.Error().Err(err).Str("component", "proxy").Str("request_id", requestID).Msg("upstream proxy error")
			if routed {
				// No endpoint of the internal pool gave an answer. The
				// request stops here; it is not sent to the provider.
				routeFailed = upstream.RouteUpstream
				upstream.RecordRouteUnavailable(routeName, routeFailed)
				writeRouteUnavailable(rw, requestID, routeFailed)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			rw.Header().Set("X-Tamga-Request-Id", requestID)
			rw.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(rw).Encode(map[string]interface{}{
				"error": map[string]interface{}{
					"message":    "Upstream LLM request failed",
					"type":       "upstream_error",
					"request_id": requestID,
				},
			})
		},
	}

	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}

	// Phase 3C — exact-match cache. Only safe for non-streaming POSTs that
	// actually produced a successful body on first sight. The key is the one
	// worked out above: who the answer is for, where it was asked and the body
	// as forwarded.
	cacheStatus := ""
	if cacheEnabled {
		// The event says when the cache was not consulted. The header keeps
		// its two values: a caller is told "hit" or "miss" and nothing else.
		cacheStatus = "bypass"
		if cacheKey != "" {
			cacheStatus = "miss"
			if entry, ok := cfg.Cache.Get(cacheKey); ok {
				w.Header().Set("X-Tamga-Request-Id", requestID)
				w.Header().Set("X-Tamga-Cache", "hit")
				if routed {
					// The entry was stored under this pool (cache.KeyParts.Route).
					w.Header().Set(routedToHeader, routeName)
				}
				w.Header().Set("X-Tamga-Scan-Ms", strconv.FormatInt(scanDuration.Milliseconds(), 10))
				w.Header().Set("X-Tamga-Scan-Latency-Ms", strconv.FormatInt(scanDuration.Milliseconds(), 10))
				w.Header().Set("X-Tamga-Scanner-Version", scanner.ScannerVersion)
				// What the input scan decided is said on a hit as it is on
				// a forwarded request.
				setRiskHeaders(w.Header(), inputRisk, outputRisk)
				setConfidenceHeaders(w.Header(), findings)
				if (action == policy.ActionRedact || action == policy.ActionStrip) && redactedCount > 0 {
					w.Header().Set("X-Tamga-Redacted-Count", strconv.Itoa(redactedCount))
				}
				if entry.ContentType != "" {
					w.Header().Set("Content-Type", entry.ContentType)
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(entry.Body)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(entry.Body)
				logger.Info().
					Str("cache", "hit").
					Int64("total_ms", time.Since(start).Milliseconds()).
					Int("findings", len(findings)).
					Str("action", string(action)).
					Str("model", model).
					Msg("served from cache")
				// A hit is a request like any other to the request log, the
				// dashboard and the alerts: same event, marked as a hit. No
				// provider was called and the budget is not charged, so its
				// cost is zero; the entry does not keep the tokens of the
				// answer it holds, so those stay unknown.
				outcome.setCost(0)
				publishEvent(withCacheStatus(ctx, "hit"), cfg, r, requestID, provider, body, findings, action, "request_scanned",
					durationMs(scanDuration), durationMs(time.Since(start)), inputRisk, outputRisk)
				return
			}
		}
		if r.Method == http.MethodPost {
			w.Header().Set("X-Tamga-Cache", "miss")
		}
	}

	rev.ServeHTTP(w, r.WithContext(upCtx))
	total := time.Since(start)
	if streamDone != nil {
		// The guard's goroutine has only its last step left; the wait is
		// bounded in case the upstream body is slow to let go.
		select {
		case <-streamDone:
		case <-time.After(streamOutcomeWait):
		}
	}

	logger.Info().
		Int64("total_ms", time.Since(start).Milliseconds()).
		Int("findings", len(findings)).
		Str("action", string(action)).
		Str("model", model).
		Int("input_risk", inputRisk.Percentage).
		Int("output_risk", outputRisk.Percentage).
		Str("risk_level", inputRisk.Level).
		Msg(requestLogMessage(action))

	eventType := "request_scanned"
	if routed && routeFailed != "" {
		// The pool did not answer and the request was stopped: it is
		// recorded as the block it was.
		action, eventType = policy.ActionBlock, "request_blocked"
		applyFindingActionTaken(findings, action)
		span.SetAttributes(attribute.Bool("tamga.blocked", true))
	}
	publishEvent(withCacheStatus(ctx, cacheStatus), cfg, r, requestID, provider, body, findings, action, eventType,
		durationMs(scanDuration), durationMs(total), inputRisk, outputRisk)
}

type resilientTransport struct {
	base       *http.Transport
	upstreams  map[string]*url.URL
	providers  []string
	maxRetries int
	breaker    *providerCircuitBreaker

	providerPool  *upstream.ProviderPool
	upstreamHooks upstream.Hooks
	// routed marks a request a ROUTE verdict sends to an internal pool. It
	// goes through providerPool or not at all.
	routed bool
}

func (t *resilientTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t == nil || t.base == nil {
		return nil, errors.New("resilient transport not initialized")
	}
	if t.routed && (t.providerPool == nil || !t.providerPool.Internal()) {
		return nil, errors.New("routed request without an internal pool")
	}
	if t.providerPool != nil {
		retries := t.maxRetries
		if retries < 0 {
			retries = 0
		}
		origBody := []byte(nil)
		if req.GetBody != nil {
			rc, err := req.GetBody()
			if err == nil && rc != nil {
				origBody, _ = io.ReadAll(rc)
				_ = rc.Close()
			}
		}
		// A pool's endpoints come from the policy, so the pool connects through
		// its own guarded transport, not t.base.
		return t.providerPool.RoundTrip(req.Context(), req, origBody, retries, t.upstreamHooks)
	}
	if len(t.providers) == 0 {
		t.providers = []string{"openai"}
	}
	if t.breaker == nil {
		t.breaker = defaultProviderBreaker
	}

	retries := t.maxRetries
	if retries < 0 {
		retries = 0
	}

	origBody := []byte(nil)
	if req.GetBody != nil {
		rc, err := req.GetBody()
		if err == nil && rc != nil {
			origBody, _ = io.ReadAll(rc)
			_ = rc.Close()
		}
	}

	var lastErr error
	for providerIdx, p := range t.providers {
		target, ok := resolveProviderTarget(p, t.upstreams)
		if !ok {
			continue
		}
		if !t.breaker.allow(p) {
			continue
		}
		for attempt := 0; attempt <= retries; attempt++ {
			attemptReq := req.Clone(req.Context())
			attemptReq.URL = cloneURL(req.URL)
			attemptReq.URL.Scheme = target.Scheme
			attemptReq.URL.Host = target.Host
			attemptReq.Host = target.Host
			attemptReq.Header = req.Header.Clone()
			attemptReq.Header.Set("X-Tamga-Upstream-Provider", p)
			if origBody != nil {
				attemptReq.Body = io.NopCloser(bytes.NewReader(origBody))
				attemptReq.ContentLength = int64(len(origBody))
			}

			resp, err := t.base.RoundTrip(attemptReq)
			if err != nil && req.Context().Err() != nil {
				// The caller went away (a client that cancels a stream it
				// no longer needs): no fault of the provider's, and no
				// reason to open its breaker or try again.
				return nil, err
			}
			if err != nil {
				lastErr = err
				t.breaker.failure(p)
				if attempt < retries {
					upstream.SleepRetryJitter(req.Context(), attempt)
					continue
				}
				break
			}

			resp.Header.Set("X-Tamga-Upstream-Provider", p)
			if isRetryableStatus(resp.StatusCode) {
				lastErr = errors.New("retryable upstream status: " + strconv.Itoa(resp.StatusCode))
				t.breaker.failure(p)
				if attempt >= retries && passesThroughStatus(resp.StatusCode) {
					// The last answer is the caller's to see: it says what
					// the provider said (a rate limit, with its Retry-After,
					// or its own error) and the client library acts on it.
					return resp, nil
				}
				_ = resp.Body.Close()
				if attempt < retries {
					upstream.SleepRetryJitter(req.Context(), attempt)
					continue
				}
				break
			}

			t.breaker.success(p)
			return resp, nil
		}

		_ = providerIdx
	}

	if lastErr == nil {
		lastErr = errors.New("upstream unavailable")
	}
	return nil, lastErr
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusInternalServerError ||
		code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

// passesThroughStatus reports whether the provider's own answer is handed to
// the caller once the retries are used up: a rate limit and the provider's
// internal error. The other retryable statuses (502, 503, 504) mean the
// provider could not be reached, and the caller is told so with the proxy's
// own 502.
func passesThroughStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusInternalServerError
}

func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return &url.URL{}
	}
	uu := *u
	return &uu
}

func maxUpstreamRetries(cfg *config.Config) int {
	if cfg == nil {
		return 1
	}
	if cfg.UpstreamMaxRetries < 0 {
		return 0
	}
	return cfg.UpstreamMaxRetries
}

func breakerFailureThreshold(cfg *config.Config) int {
	if cfg == nil || cfg.BreakerFailureThreshold < 1 {
		return 3
	}
	return cfg.BreakerFailureThreshold
}

func breakerCooldown(cfg *config.Config) time.Duration {
	if cfg == nil || cfg.BreakerCooldownMs <= 0 {
		return 10 * time.Second
	}
	return time.Duration(cfg.BreakerCooldownMs) * time.Millisecond
}

func resolveProviderTarget(provider string, overrides map[string]*url.URL) (*url.URL, bool) {
	if overrides != nil {
		if u, ok := overrides[provider]; ok && u != nil {
			return u, true
		}
	}
	if u := providerBaseURL(provider); u != nil {
		return u, true
	}
	return nil, false
}

type providerCircuitBreaker struct {
	mu             sync.Mutex
	failThreshold  int
	cooldown       time.Duration
	providerStates map[string]providerBreakerState
}

type providerBreakerState struct {
	failures     int
	openUntil    time.Time
	halfOpenProb bool
}

func newProviderCircuitBreaker(threshold int, cooldown time.Duration) *providerCircuitBreaker {
	if threshold < 1 {
		threshold = 1
	}
	if cooldown <= 0 {
		cooldown = 5 * time.Second
	}
	return &providerCircuitBreaker{
		failThreshold:  threshold,
		cooldown:       cooldown,
		providerStates: map[string]providerBreakerState{},
	}
}

func (b *providerCircuitBreaker) allow(provider string) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.providerStates[provider]
	if !ok {
		return true
	}
	if st.openUntil.IsZero() {
		return !st.halfOpenProb
	}
	if time.Now().After(st.openUntil) {
		st.openUntil = time.Time{}
		st.failures = 0
		st.halfOpenProb = true
		b.providerStates[provider] = st
		return true
	}
	return false
}

func (b *providerCircuitBreaker) failure(provider string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.providerStates[provider]
	st.failures++
	st.halfOpenProb = false
	if st.failures >= b.failThreshold {
		st.openUntil = time.Now().Add(b.cooldown)
	}
	b.providerStates[provider] = st
}

func (b *providerCircuitBreaker) success(provider string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.providerStates[provider] = providerBreakerState{failures: 0, openUntil: time.Time{}, halfOpenProb: false}
}

func requestLogMessage(a policy.Action) string {
	switch a {
	case policy.ActionPass:
		return "✓ PASS request proxied"
	case policy.ActionRoute:
		return "ROUTE request answered by the internal pool"
	case policy.ActionRedact:
		return "↻ REDACT request proxied"
	case policy.ActionStrip:
		return "✂ STRIP request proxied"
	case policy.ActionWarn:
		return "⚠ WARN request proxied"
	case policy.ActionLog:
		return "LOG request proxied"
	case policy.ActionBlock:
		return "✗ BLOCK request proxied"
	default:
		return "request proxied"
	}
}

func primaryFinding(findings []scanner.Finding) scanner.Finding {
	if len(findings) == 0 {
		return scanner.Finding{}
	}
	best := findings[0]
	for _, f := range findings[1:] {
		if f.Confidence > best.Confidence {
			best = f
		}
	}
	return best
}

func uniqueCategories(findings []scanner.Finding) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range findings {
		if f.Category == "" {
			continue
		}
		if _, ok := seen[f.Category]; ok {
			continue
		}
		seen[f.Category] = struct{}{}
		out = append(out, f.Category)
	}
	sort.Strings(out)
	return out
}

// scoreProximityBySegment runs proximity scoring inside each segment, where
// a finding's position and its neighbouring words are in the same text.
func scoreProximityBySegment(segs []extract.Segment, findings []scanner.Finding) {
	bySeg := map[int][]int{}
	for i, f := range findings {
		if f.Placed() && f.Seg >= 0 && f.Seg < len(segs) {
			bySeg[f.Seg] = append(bySeg[f.Seg], i)
		}
	}
	for seg, idxs := range bySeg {
		sub := make([]scanner.Finding, len(idxs))
		for j, i := range idxs {
			sub[j] = findings[i]
		}
		proximity.ScoreProximity(segs[seg].Text, sub)
		for j, i := range idxs {
			findings[i] = sub[j]
		}
	}
}

// filterRedactFindings orders the findings a REDACT masked (redactTargets)
// by position, for the log line that names their kinds.
func filterRedactFindings(findings []scanner.Finding) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range findings {
		if scanner.MaskableType(f.Type) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartPos < out[j].StartPos })
	return out
}

func uniqueRedactCategoriesInOrder(redactFindings []scanner.Finding) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range redactFindings {
		if f.Category == "" {
			continue
		}
		if _, ok := seen[f.Category]; ok {
			continue
		}
		seen[f.Category] = struct{}{}
		out = append(out, f.Category)
	}
	return out
}

func mockWriteResponse(w http.ResponseWriter, r *http.Request, requestID, requestIDShort, provider string, action policy.Action, redactedCount int, redactedTypes []string, body []byte, vaultMapping map[string]string) {
	// Make sure clients still receive a syntactically correct response format.
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.Header().Set("X-Tamga-Scan-Ms", "0")
	w.Header().Set("X-Tamga-Scan-Latency-Ms", "0")
	if action == policy.ActionRedact && redactedCount > 0 {
		w.Header().Set("X-Tamga-Redacted-Count", strconv.Itoa(redactedCount))
	}

	// When the vault is active, the assistant text echoes the placeholders the
	// provider would have seen; restore then swaps them back so the caller
	// observes the full round-trip (placeholder out, original in).
	assistantText := "Bu bir test yanıtıdır."
	if len(vaultMapping) > 0 {
		assistantText = "Alınan referanslar: " + mockVaultEcho(vaultMapping)
		w.Header().Set("X-Tamga-Vault", "restored")
	}

	// Anthropic-compatible response for /anthropic/v1/messages demo.
	if provider == "anthropic" {
		_ = r
		model := extractModelFromBody(body)
		if model == "" {
			model = "claude-sonnet-4-20250514"
		}
		resp := map[string]interface{}{
			"type":        "message",
			"id":          "mock-" + requestIDShort,
			"role":        "assistant",
			"model":       model,
			"stop_reason": "end_turn",
			"content": []map[string]interface{}{
				{"type": "text", "text": assistantText},
			},
		}
		mockEncode(w, resp, vaultMapping)
		return
	}

	// OpenAI fallback.
	_ = redactedTypes
	w.WriteHeader(http.StatusOK)
	resp := map[string]interface{}{
		"mock":       true,
		"request_id": requestID,
		"choices": []map[string]interface{}{
			{"message": map[string]interface{}{"role": "assistant", "content": assistantText}},
		},
	}
	mockEncode(w, resp, vaultMapping)
}

// mockEncode marshals resp, restores any vault placeholders, and writes it.
func mockEncode(w http.ResponseWriter, resp map[string]interface{}, vaultMapping map[string]string) {
	data, err := json.Marshal(resp)
	if err != nil {
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	if len(vaultMapping) > 0 {
		data = vault.Restore(data, vaultMapping)
	}
	_, _ = w.Write(data)
}

// mockVaultEcho renders the placeholder tokens in a stable order so the demo
// output is deterministic.
func mockVaultEcho(vaultMapping map[string]string) string {
	tokens := make([]string, 0, len(vaultMapping))
	for tok := range vaultMapping {
		tokens = append(tokens, tok)
	}
	sort.Strings(tokens)
	return strings.Join(tokens, ", ")
}

func writePolicyError(w http.ResponseWriter, requestID string, code int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"message":    msg,
			"type":       typ,
			"request_id": requestID,
		},
	})
}

// isJSONBody reports whether the request claims to carry JSON. Uploads
// (multipart audio, files) and bodiless requests are left to their own rules.
// A missing Content-Type counts when the body opens like JSON, so leaving the
// header off is not a way around the check.
func isJSONBody(r *http.Request, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if ct == "" {
		for _, c := range body {
			switch c {
			case ' ', '\t', '\r', '\n':
				continue
			case '{', '[':
				return true
			}
			return false
		}
		return false
	}
	return strings.HasPrefix(ct, "application/json") || strings.Contains(ct, "+json")
}

// writeInvalidJSON refuses an ambiguous body. The key name is reported; its
// value is not, so the response never echoes request content.
func writeInvalidJSON(w http.ResponseWriter, requestID string, e *extract.StrictError) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "tamga_invalid_json",
			"message":    "Request body is ambiguous JSON: " + e.Error(),
			"type":       "invalid_request_error",
			"reason":     e.Reason,
			"request_id": requestID,
		},
	})
}

// writeScanUnavailable refuses a request whose scan did not complete. It is
// a 503: nothing is wrong with the request, and sending it again may work.
func writeScanUnavailable(w http.ResponseWriter, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "tamga_scan_unavailable",
			"message":    "The security scan could not be completed and the policy does not allow forwarding without it.",
			"type":       "service_unavailable",
			"request_id": requestID,
		},
	})
}

// outputUnscannedBody is the body sent in place of an answer whose scan did
// not finish, when output_rules.fail_open is not set. It has the shape and
// the code of writeScanUnavailable's.
func outputUnscannedBody(requestID string) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "tamga_scan_unavailable",
			"message":    "The scan of the response could not be completed and output_rules.fail_open is not set. The response was not forwarded.",
			"type":       "service_unavailable",
			"request_id": requestID,
		},
	})
	return append(b, '\n')
}

// rewriteIncompleteCode is the error code of a request or an answer that was
// to be masked and was not sent, because the scan behind the masking did not
// reach the end of the text.
const rewriteIncompleteCode = "tamga_redaction_incomplete"

// rewriteIncompleteBody is the body of that refusal. It has the shape of
// writeScanUnavailable's, with its own code and the reason the scan stopped
// (scanner.IncompleteReason).
func rewriteIncompleteBody(requestID, reason, message string) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       rewriteIncompleteCode,
			"message":    message,
			"type":       "service_unavailable",
			"reason":     reason,
			"request_id": requestID,
		},
	})
	return append(b, '\n')
}

// rewriteRetryable reports whether sending the same text again can end
// differently. Past the findings cap it cannot: the text has that many
// matches every time.
func rewriteRetryable(reason string) bool { return reason != scanner.IncompleteFindingsCap }

// writeRewriteIncomplete refuses a request the policy would have masked or
// stripped on a scan that was cut short. It is a 503 like the other refusal
// of an incomplete scan, and is sent whatever scan.on_error says.
func writeRewriteIncomplete(w http.ResponseWriter, requestID, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	if rewriteRetryable(reason) {
		w.Header().Set("Retry-After", "1")
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write(rewriteIncompleteBody(requestID, reason,
		"The security scan was cut short, so the request could not be masked completely. It was not forwarded."))
}

func writeBodyTooLarge(w http.ResponseWriter, requestID string, actualBytes, limitBytes int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.Header().Set("X-Tamga-Max-Body-Bytes", strconv.Itoa(limitBytes))
	w.Header().Set("X-Tamga-Actual-Body-Bytes", strconv.Itoa(actualBytes))
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	msg := "Request body exceeds maximum allowed size of " + strconv.Itoa(limitBytes) + " bytes"
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"code":       "body_too_large",
			"message":    msg,
			"type":       "payload_too_large",
			"request_id": requestID,
		},
	})
}

func writeSecurityBlock(w http.ResponseWriter, requestID string, findings []scanner.Finding) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"message":        "Request blocked by Tamga security policy",
			"type":           "security_violation",
			"request_id":     requestID,
			"findings_count": len(findings),
			"findings":       findings,
		},
	})
}

func writeRateLimitJSON(w http.ResponseWriter, requestID string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"message":    "Rate limit exceeded",
			"type":       "rate_limit_exceeded",
			"request_id": requestID,
		},
	})
}

func writeDailyTokenQuotaJSON(w http.ResponseWriter, requestID string, res ratelimit.DailyTokenResult) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Tamga-Request-Id", requestID)
	if res.RetryAfterS > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(res.RetryAfterS))
	}
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{
			"message":        "Daily token quota exceeded",
			"type":           "token_quota_exceeded",
			"request_id":     requestID,
			"tokens_used":    res.TokensUsed,
			"tokens_limit":   res.TokensLimit,
			"quota_reset_at": res.ResetAtUTC,
		},
	})
}

// estimateRequestTokens returns a rough token count from the request body.
// Falls back to word-count heuristics; real tokenisation (tiktoken) is a
// future-phase improvement noted in the roadmap.
func estimateRequestTokens(r *http.Request) int {
	if r.Body == nil {
		return 0
	}
	// Read a copy of the body for estimation (the handler already reads
	// the body into a buffer, so this is a best-effort pre-flight check).
	// For typical requests, content-length / 4 gives a reasonable estimate.
	cl := r.ContentLength
	if cl > 0 {
		// Rough heuristic: 1 token ≈ 4 characters in English / 2 chars in TR
		return int(cl / 3) // middle-ground estimate
	}
	return 0
}

func extractAPIKey(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-API-Key")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("X-Api-Key")); v != "" {
		return v
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") && len(auth) >= 7 {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

// trustedProxies returns the configured trusted proxy ranges, if any.
func trustedProxies(cfg HandlerConfig) []*net.IPNet {
	if cfg.Config == nil {
		return nil
	}
	return cfg.Config.TrustedProxies
}

// upstreamTransportOrDefault returns the shared transport from config, or
// creates a one-off transport for tests that don't wire UpstreamTransport.
func upstreamTransportOrDefault(cfg HandlerConfig) *http.Transport {
	if cfg.UpstreamTransport != nil {
		return cfg.UpstreamTransport
	}
	return defaultStreamingTransport()
}

// DefaultUpstreamTransport creates the canonical shared *http.Transport
// for upstream LLM provider connections. Callers must create it once at
// startup and pass it into HandlerConfig.UpstreamTransport — never call
// this per-request.
func DefaultUpstreamTransport() *http.Transport {
	return defaultStreamingTransport()
}

func defaultStreamingTransport() *http.Transport {
	return &http.Transport{
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// Long-lived streams: do not abort while response headers are slow to arrive.
		ResponseHeaderTimeout: 0,
	}
}

// notifyRuleWebhooks queues an alert for the notify URLs of every rule the
// findings matched, whatever the rule's action and whatever was decided. It
// does not wait: the dispatcher's queue is bounded and drops when full.
//
// The alert names the request and the kinds of finding. It carries no text
// from the request and no finding's match.
func notifyRuleWebhooks(cfg HandlerConfig, pol *policy.Policy, r *http.Request, requestID, provider, model string, findings []scanner.Finding, action policy.Action, inputRisk scanner.RiskScore) {
	if cfg.Alerts == nil || pol == nil {
		return
	}
	urls := pol.NotifyURLsForFindings(findings)
	if len(urls) == 0 {
		return
	}
	a := webhooks.Alert{
		RequestID: requestID,
		Timestamp: time.Now().UTC(),
		OrgID:     orgIDForRequest(r, cfg),
		Provider:  provider,
		Model:     model,
		Action:    string(action),
		Direction: "input",
		EventType: "rule_notify",
		InputRisk: inputRisk.Percentage,
		Findings:  webhooks.AlertFindings(findings),
	}
	if r != nil {
		a.UserID = r.Header.Get("X-Tamga-User-Id")
	}
	cfg.Alerts.NotifyURLs(urls, a)
}

// errUnreadableResponse stops an encoded upstream answer from being forwarded
// past a check that could not look inside it.
var errUnreadableResponse = errors.New("upstream response is encoded and cannot be scanned")

const maxEventBodyBytes = 65536

// streamOutcomeWait is how long a request's event waits, after the response
// was relayed, for the stream guard to say what it found.
const streamOutcomeWait = 2 * time.Second

func setRiskHeaders(h http.Header, in, out scanner.RiskScore) {
	if h == nil {
		return
	}
	h.Set("X-Tamga-Input-Risk", strconv.Itoa(in.Percentage))
	h.Set("X-Tamga-Output-Risk", strconv.Itoa(out.Percentage))
	level := in.Level
	if level == "" {
		level = "none"
	}
	h.Set("X-Tamga-Risk-Level", level)
}

func setConfidenceHeaders(h http.Header, findings []scanner.Finding) {
	if h == nil || len(findings) == 0 {
		return
	}
	// Consumed by the k6 workloads and adversarial suites to detect scans
	// that fired without blocking (WARN/LOG actions forward the request).
	h.Set("X-Tamga-Findings-Count", strconv.Itoa(len(findings)))
	best := primaryFinding(findings)
	if best.ConfidenceScore != nil {
		h.Set("X-Tamga-Confidence-Score", strconv.Itoa(best.ConfidenceScore.Total))
		parts := make([]string, 0, 4)
		b := best.ConfidenceScore.Breakdown
		if b.Format > 0 {
			parts = append(parts, "format+"+strconv.Itoa(b.Format))
		}
		if b.Algorithm > 0 {
			parts = append(parts, "algorithm+"+strconv.Itoa(b.Algorithm))
		}
		if b.Database > 0 {
			parts = append(parts, "database+"+strconv.Itoa(b.Database))
		}
		if b.Context > 0 {
			parts = append(parts, "context+"+strconv.Itoa(b.Context))
		}
		if len(parts) > 0 {
			h.Set("X-Tamga-Confidence-Breakdown", strings.Join(parts, ","))
		}
		reason := best.Category + " " + best.ConfidenceScore.Reasoning
		h.Set("X-Tamga-Action-Reason", reason)
		return
	}
	legacy := int(best.Confidence * 100)
	if legacy < 0 {
		legacy = 0
	}
	if legacy > 100 {
		legacy = 100
	}
	h.Set("X-Tamga-Confidence-Score", strconv.Itoa(legacy))
}

// buildRequestContext assembles the per-request operator-state context from
// request headers (jugeni-contracts v1) and the policy's freshness default.
// Consumed by scanners implementing scanner.ContextualScanner.
func buildRequestContext(r *http.Request, requestID string, pol *policy.Policy) *scanner.RequestContext {
	reqCtx := &scanner.RequestContext{
		RequestId:  requestID,
		OperatorId: strings.TrimSpace(r.Header.Get("X-Tamga-Operator-Id")),
	}
	if v := r.Header.Get("X-Tamga-Active-Decisions"); v != "" {
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				reqCtx.ActiveDecisionIds = append(reqCtx.ActiveDecisionIds, id)
			}
		}
	}
	if v := r.Header.Get("X-Tamga-Last-Verifiable-By"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			reqCtx.LastVerifiableByFired = t
		}
	}
	if pol != nil && pol.OperatorState != nil && pol.OperatorState.FreshnessTTL != "" {
		if d, err := time.ParseDuration(pol.OperatorState.FreshnessTTL); err == nil {
			reqCtx.FreshnessTTL = d
		}
	}
	return reqCtx
}

func applyFindingActionTaken(findings []scanner.Finding, action policy.Action) {
	for i := range findings {
		if findings[i].ConfidenceScore != nil {
			findings[i].ActionTaken = findings[i].ConfidenceScore.Action
			continue
		}
		findings[i].ActionTaken = string(action)
	}
}

// publishEvent publishes a request's own event: the one the request log, the
// dashboard and the alerts take the request from. It is published once, when
// the request is over, so what the response told the proxy (the outcome in
// ctx, see requestOutcome) goes out with it.
func publishEvent(ctx context.Context, cfg HandlerConfig, r *http.Request, requestID, provider string, body []byte, findings []scanner.Finding, action policy.Action, eventType string, scanLatencyMs, totalLatencyMs float64, inputRisk, outputRisk scanner.RiskScore) {
	if cfg.Bus == nil {
		return
	}
	out := outcomeFrom(ctx)
	orgID := ""
	endpoint := ""
	userID := ""
	if r != nil {
		orgID = r.Header.Get("X-Tamga-Org-Id")
		endpoint = r.URL.Path
		userID = r.Header.Get("X-Tamga-User-Id")
	}
	model := extractModelFromBody(body)
	e := events.Event{
		RequestID:      requestID,
		OrgID:          orgID,
		Provider:       provider,
		Model:          model,
		ModelFamily:    extractModelFamily(model),
		EventType:      eventType,
		Findings:       findings,
		Action:         string(action),
		Endpoint:       endpoint,
		ScanLatencyMs:  scanLatencyMs,
		TotalLatencyMs: totalLatencyMs,
		UserID:         userID,
		Timestamp:      time.Now().UTC(),
		InputRisk:      inputRisk,
		OutputRisk:     outputRisk,
		CacheStatus:    cacheStatusFrom(ctx),
	}
	out.fill(&e)
	// Last, with the event as it goes out: the copy is made only for an
	// event a content subscriber will take.
	e.Body = analyzerContent(cfg, body, e)
	cfg.Bus.PublishContext(ctx, e)
}

// cacheTTLWarned holds the last cache.ttl_seconds the proxy said was above
// the ceiling, so a policy that asks for too much is reported once and not
// on every response.
var cacheTTLWarned atomic.Int64

type cacheStatusKey struct{}

// withCacheStatus marks what the response cache did for the request, for
// the event published with this context: "hit", "miss", or "bypass" when the
// cache is on and the request could not use it. Empty leaves ctx as it is.
func withCacheStatus(ctx context.Context, status string) context.Context {
	if status == "" {
		return ctx
	}
	return context.WithValue(ctx, cacheStatusKey{}, status)
}

func cacheStatusFrom(ctx context.Context) string {
	s, _ := ctx.Value(cacheStatusKey{}).(string)
	return s
}

func publishOutputScanHint(ctx context.Context, cfg HandlerConfig, requestID, provider, contentType string) {
	if cfg.Bus == nil {
		return
	}
	cfg.Bus.PublishContext(ctx, events.Event{
		RequestID:   requestID,
		Provider:    provider,
		EventType:   "output_scan_hint",
		ContentType: contentType,
		Timestamp:   time.Now().UTC(),
	})
}

// orgIDForRequest falls back to the configured default org when no
// X-Tamga-Org-Id header is present. Phase 3B budget enforcement uses this.
func orgIDForRequest(r *http.Request, cfg HandlerConfig) string {
	if r != nil {
		if id := r.Header.Get("X-Tamga-Org-Id"); id != "" {
			return id
		}
	}
	if cfg.Config != nil && cfg.Config.DefaultOrgID != "" {
		return cfg.Config.DefaultOrgID
	}
	return "default"
}

// outputEventMeta is what an output event says about the request it answers:
// the same organisation, model and user the request's own event carries.
type outputEventMeta struct {
	orgID, model, userID string
}

type outputEventMetaKey struct{}

func withOutputEventMeta(ctx context.Context, r *http.Request, model string) context.Context {
	m := outputEventMeta{model: model}
	if r != nil {
		m.orgID = r.Header.Get("X-Tamga-Org-Id")
		m.userID = r.Header.Get("X-Tamga-User-Id")
	}
	return context.WithValue(ctx, outputEventMetaKey{}, m)
}

func publishOutputEvent(ctx context.Context, cfg HandlerConfig, requestID, provider string, findings []scanner.Finding, action policy.Action, elapsed time.Duration) {
	if cfg.Bus == nil {
		return
	}
	meta, _ := ctx.Value(outputEventMetaKey{}).(outputEventMeta)
	cfg.Bus.PublishContext(ctx, events.Event{
		RequestID:      requestID,
		OrgID:          meta.orgID,
		Provider:       provider,
		Model:          meta.model,
		ModelFamily:    extractModelFamily(meta.model),
		UserID:         meta.userID,
		EventType:      "output_scanned",
		OutputFindings: findings,
		OutputAction:   string(action),
		ScanLatencyMs:  float64(elapsed.Milliseconds()),
		Timestamp:      time.Now().UTC(),
	})
}

func extractModelFromBody(body []byte) string {
	var m struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &m); err == nil && m.Model != "" {
		return m.Model
	}
	return ""
}

var (
	claudeTierFamily = regexp.MustCompile(`^claude-(?:opus|sonnet|haiku)-(\d+)`)
	geminiFamily     = regexp.MustCompile(`^gemini-(\d+)`)
	familySeparator  = regexp.MustCompile(`[-:/]`)
)

// extractModelFamily maps a model ID to a coarse family name for grouping.
// The named cases keep the families already stored for older models; any
// other model, including ones released after this was written, gets its
// family from the shape of its name.
func extractModelFamily(model string) string {
	m := strings.ToLower(model)
	if match := claudeTierFamily.FindStringSubmatch(m); match != nil {
		return "claude-" + match[1] // claude-opus-4-7, claude-sonnet-5 → claude-4, claude-5
	}
	switch {
	case strings.HasPrefix(m, "claude-3-5"), strings.HasPrefix(m, "claude-3.5"):
		return "claude-3.5"
	case strings.HasPrefix(m, "claude-3"):
		return "claude-3"
	case strings.HasPrefix(m, "claude"):
		return "claude"
	case strings.HasPrefix(m, "gpt-4o"):
		return "gpt-4o"
	case strings.HasPrefix(m, "gpt-4"):
		return "gpt-4"
	case strings.HasPrefix(m, "gpt-3.5"):
		return "gpt-3.5"
	case strings.HasPrefix(m, "o1"), strings.HasPrefix(m, "o3"):
		return m // o1-mini, o3, etc. — keep as-is
	case strings.HasPrefix(m, "gemini-1.5"):
		return "gemini-1.5"
	case strings.HasPrefix(m, "gemini"):
		if match := geminiFamily.FindStringSubmatch(m); match != nil {
			return "gemini-" + match[1]
		}
		return "gemini"
	case strings.HasPrefix(m, "mistral"):
		return "mistral"
	case strings.HasPrefix(m, "llama-3"), strings.HasPrefix(m, "llama3"):
		return "llama-3"
	case strings.HasPrefix(m, "llama"):
		return "llama"
	}
	return genericModelFamily(m)
}

// genericModelFamily names the family of a model nobody listed: the name up
// to its first part that carries a number ("gpt-5-mini" → "gpt-5",
// "qwen3:32b" → "qwen3", "deepseek-r1:14b" → "deepseek-r1"), or the first
// part when no part does ("deepseek-chat" → "deepseek").
func genericModelFamily(m string) string {
	if m == "" {
		return ""
	}
	parts := familySeparator.Split(m, -1)
	for i, part := range parts {
		if strings.ContainsAny(part, "0123456789") {
			return strings.Join(parts[:i+1], "-")
		}
	}
	return parts[0]
}

// analyzerContent is the text of a request that its event may carry. The
// event's body has one reader, the handler that hands requests to the
// analyzer for deep analysis after the fact, and the analyzer is another
// service that may itself call a model provider (its LLM judge). So:
//
//   - nothing, unless the operator turned it on (TAMGA_ANALYZER_SEND_CONTENT);
//   - nothing for a request that was blocked: text the proxy refused to send
//     to a provider is not sent anywhere else either;
//   - nothing when that handler would not take it: no analyzer is connected,
//     or the request's risk is outside the band it looks at. The bus answers
//     that from the handler's own conditions (events.Bus.WantsContent), so
//     no copy is made, queued and dropped unread;
//   - otherwise the body as it was forwarded. Every caller passes the body
//     after the action was applied, so what REDACT masked or STRIP removed
//     is not in it.
//
// e is the request's event as it is about to be published.
func analyzerContent(cfg HandlerConfig, body []byte, e events.Event) []byte {
	if cfg.Config == nil || !cfg.Config.AnalyzerSendContent {
		return nil
	}
	if e.Action == string(policy.ActionBlock) || e.EventType == "request_blocked" {
		return nil
	}
	if !cfg.Bus.WantsContent(e) {
		return nil
	}
	return copyBodyOptional(body)
}

func copyBodyOptional(body []byte) []byte {
	if len(body) == 0 || len(body) > maxEventBodyBytes {
		return nil
	}
	return append([]byte(nil), body...)
}
