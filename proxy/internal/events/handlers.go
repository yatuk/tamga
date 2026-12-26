package events

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"github.com/yatuk/tamga/internal/errkind"
	"github.com/yatuk/tamga/internal/scanner/operator_state"
	"github.com/yatuk/tamga/internal/telemetry"
	pb "github.com/yatuk/tamga/proto/analyzer/v1"
)

// LogHandler writes each event as structured zerolog output.
func LogHandler(log zerolog.Logger) func(Event) {
	return func(e Event) {
		ev := log.With().
			Str("component", "event_handler").
			Str("event_type", e.EventType).
			Str("request_id", e.RequestID).
			Str("org_id", e.OrgID).
			Str("provider", e.Provider).
			Str("model", e.Model).
			Str("action", e.Action).
			Str("content_type", e.ContentType).
			Int("findings", len(e.Findings)).
			Time("timestamp", e.Timestamp).
			Logger()
		if e.OutputAction != "" {
			ev = ev.With().Str("output_action", e.OutputAction).Int("output_findings", len(e.OutputFindings)).Logger()
		}
		if n := max(e.BodyBytes, len(e.Body)); n > 0 {
			ev = ev.With().Int("body_bytes", n).Logger()
		}
		if e.EventType == "request_scanned" || e.EventType == "request_blocked" {
			lvl := e.InputRisk.Level
			if lvl == "" {
				lvl = "none"
			}
			ev = ev.With().
				Int("input_risk", e.InputRisk.Percentage).
				Int("output_risk", e.OutputRisk.Percentage).
				Str("risk_level", lvl).
				Logger()
		}
		ev.Info().Msg("tamga event")
	}
}

// ActionCounters is one counter for each action that is more than a PASS.
type ActionCounters struct {
	Blocked  atomic.Int64
	Redacted atomic.Int64
	Warned   atomic.Int64
	// Routed counts requests answered by an internal pool (action ROUTE).
	Routed   atomic.Int64
	Stripped atomic.Int64
	Logged   atomic.Int64
}

func (c *ActionCounters) add(action string) {
	switch normalAction(action) {
	case "BLOCK":
		c.Blocked.Add(1)
	case "ROUTE":
		c.Routed.Add(1)
	case "STRIP":
		c.Stripped.Add(1)
	case "REDACT":
		c.Redacted.Add(1)
	case "WARN":
		c.Warned.Add(1)
	case "LOG":
		c.Logged.Add(1)
	}
}

// Metrics holds in-memory counters for the proxy (best-effort; process-local).
// Each request is in TotalRequests and in at most one of the embedded
// counters, by its outcome (Event.Outcome); one in none of them passed
// untouched.
type Metrics struct {
	TotalRequests atomic.Int64
	ActionCounters
	// Answers counts the answers an action was taken on, whatever was done
	// about their requests.
	Answers ActionCounters
}

// MetricsHandler updates counters from event stream. A request and its answer
// are both counted from the request's own event, which is published once,
// when the answer is over. The output_scanned events published besides it are
// not counted: there may be none, or several, for one answer.
func MetricsHandler(m *Metrics) func(Event) {
	if m == nil {
		return func(Event) {}
	}
	return func(e Event) {
		if !e.isRequest() {
			return
		}
		m.TotalRequests.Add(1)
		m.add(e.Outcome())
		m.Answers.add(e.OutputAction)
	}
}

// hybridSkipLow is the lower risk threshold below which deep scanning is skipped
// (benign traffic — no value from LLM judge).
const hybridSkipLow = 0.15

// hybridSkipHigh is the upper risk threshold above which deep scanning is skipped
// (fast scanner already certain — action taken, deep scan would be redundant).
const hybridSkipHigh = 0.90

// scanTypesForRisk returns the analyzer scan_types list based on risk score.
// Medium risk: PII + injection (full deep scan).
// Low-medium risk: PII only (cheaper, injection unlikely).
func scanTypesForRisk(riskScore float64) []string {
	if riskScore >= 0.45 {
		return []string{"pii", "injection"}
	}
	return []string{"pii"}
}

// AnalyzerClient is the subset of analyzer.GRPCClient needed by event handlers.
// Extracted as an interface to allow mocking in tests without importing gRPC internals.
type AnalyzerClient interface {
	Enabled() bool
	Analyze(ctx context.Context, req *pb.AnalyzeRequest) (*pb.AnalyzeResponse, error)
}

// Why the analyzer handler leaves an event alone. analyzerTakes is the one
// statement of it: the handler acts on what it returns, and AnalyzerWants
// answers the bus from it, so the copy of a request is made for exactly the
// events the handler would send.
type analyzerSkip int

const (
	analyzerTakes       analyzerSkip = iota // the handler sends this event's text
	analyzerSkipOff                         // no analyzer, or not connected
	analyzerSkipType                        // not a request's own forwarded event
	analyzerSkipBlocked                     // the proxy blocked the request
	analyzerSkipLow                         // risk below hybridSkipLow
	analyzerSkipHigh                        // risk above hybridSkipHigh
)

func analyzerDecision(client AnalyzerClient, e Event) analyzerSkip {
	if client == nil || !client.Enabled() {
		return analyzerSkipOff
	}
	if e.EventType != "request_scanned" {
		return analyzerSkipType
	}
	// A request the proxy blocked is not analysed further. The analyzer
	// is another service and can call a model provider of its own (its
	// LLM judge): text that was refused to one provider is not handed
	// on towards another. The proxy does not put a blocked request's
	// text on its event; this holds whatever published the event.
	if e.Action == "BLOCK" {
		return analyzerSkipBlocked
	}
	// Hybrid confidence gate — skip trivially clean or already-certain events.
	if e.InputRisk.Score < hybridSkipLow {
		return analyzerSkipLow
	}
	if e.InputRisk.Score > hybridSkipHigh {
		return analyzerSkipHigh
	}
	return analyzerTakes
}

// AnalyzerWants reports, for the handler AnalyzerHandler(client) returns,
// whether it would send an event's text to the analyzer: the analyzer is
// connected, the event is a forwarded request's, and its risk is inside
// [hybridSkipLow, hybridSkipHigh]. It is what Bus.WantsContent asks before a
// request is copied onto its event.
func AnalyzerWants(client AnalyzerClient) func(Event) bool {
	return func(e Event) bool {
		return analyzerDecision(client, e) == analyzerTakes
	}
}

// SubscribeAnalyzer registers the analyzer handler on b as the subscriber
// that is given request text, for the events AnalyzerWants names and no
// others.
func SubscribeAnalyzer(b *Bus, client AnalyzerClient) {
	b.SubscribeContentWhen(AnalyzerHandler(client), AnalyzerWants(client))
}

// AnalyzerHandler hands requests that were forwarded to the Python analyzer over gRPC (fail-open).
// Hybrid routing: skips dispatch when input risk is outside [hybridSkipLow, hybridSkipHigh].
// It sends nothing for a blocked request, and nothing at all unless the event
// carries the request's text, which it does only when the operator turned
// that on (see Event.Body). What comes back is logged; it changes no verdict
// and is not stored. It reads the text and so is registered with
// SubscribeAnalyzer; under Subscribe it would get none and send nothing.
func AnalyzerHandler(client AnalyzerClient) func(Event) {
	return func(e Event) {
		risk := e.InputRisk.Score
		switch analyzerDecision(client, e) {
		case analyzerTakes:
		case analyzerSkipLow:
			log.Debug().
				Str("component", "analyzer_handler").
				Str("request_id", e.RequestID).
				Float64("input_risk", risk).
				Msg("analyzer: skip (risk below threshold)")
			return
		case analyzerSkipHigh:
			log.Debug().
				Str("component", "analyzer_handler").
				Str("request_id", e.RequestID).
				Float64("input_risk", risk).
				Msg("analyzer: skip (risk above ceiling — fast scanner certain)")
			return
		default:
			return
		}

		ctx := context.Background()
		if len(e.TraceContext) > 0 {
			ctx = otel.GetTextMapPropagator().Extract(ctx, propagation.MapCarrier(e.TraceContext))
		}
		_, sp := telemetry.Tracer().Start(ctx, "analyzer.deep_scan")
		defer sp.End()

		// The body is on the event only when the operator turned content
		// analysis on (TAMGA_ANALYZER_SEND_CONTENT), and is then the request
		// as it was forwarded: masked or stripped where the policy did that.
		// Without it there is nothing for the analyzer to read.
		content := string(e.Body)
		if content == "" {
			return
		}
		req := &pb.AnalyzeRequest{
			RequestId: e.RequestID,
			Content:   content,
			ScanTypes: scanTypesForRisk(risk),
			Provider:  e.Provider,
			Model:     e.Model,
			Metadata: map[string]string{
				"org_id":     e.OrgID,
				"action":     e.Action,
				"endpoint":   e.Endpoint,
				"direction":  "input",
				"input_risk": fmt.Sprintf("%.3f", risk),
				// What the content is: the request as the provider got it.
				"content": "forwarded",
			},
			PreScanned: true,
		}
		resp, err := client.Analyze(ctx, req)
		if err != nil {
			// By kind only: the analyzer was sent the request, and its error
			// can quote it.
			log.Warn().Str("error_kind", errkind.Of(err)).Str("component", "analyzer_handler").Str("request_id", e.RequestID).Msg("analyzer: deep scan failed (fail-open)")
			return
		}
		if resp != nil && len(resp.Findings) > 0 {
			log.Info().
				Str("component", "analyzer_handler").
				Str("request_id", e.RequestID).
				Int("deep_findings", len(resp.Findings)).
				Float64("duration_ms", resp.DurationMs).
				Float64("input_risk", risk).
				Strs("scan_types", req.ScanTypes).
				Msg("analyzer: deep scan complete")
		}
	}
}

// EventOperatorStateDeepScan is published by the operator_state scanner when
// fast-tier findings warrant slow-tier semantic comparison.
const EventOperatorStateDeepScan = "operator_state_deep_scan"

// operatorStateRequestKey is the Event.Metadata key holding the
// *operator_state.AnalyzerRequest payload.
const operatorStateRequestKey = "operator_state_request"

// OperatorStateAnalyzerHandler routes operator-state deep-scan events to the
// Python analyzer (fail-open) and logs the resulting advisory with provenance.
//
// Until the analyzer ships an operator-state judge endpoint, it returns no
// findings for this scan type and the advisory verdict is "inconclusive" —
// the deterministic tier's decision stands either way.
func OperatorStateAnalyzerHandler(client AnalyzerClient) func(Event) {
	return func(e Event) {
		if e.EventType != EventOperatorStateDeepScan {
			return
		}
		req, _ := e.Metadata[operatorStateRequestKey].(*operator_state.AnalyzerRequest)
		if req == nil {
			return
		}
		if client == nil || !client.Enabled() {
			logAdvisory(operatorStateAdvisory(req, nil))
			return
		}

		ctx := context.Background()
		if len(e.TraceContext) > 0 {
			ctx = otel.GetTextMapPropagator().Extract(ctx, propagation.MapCarrier(e.TraceContext))
		}
		_, sp := telemetry.Tracer().Start(ctx, "analyzer.operator_state_semantic")
		defer sp.End()

		decisionRefs, _ := json.Marshal(req.DecisionRefs)
		noteRefs, _ := json.Marshal(req.NoteRefs)
		fastFindings, _ := json.Marshal(req.FastFindings)
		// The prompt is not sent, and is not on the event. This event is
		// published while the request is still being scanned, before anyone
		// knows whether it will be blocked, and the analyzer has no
		// operator-state judge that would read it (see above). It gets the
		// decision references and the fast tier's findings.
		resp, err := client.Analyze(ctx, &pb.AnalyzeRequest{
			RequestId: req.RequestID,
			Content:   "",
			ScanTypes: []string{"operator_state"},
			Metadata: map[string]string{
				"scan_type":     req.ScanType,
				"decision_refs": string(decisionRefs),
				"note_refs":     string(noteRefs),
				"fast_findings": string(fastFindings),
			},
			PreScanned: true,
		})
		if err != nil {
			log.Warn().Str("error_kind", errkind.Of(err)).Str("component", "operator_state_handler").Str("request_id", req.RequestID).Msg("analyzer: operator-state semantic scan failed (fail-open)")
			return
		}
		logAdvisory(operatorStateAdvisory(req, resp))
	}
}

// operatorStateAdvisory synthesizes an Advisory from the analyzer response.
func operatorStateAdvisory(req *operator_state.AnalyzerRequest, resp *pb.AnalyzeResponse) operator_state.Advisory {
	adv := operator_state.Advisory{
		RequestID: req.RequestID,
		Verdict:   operator_state.VerdictInconclusive,
		Provenance: operator_state.Provenance{
			EvaluatedAt: time.Now().UTC(),
		},
	}
	for _, dc := range req.DecisionRefs {
		adv.Provenance.DecisionIDs = append(adv.Provenance.DecisionIDs, dc.ID)
		adv.Provenance.LogTimestamps = append(adv.Provenance.LogTimestamps, dc.LastEventTS)
	}
	if resp != nil {
		for _, f := range resp.Findings {
			if f.Type == "operator_state" && f.Confidence >= 0.7 {
				adv.Verdict = operator_state.VerdictContradictionConfirmed
				adv.Confidence = f.Confidence
				break
			}
		}
	}
	return adv
}

func logAdvisory(adv operator_state.Advisory) {
	payload, _ := json.Marshal(adv)
	log.Info().
		Str("component", "operator_state_handler").
		Str("event", "operator_state_advisory").
		Str("request_id", adv.RequestID).
		Str("verdict", adv.Verdict).
		RawJSON("advisory", payload).
		Msg("operator-state semantic advisory")
}
