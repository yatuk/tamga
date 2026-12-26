package events

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/yatuk/tamga/internal/providers"
	"github.com/yatuk/tamga/internal/scanner"
)

// RecentBuffer keeps the last N events for dashboard fallback when DB is off.
type RecentBuffer struct {
	mu   sync.Mutex
	n    int
	buf  []Event
	byID map[string]Event
}

// NewRecentBuffer creates a ring buffer that holds the most recent N events.
func NewRecentBuffer(capacity int) *RecentBuffer {
	if capacity < 1 {
		capacity = 100
	}
	return &RecentBuffer{n: capacity, byID: make(map[string]Event)}
}

// Add keeps e without the request text it may carry: the ring outlives the
// request by up to its capacity in events, and nothing reads text from it.
func (b *RecentBuffer) Add(e Event) {
	if b == nil {
		return
	}
	e = e.WithoutContent()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.byID == nil {
		b.byID = make(map[string]Event)
	}
	if len(b.buf) >= b.n {
		old := b.buf[0]
		b.buf = append(b.buf[:0], b.buf[1:]...)
		delete(b.byID, old.RequestID)
	}
	b.buf = append(b.buf, e)
	// An answer's own event may arrive after its request's. The request's has
	// both directions on it, so it stays the one the id is looked up by.
	if e.RequestID != "" && (e.isRequest() || !b.byID[e.RequestID].isRequest()) {
		b.byID[e.RequestID] = e
	}
}

// GetByRequestID returns the most recent buffered event for the given request id.
func (b *RecentBuffer) GetByRequestID(id string) (Event, bool) {
	if b == nil || id == "" {
		return Event{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.byID == nil {
		return Event{}, false
	}
	e, ok := b.byID[id]
	return e, ok
}

// Page returns newest-first events for page (1-based) and page size.
func (b *RecentBuffer) Page(page, limit int) ([]Event, int) {
	if b == nil {
		return nil, 0
	}
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	total := len(b.buf)
	if total == 0 {
		return nil, 0
	}
	offset := (page - 1) * limit
	if offset >= total {
		return nil, total
	}
	// newest at end — walk backwards
	var out []Event
	for i := total - 1 - offset; i >= 0 && len(out) < limit; i-- {
		out = append(out, b.buf[i])
	}
	return out, total
}

// Latest returns up to max buffered events, newest first, without the page
// size cap that Page applies. Aggregations (stats, timeseries, breakdowns)
// use it so they cover the whole buffer; max < 1 means everything.
func (b *RecentBuffer) Latest(max int) []Event {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(b.buf)
	if max > 0 && max < n {
		n = max
	}
	out := make([]Event, 0, n)
	for i := len(b.buf) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, b.buf[i])
	}
	return out
}

// Search returns newest-first events matching match, then paginates.
// Used when PostgreSQL is unavailable but the dashboard still needs
// GET /events?action=&provider= filters against the in-memory ring.
func (b *RecentBuffer) Search(page, limit int, match func(Event) bool) ([]Event, int) {
	if b == nil || match == nil {
		return nil, 0
	}
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	totalBuf := len(b.buf)
	if totalBuf == 0 {
		return nil, 0
	}
	var matched []Event
	for i := totalBuf - 1; i >= 0; i-- {
		e := b.buf[i]
		if match(e) {
			matched = append(matched, e)
		}
	}
	tn := len(matched)
	offset := (page - 1) * limit
	if offset >= tn {
		return nil, tn
	}
	end := offset + limit
	if end > tn {
		end = tn
	}
	return matched[offset:end], tn
}

// ActionSet reads an action filter: one action or several separated by
// commas, in any case. Empty and "all" mean no filter and give nil.
func ActionSet(filter string) []string {
	var out []string
	for _, part := range strings.Split(filter, ",") {
		a := strings.ToUpper(strings.TrimSpace(part))
		if a == "" {
			continue
		}
		if a == "ALL" {
			return nil
		}
		out = append(out, a)
	}
	return out
}

// ActionIn reports whether action is one of wanted, as ActionSet returns it.
func ActionIn(wanted []string, action string) bool {
	a := strings.ToUpper(strings.TrimSpace(action))
	for _, w := range wanted {
		if w == a {
			return true
		}
	}
	return false
}

// isRequest reports whether e is a request's own event, which exists once for
// each request, and not one about its answer or about the proxy.
func (e Event) isRequest() bool {
	return e.EventType == "request_scanned" || e.EventType == "request_blocked"
}

// matchesAction is the action filter over both directions: a request matches
// an action taken on it or on its answer. PASS asks for what passed
// untouched, so it is matched by the outcome: a request that was redacted
// and whose answer was clean did not pass untouched.
func matchesAction(e Event, wanted []string) bool {
	if ActionIn(wanted, "PASS") && Outcome(e.Action, e.OutputAction) == "PASS" {
		return true
	}
	for _, a := range []string{e.Action, e.OutputAction} {
		if normalAction(a) != "PASS" && ActionIn(wanted, a) {
			return true
		}
	}
	return false
}

// MatchEventSearch mirrors store.EventSearchParams semantics for RAM buffer.
// The filters by action and by finding match either direction of a request;
// Event.Side narrows an event to one before it is asked about.
func MatchEventSearch(e Event, action, provider string, shadowOnly bool, findingType, severity, category, technique, q string, since, until time.Time) bool {
	if !since.IsZero() && e.Timestamp.Before(since) {
		return false
	}
	if !until.IsZero() && e.Timestamp.After(until) {
		return false
	}
	if wanted := ActionSet(action); len(wanted) > 0 && !matchesAction(e, wanted) {
		return false
	}
	findings := e.AllFindings()
	p := strings.ToLower(strings.TrimSpace(provider))
	if shadowOnly || p == "shadow" {
		if !providers.IsShadow(e.Provider) {
			return false
		}
	} else if p != "" && p != "all" {
		if strings.ToLower(e.Provider) != p {
			return false
		}
	}
	if ft := strings.TrimSpace(findingType); ft != "" {
		ok := false
		for _, f := range findings {
			if strings.EqualFold(f.Type, ft) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if sev := strings.TrimSpace(severity); sev != "" {
		ok := false
		for _, f := range findings {
			if strings.EqualFold(f.Severity, sev) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if cat := strings.TrimSpace(category); cat != "" {
		ok := false
		for _, f := range findings {
			if strings.Contains(strings.ToLower(f.Category), strings.ToLower(cat)) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if tech := strings.TrimSpace(technique); tech != "" {
		raw, _ := json.Marshal(findings)
		if !strings.Contains(strings.ToLower(string(raw)), strings.ToLower(tech)) {
			return false
		}
	}
	if qq := strings.TrimSpace(q); qq != "" {
		ql := strings.ToLower(qq)
		raw, _ := json.Marshal(findings)
		if !strings.Contains(strings.ToLower(e.RequestID), ql) && !strings.Contains(strings.ToLower(string(raw)), ql) {
			return false
		}
	}
	return true
}

// RecentBufferHandler appends every event to the buffer.
func RecentBufferHandler(b *RecentBuffer) func(Event) {
	return func(e Event) {
		b.Add(e)
	}
}

// EventJSON is a JSON-serializable view of Event for APIs.
type EventJSON struct {
	RequestID      string             `json:"request_id"`
	OrgID          string             `json:"org_id,omitempty"`
	Provider       string             `json:"provider,omitempty"`
	Model          string             `json:"model,omitempty"`
	EventType      string             `json:"event_type"`
	Action         string             `json:"action,omitempty"`
	Findings       []scanner.Finding  `json:"findings"`
	FindingsCount  int                `json:"findings_count"`
	Endpoint       string             `json:"endpoint,omitempty"`
	ScanLatencyMs  float64            `json:"scan_latency_ms,omitempty"`
	TotalLatencyMs float64            `json:"total_latency_ms,omitempty"`
	ContentType    string             `json:"content_type,omitempty"`
	Timestamp      time.Time          `json:"timestamp"`
	InputRiskPct   int                `json:"input_risk_pct,omitempty"`
	RiskLevel      string             `json:"risk_level,omitempty"`
	InputRisk      *scanner.RiskScore `json:"input_risk,omitempty"`
	OutputRisk     *scanner.RiskScore `json:"output_risk,omitempty"`
	// Absent when not known: a token count or a cost that is missing is not zero.
	InputTokens  *int     `json:"input_tokens,omitempty"`
	OutputTokens *int     `json:"output_tokens,omitempty"`
	CostUSD      *float64 `json:"cost_usd,omitempty"`
	CacheStatus  string   `json:"cache_status,omitempty"`
	OutputAction string   `json:"output_action,omitempty"`
	// OutputFindings is what was found in the answer; absent when nothing was.
	OutputFindings []scanner.Finding `json:"output_findings,omitempty"`
	// Outcome is the stronger of Action and OutputAction (see Outcome); set
	// on a request's own event only.
	Outcome       string `json:"outcome,omitempty"`
	PolicyName    string `json:"policy_name,omitempty"`
	PolicyVersion string `json:"policy_version,omitempty"`
	// RoutePool: see Event.RoutePool.
	RoutePool string `json:"route_pool,omitempty"`
}

// EventToJSON converts an internal Event to its JSON-serialisable representation.
func EventToJSON(e Event) EventJSON {
	j := EventJSON{
		RequestID:      e.RequestID,
		OrgID:          e.OrgID,
		Provider:       e.Provider,
		Model:          e.Model,
		EventType:      e.EventType,
		Action:         e.Action,
		Findings:       e.Findings,
		FindingsCount:  len(e.Findings),
		Endpoint:       e.Endpoint,
		ScanLatencyMs:  e.ScanLatencyMs,
		TotalLatencyMs: e.TotalLatencyMs,
		ContentType:    e.ContentType,
		Timestamp:      e.Timestamp,
	}
	if e.EventType == "request_scanned" || e.EventType == "request_blocked" {
		j.InputRiskPct = e.InputRisk.Percentage
		j.RiskLevel = e.InputRisk.Level
		if j.RiskLevel == "" && e.InputRisk.Percentage == 0 {
			j.RiskLevel = "none"
		}
		ir := e.InputRisk
		or := e.OutputRisk
		j.InputRisk = &ir
		j.OutputRisk = &or
		if e.InputTokens > 0 || e.OutputTokens > 0 {
			in, out := e.InputTokens, e.OutputTokens
			j.InputTokens, j.OutputTokens = &in, &out
		}
		if e.CostKnown {
			cost := e.CostUSD
			j.CostUSD = &cost
		}
		j.CacheStatus = e.CacheStatus
		j.OutputAction = e.OutputAction
		j.OutputFindings = e.OutputFindings
		j.Outcome = e.Outcome()
		j.PolicyName = e.PolicyName
		j.PolicyVersion = e.PolicyVersion
		j.RoutePool = e.RoutePool
	}
	return j
}

// MarshalEventsJSON serialises a slice of events to a JSON byte array.
func MarshalEventsJSON(events []Event) ([]byte, error) {
	out := make([]EventJSON, 0, len(events))
	for _, e := range events {
		out = append(out, EventToJSON(e))
	}
	return json.Marshal(out)
}
