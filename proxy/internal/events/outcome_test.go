package events

import (
	"testing"
	"time"
)

func TestOutcome_IsTheStrongerDirection(t *testing.T) {
	actions := append(ActionOrder(), "PASS", "")
	rank := map[string]int{}
	for i, a := range actions {
		rank[a] = i
	}
	for _, in := range actions {
		for _, out := range actions {
			want := in
			if rank[out] < rank[in] {
				want = out
			}
			if want == "" {
				want = "PASS"
			}
			if got := Outcome(in, out); got != want {
				t.Errorf("Outcome(%q, %q) = %q, want %q", in, out, got, want)
			}
		}
	}
	// Stored rows are lower case, and an action nobody knows is no action.
	if got := Outcome(" pass ", "block"); got != "BLOCK" {
		t.Errorf("lower case: %q", got)
	}
	if got := Outcome("something", ""); got != "PASS" {
		t.Errorf("unknown action: %q", got)
	}
	if got := (Event{EventType: "request_blocked"}).Outcome(); got != "BLOCK" {
		t.Errorf("a blocked request without an action: %q", got)
	}
}

// Each request lands in one counter or in none, whatever was done each way,
// and the answer's own events add nothing.
func TestMetricsHandler_CountsARequestOnce(t *testing.T) {
	actions := append(ActionOrder(), "PASS", "")
	for _, in := range actions {
		for _, out := range actions {
			m := &Metrics{}
			h := MetricsHandler(m)
			h(Event{EventType: "output_scanned", OutputAction: out})
			h(Event{EventType: "request_scanned", Action: in, OutputAction: out})
			h(Event{EventType: "output_scanned", OutputAction: out})
			got := map[string]int64{
				"BLOCK": m.Blocked.Load(), "ROUTE": m.Routed.Load(), "STRIP": m.Stripped.Load(),
				"REDACT": m.Redacted.Load(), "WARN": m.Warned.Load(), "LOG": m.Logged.Load(),
			}
			got["PASS"] = m.TotalRequests.Load()
			for _, a := range ActionOrder() {
				got["PASS"] -= got[a]
			}
			for a, n := range got {
				want := int64(0)
				if a == Outcome(in, out) {
					want = 1
				}
				if n != want {
					t.Errorf("in %q out %q: %s counted %d, want %d", in, out, a, n, want)
				}
			}
		}
	}
}

// Looked up by its id, a request is its own event, with both directions on
// it, whichever event was published last.
func TestRecentBuffer_RequestStaysFoundByItsID(t *testing.T) {
	b := NewRecentBuffer(10)
	at := time.Now()
	b.Add(Event{RequestID: "r1", EventType: "output_scanned", OutputAction: "BLOCK", Timestamp: at})
	if e, _ := b.GetByRequestID("r1"); e.EventType != "output_scanned" {
		t.Errorf("before the request's event: %+v", e)
	}
	b.Add(Event{RequestID: "r1", EventType: "request_scanned", Action: "PASS", OutputAction: "BLOCK", Timestamp: at})
	b.Add(Event{RequestID: "r1", EventType: "output_scanned", OutputAction: "BLOCK", Timestamp: at})
	if e, ok := b.GetByRequestID("r1"); !ok || e.Outcome() != "BLOCK" || e.EventType != "request_scanned" {
		t.Errorf("the request's event was replaced: %+v", e)
	}
}
