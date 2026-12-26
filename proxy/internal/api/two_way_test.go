package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yatuk/tamga/internal/events"
	"github.com/yatuk/tamga/internal/policy"
	"github.com/yatuk/tamga/internal/scanner"
	"github.com/yatuk/tamga/internal/store"
)

// A request is judged on the way in and its answer on the way back. These
// tests hold the figures to that: a request counts once, as the stronger of
// the two, and "passed" is a request nothing was decided about either way.

// strongest first, written out here so the tests do not ask the code they test.
var twoWayActions = []string{"BLOCK", "ROUTE", "STRIP", "REDACT", "WARN", "LOG", "PASS"}

func twoWayOutcome(in, out string) string {
	for _, a := range twoWayActions {
		if in == a || out == a {
			return a
		}
	}
	return "PASS"
}

type twoWayPair struct{ in, out string }

// twoWayPairs is every action on the way in with every action on the answer,
// and with an answer nothing was decided about.
func twoWayPairs() []twoWayPair {
	var out []twoWayPair
	for _, in := range twoWayActions {
		for _, o := range append([]string{""}, twoWayActions...) {
			out = append(out, twoWayPair{in, o})
		}
	}
	return out
}

func twoWayEvent(id string, p twoWayPair, at time.Time) events.Event {
	e := ringEvent(id, "", p.in, at)
	e.OutputAction = p.out
	return e
}

// twoWayWant is how many of pairs end as each action, and how many answers
// each action was taken on.
func twoWayWant(pairs []twoWayPair) (outcomes, answers map[string]int64) {
	outcomes, answers = map[string]int64{}, map[string]int64{}
	for _, p := range pairs {
		outcomes[twoWayOutcome(p.in, p.out)]++
		answers[p.out]++
	}
	return outcomes, answers
}

var twoWayStatsKeys = map[string]string{
	"BLOCK": "blocked", "ROUTE": "routed", "STRIP": "stripped", "REDACT": "redacted", "WARN": "warned", "LOG": "logged", "PASS": "passed",
}

func number(t *testing.T, m map[string]interface{}, key string) int64 {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Errorf("%s is not a number: %v", key, m[key])
	}
	return int64(v)
}

func getJSON(t *testing.T, cfg Config, path string) map[string]interface{} {
	t.Helper()
	status, _, body := histGet(t, cfg, path)
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); status != http.StatusOK || err != nil {
		t.Fatalf("%s: status %d, %v: %s", path, status, err, body)
	}
	return out
}

func checkTwoWayStats(t *testing.T, st map[string]interface{}, pairs []twoWayPair) {
	t.Helper()
	outcomes, answers := twoWayWant(pairs)
	total := number(t, st, "total_requests")
	if total != int64(len(pairs)) {
		t.Errorf("total_requests = %d, want %d", total, len(pairs))
	}
	var sum int64
	for action, name := range twoWayStatsKeys {
		got := number(t, st, name+"_requests")
		sum += got
		if got != outcomes[action] {
			t.Errorf("%s_requests = %d, want %d", name, got, outcomes[action])
		}
		if action == "PASS" || action == "ROUTE" {
			continue
		}
		if got := number(t, st, "answer_"+name+"_requests"); got != answers[action] {
			t.Errorf("answer_%s_requests = %d, want %d", name, got, answers[action])
		}
	}
	if sum != total {
		t.Errorf("the breakdown adds up to %d of %d requests", sum, total)
	}
}

func checkTwoWaySeries(t *testing.T, series map[string]interface{}, pairs []twoWayPair) {
	t.Helper()
	outcomes, _ := twoWayWant(pairs)
	got := map[string]int64{}
	for _, raw := range series["points"].([]interface{}) {
		p := raw.(map[string]interface{})
		got["total"] += number(t, p, "total")
		for action, name := range twoWayStatsKeys {
			if action != "PASS" {
				got[action] += number(t, p, name)
			}
		}
	}
	if got["total"] != int64(len(pairs)) {
		t.Errorf("timeseries total = %d, want %d", got["total"], len(pairs))
	}
	for _, action := range twoWayActions[:6] {
		if got[action] != outcomes[action] {
			t.Errorf("timeseries %s = %d, want %d", action, got[action], outcomes[action])
		}
	}
}

// twoWayMemory is a proxy without a database that saw one request per pair,
// each with the output_scanned events the proxy publishes besides.
func twoWayMemory(pairs []twoWayPair) Config {
	m := &events.Metrics{}
	ring := events.NewRecentBuffer(1000)
	now := time.Now().UTC().Add(-2 * time.Hour)
	for i, p := range pairs {
		id := fmt.Sprintf("two-way-%02d", i)
		request := twoWayEvent(id, p, now)
		all := []events.Event{request}
		if p.out != "" {
			// One published before the request's own event and one after:
			// a stream publishes several, from goroutines of their own.
			scanned := events.Event{RequestID: id, EventType: "output_scanned", Provider: "openai", OutputAction: p.out, Timestamp: now}
			all = []events.Event{scanned, request, scanned}
		}
		for _, e := range all {
			events.MetricsHandler(m)(e)
			ring.Add(e)
		}
	}
	return Config{AdminKey: "test-key", DefaultOrgID: histOrg, Started: time.Now(), Metrics: m, Recent: ring}
}

func TestTwoWay_MemoryCountsEachRequestOnce(t *testing.T) {
	pairs := twoWayPairs()
	cfg := twoWayMemory(pairs)
	checkTwoWayStats(t, getJSON(t, cfg, "/stats"), pairs)
	checkTwoWaySeries(t, getJSON(t, cfg, "/timeseries?range=24h&bucket=hour"), pairs)

	list := getJSON(t, cfg, "/events?limit=200")
	if got := number(t, list, "total"); got != int64(len(pairs)) {
		t.Errorf("the list holds %d requests, want %d: an answer's own event is not a request", got, len(pairs))
	}
	outcomes, _ := twoWayWant(pairs)
	counts := list["action_counts"].(map[string]interface{})
	for _, a := range twoWayActions {
		if got := number(t, counts, a); got != outcomes[a] {
			t.Errorf("action_counts[%s] = %d, want %d", a, got, outcomes[a])
		}
	}
	exported := getJSON(t, cfg, "/events/export?format=json")
	if got := number(t, exported, "total"); got != int64(len(pairs)) {
		t.Errorf("the export holds %d requests, want %d", got, len(pairs))
	}
}

// Each pair on its own, so that two mistakes cannot cancel each other out.
func TestTwoWay_MemoryEachPair(t *testing.T) {
	for _, p := range twoWayPairs() {
		t.Run(p.in+"_"+p.out, func(t *testing.T) {
			checkTwoWayStats(t, getJSON(t, twoWayMemory([]twoWayPair{p}), "/stats"), []twoWayPair{p})
		})
	}
}

// The measured defect: a request that went in clean and whose answer was
// blocked read blocked=0 in /metrics.
func TestTwoWay_Metrics(t *testing.T) {
	pairs := twoWayPairs()
	status, _, body := histGet(t, twoWayMemory(pairs), "/metrics")
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	value := func(series string) int64 {
		m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(series) + ` (\d+)$`).FindSubmatch(body)
		if m == nil {
			t.Errorf("no series %s", series)
			return -1
		}
		n, _ := strconv.ParseInt(string(m[1]), 10, 64)
		return n
	}
	outcomes, answers := twoWayWant(pairs)
	if got := value("tamga_requests_total"); got != int64(len(pairs)) {
		t.Errorf("tamga_requests_total = %d, want %d", got, len(pairs))
	}
	for action, name := range twoWayStatsKeys {
		if action == "PASS" {
			continue
		}
		if got := value("tamga_" + name + "_total"); got != outcomes[action] {
			t.Errorf("tamga_%s_total = %d, want %d", name, got, outcomes[action])
		}
		if action == "ROUTE" {
			continue
		}
		if got := value(`tamga_answer_actions_total{action="` + strings.ToLower(action) + `"}`); got != answers[action] {
			t.Errorf("tamga_answer_actions_total{%s} = %d, want %d", action, got, answers[action])
		}
	}
}

// The order used to compare the two directions is the policy engine's.
func TestTwoWay_OrderIsThePolicys(t *testing.T) {
	for i := 1; i < len(twoWayActions); i++ {
		if policyActionSeverity(policy.Action(twoWayActions[i-1])) <= policyActionSeverity(policy.Action(twoWayActions[i])) {
			t.Errorf("%s is not above %s in the policy's order", twoWayActions[i-1], twoWayActions[i])
		}
	}
}

func filteredIDs(t *testing.T, cfg Config, query string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, raw := range getJSON(t, cfg, "/events?limit=200&"+query)["events"].([]interface{}) {
		out[raw.(map[string]interface{})["request_id"].(string)] = true
	}
	return out
}

func TestTwoWay_MemoryFilters(t *testing.T) {
	pairs := twoWayPairs()
	cfg := twoWayMemory(pairs)
	for _, a := range twoWayActions {
		either, input, output := filteredIDs(t, cfg, "action="+a), filteredIDs(t, cfg, "direction=input&action="+a), filteredIDs(t, cfg, "direction=output&action="+a)
		for i, p := range pairs {
			id := fmt.Sprintf("two-way-%02d", i)
			// PASS asks for what passed untouched, not for a clean answer
			// to a request that was redacted.
			want := p.in == a || p.out == a
			if a == "PASS" {
				want = twoWayOutcome(p.in, p.out) == "PASS"
			}
			if either[id] != want {
				t.Errorf("action=%s: %+v listed = %v, want %v", a, p, either[id], want)
			}
			if input[id] != (p.in == a) || output[id] != (p.out == a) {
				t.Errorf("action=%s by direction: %+v input %v output %v", a, p, input[id], output[id])
			}
		}
	}
	if status, _, _ := histGet(t, cfg, "/events?direction=sideways"); status != http.StatusBadRequest {
		t.Errorf("an unknown direction: status %d, want 400", status)
	}
}

// A request whose answer was blocked says so in the list, in the export and
// in the detail, with what was found in the answer.
func TestTwoWay_AnswerIsShown(t *testing.T) {
	remote := scanner.Finding{Type: "remote_exec", Category: "pipe_to_shell", Severity: "critical", Match: "curl ***", Confidence: 0.9}
	e := twoWayEvent("answer-blocked", twoWayPair{"PASS", "BLOCK"}, time.Now().UTC().Add(-time.Minute))
	e.OutputFindings, e.OutputScanned = []scanner.Finding{remote}, true
	ring := events.NewRecentBuffer(10)
	ring.Add(e)
	ring.Add(events.Event{RequestID: e.RequestID, EventType: "output_scanned", OutputAction: "BLOCK", Timestamp: e.Timestamp})
	cfg := Config{AdminKey: "test-key", DefaultOrgID: histOrg, Started: time.Now(), Metrics: &events.Metrics{}, Recent: ring}

	show := func(path string, row map[string]interface{}) {
		t.Helper()
		found, _ := row["output_findings"].([]interface{})
		if row["action"] != "PASS" || row["output_action"] != "BLOCK" || row["outcome"] != "BLOCK" || len(found) != 1 {
			t.Errorf("%s does not show the blocked answer: %v", path, row)
		}
	}
	for _, q := range []string{"action=BLOCK", "finding_type=remote_exec", "severity=critical", "category=pipe", "technique=pipe_to", "q=curl"} {
		rows := getJSON(t, cfg, "/events?"+q)["events"].([]interface{})
		if len(rows) != 1 {
			t.Errorf("%s finds %d requests, want 1", q, len(rows))
			continue
		}
		show(q, rows[0].(map[string]interface{}))
	}
	show("detail", getJSON(t, cfg, "/events/answer-blocked"))

	for _, path := range []string{"/stats", "/findings/breakdown"} {
		body := getJSON(t, cfg, path)
		byType, _ := body["by_type"].(map[string]interface{})
		if path == "/stats" {
			byType, _ = body["top_finding_types"].(map[string]interface{})
		}
		if byType["remote_exec"] != 1.0 {
			t.Errorf("%s does not count the answer's finding once: %v", path, body)
		}
	}

	_, _, body := histGet(t, cfg, "/events/export?action=BLOCK")
	records, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatalf("csv: %v\n%s", err, body)
	}
	head, row := strings.Join(records[0], ","), records[1]
	if !strings.HasPrefix(head, "request_id,timestamp,provider,model,action,event_type,findings_count,scan_latency_ms,input_risk_pct,") {
		t.Errorf("the columns a reader knows have moved: %s", head)
	}
	if n := len(row); row[4] != "PASS" || row[n-2] != "BLOCK" || row[n-1] != "BLOCK" {
		t.Errorf("csv row = %v", row)
	}
}

// An answer LiteLLM hands over is an event of its own, whose findings are
// the answer's in both places: they count once, as the answer's.
func TestTwoWay_LiteLLMAnswerFindingsCountOnce(t *testing.T) {
	e := twoWayEvent("litellm-answer", twoWayPair{"BLOCK", "BLOCK"}, time.Now().UTC().Add(-time.Minute))
	e.Provider, e.Direction, e.OutputScanned = "litellm", "output", true
	e.Findings, e.OutputFindings = []scanner.Finding{histPII}, []scanner.Finding{histPII}
	ring := events.NewRecentBuffer(10)
	ring.Add(e)
	cfg := Config{AdminKey: "test-key", DefaultOrgID: histOrg, Started: time.Now(), Metrics: &events.Metrics{}, Recent: ring}
	if types := getJSON(t, cfg, "/stats")["top_finding_types"].(map[string]interface{}); types["pii"] != 1.0 {
		t.Errorf("top_finding_types = %v, want one", types)
	}
	if ids := filteredIDs(t, cfg, "direction=input&action=BLOCK"); len(ids) != 0 {
		t.Errorf("an answer is listed as a request that was blocked: %v", ids)
	}
	if ids := filteredIDs(t, cfg, "direction=output&action=BLOCK"); len(ids) != 1 {
		t.Errorf("the blocked answer is not listed: %v", ids)
	}
}

// twoWayHistory is a request log with the two directions grouped as the
// database groups them.
type twoWayHistory struct {
	*fakeHistory
	pairs []twoWayPair
}

func (h *twoWayHistory) RequestCounts(context.Context, string, time.Time, time.Time) ([]store.RequestCount, error) {
	var out []store.RequestCount
	for _, p := range h.pairs {
		out = append(out, store.RequestCount{Provider: "openai", Action: p.in, OutputAction: p.out, Requests: 1})
	}
	return out, nil
}

func TestTwoWay_DatabaseCountsEachRequestOnce(t *testing.T) {
	pairs := twoWayPairs()
	checkTwoWayStats(t, getJSON(t, histConfig(&twoWayHistory{newFakeHistory(), pairs}, nil), "/stats"), pairs)
	for _, p := range pairs {
		t.Run(p.in+"_"+p.out, func(t *testing.T) {
			one := []twoWayPair{p}
			checkTwoWayStats(t, getJSON(t, histConfig(&twoWayHistory{newFakeHistory(), one}, nil), "/stats"), one)
		})
	}
}
