package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/yatuk/tamga/internal/events"
	"github.com/yatuk/tamga/internal/scanner"
)

// TestPG_TwoWay stores one request for every action on the way in with every
// action on the answer, and holds each query of request_logs to the same
// requests in process memory: a request counts once, by its outcome, and a
// filter matches either direction.
func TestPG_TwoWay(t *testing.T) {
	skipIfNoDB(t)
	s := newTestPostgresStore(t)
	defer func() { _ = s.Close() }()
	pgCleanTruncate(t, s)
	if err := s.EnsureRequestLogColumns(context.Background()); err != nil {
		t.Fatal(err)
	}
	testTwoWay(t, s, true)
}

// The binary may start before the columns that describe the answer exist:
// the same queries then count the request alone.
func TestPG_TwoWay_TableWithoutAnswerColumns(t *testing.T) {
	skipIfNoDB(t)
	s := newTestPostgresStore(t)
	defer func() { _ = s.Close() }()
	pgCleanTruncate(t, s)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `ALTER TABLE request_logs DROP COLUMN output_action, DROP COLUMN output_findings`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := s.pool.Exec(ctx, `ALTER TABLE request_logs ADD COLUMN output_action TEXT DEFAULT '', ADD COLUMN output_findings JSONB DEFAULT '[]'`); err != nil {
			t.Error(err)
		}
	}()
	s.schema.Store(nil)
	testTwoWay(t, s, false)
}

func testTwoWay(t *testing.T, s *PostgresStore, answers bool) {
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-30 * time.Minute)
	from, to := at.Add(-time.Hour), at.Add(time.Hour)

	actions := append(events.ActionOrder(), "PASS")
	var evs []events.Event
	var rows []RequestLog
	add := func(e events.Event) {
		e.OrgID, e.Timestamp, e.EventType = testOrgID, at, "request_scanned"
		if e.Action == "BLOCK" {
			e.EventType = "request_blocked"
		}
		row, ok := RequestLogFromEvent(e, testOrgID, nil)
		if !ok {
			t.Fatalf("no row for %+v", e)
		}
		rows = append(rows, row)
		if !answers {
			e.OutputAction, e.OutputFindings = "", nil
		}
		evs = append(evs, e)
	}
	for _, in := range actions {
		for _, out := range append([]string{""}, actions...) {
			e := events.Event{RequestID: "tw-" + in + "-" + out, Provider: "openai", Action: in, OutputAction: out, OutputScanned: out != ""}
			if in != "PASS" {
				e.Findings = []scanner.Finding{{Type: "pii", Category: "asked-" + strings.ToLower(in), Severity: "high", Match: "j***"}}
			}
			if out != "" && out != "PASS" {
				e.OutputFindings = []scanner.Finding{{Type: "remote_exec", Category: "answered-" + strings.ToLower(out), Severity: "critical", Match: "curl ***"}}
			}
			add(e)
		}
	}
	// An answer LiteLLM handed over: its findings are in both columns.
	if answers {
		f := []scanner.Finding{{Type: "secret", Category: "aws_key", Severity: "critical", Match: "AKIA****"}}
		add(events.Event{RequestID: "tw-litellm", Provider: "litellm", Endpoint: "/v1/litellm (response)", Direction: "output",
			Action: "BLOCK", OutputAction: "BLOCK", Findings: f, OutputFindings: f, OutputScanned: true})
	}
	if err := s.insertBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}

	want := map[string]int64{}
	for _, e := range evs {
		want[e.Outcome()]++
	}

	counts, err := s.RequestCounts(ctx, testOrgID, from, to)
	if err != nil {
		t.Fatal(err)
	}
	got, total := map[string]int64{}, int64(0)
	for _, c := range counts {
		got[events.Outcome(c.Action, c.OutputAction)] += c.Requests
		total += c.Requests
	}
	sameCounts(t, "RequestCounts", got, want)
	if total != int64(len(evs)) {
		t.Errorf("RequestCounts adds up to %d of %d requests", total, len(evs))
	}

	buckets, err := s.RequestTimeseries(ctx, testOrgID, from, to, "hour")
	if err != nil || len(buckets) != 1 {
		t.Fatalf("RequestTimeseries: %+v, %v", buckets, err)
	}
	b := buckets[0]
	sameCounts(t, "RequestTimeseries", map[string]int64{
		"BLOCK": b.Blocked, "ROUTE": b.Routed, "STRIP": b.Stripped, "REDACT": b.Redacted, "WARN": b.Warned, "LOG": b.Logged,
		"PASS": b.Total - b.Blocked - b.Routed - b.Stripped - b.Redacted - b.Warned - b.Logged,
	}, want)
	if b.Total != int64(len(evs)) {
		t.Errorf("RequestTimeseries total = %d, want %d", b.Total, len(evs))
	}

	found, err := s.FindingCounts(ctx, testOrgID, from, to)
	if err != nil {
		t.Fatal(err)
	}
	gotFound, wantFound := map[string]int64{}, map[string]int64{}
	for _, f := range found {
		gotFound[f.Category] += f.Count
	}
	for _, e := range evs {
		for _, f := range e.AllFindings() {
			wantFound[f.Category]++
		}
	}
	sameCounts(t, "FindingCounts", gotFound, wantFound)

	// Every filter gives the requests memory gives for it, and counts each of
	// them once.
	searches := []EventSearchParams{{}, {FindingType: "REMOTE_EXEC"}, {FindingType: "pii"}, {Severity: "critical"}, {Category: "answered"},
		{Technique: "asked-red"}, {Q: "curl"}, {Q: "tw-block"}, {Action: "PASS,WARN"}, {Action: "BLOCK,ROUTE,REDACT,STRIP,WARN"},
		{Action: "strip", FindingType: "remote_exec"}}
	for _, a := range actions {
		searches = append(searches, EventSearchParams{Action: a})
	}
	for _, base := range searches {
		for _, direction := range []string{"", events.DirectionInput, events.DirectionOutput} {
			p := base
			p.Direction, p.Since, p.Until, p.Limit = direction, from, to, 200
			name := fmt.Sprintf("%+v", p)
			var ids []string
			byAction := map[string]int64{}
			for _, e := range evs {
				side, ok := e.Side(direction)
				if ok && events.MatchEventSearch(side, p.Action, "", false, p.FindingType, p.Severity, p.Category, p.Technique, p.Q, from, to) {
					ids = append(ids, e.RequestID)
					byAction[events.Outcome(side.Action, side.OutputAction)]++
				}
			}
			list, n, err := s.SearchSecurityEvents(ctx, testOrgID, p)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var listed []string
			for _, ev := range list {
				listed = append(listed, ev.RequestID)
			}
			sort.Strings(ids)
			sort.Strings(listed)
			if strings.Join(listed, " ") != strings.Join(ids, " ") || n != len(ids) {
				t.Errorf("%s:\n the table gives %v (total %d)\n memory gives    %v", name, listed, n, ids)
			}
			counted, err := s.EventActionCounts(ctx, testOrgID, p)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := map[string]int64{}
			for a, c := range counted {
				got[a] = int64(c)
			}
			sameCounts(t, "EventActionCounts "+name, got, byAction)
			exported, _, err := s.ExportRequestRecords(ctx, testOrgID, p, 0)
			if err != nil || len(exported) != len(ids) {
				t.Errorf("%s: export gives %d rows (%v), want %d", name, len(exported), err, len(ids))
			}
		}
	}

	// The list says what was done about the answer, and what was found in it.
	list, _, err := s.SearchSecurityEvents(ctx, testOrgID, EventSearchParams{Q: "tw-PASS-BLOCK", Since: from, Until: to})
	if err != nil || len(list) != 1 {
		t.Fatalf("one request: %+v, %v", list, err)
	}
	if ev := list[0]; answers && (ev.ActionTaken != "pass" || ev.OutputAction != "block" || !strings.Contains(string(ev.OutputFindings), "remote_exec")) {
		t.Errorf("the list hides the blocked answer: %+v", ev)
	}
	if ev := list[0]; !answers && (ev.OutputAction != "" || ev.OutputFindings != nil) {
		t.Errorf("a table without the columns says something about the answer: %+v", ev)
	}
}

func sameCounts(t *testing.T, what string, got, want map[string]int64) {
	t.Helper()
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: %s = %d, want %d", what, k, got[k], n)
		}
	}
	for k, n := range got {
		if want[k] == 0 && n != 0 {
			t.Errorf("%s: %s = %d, want none", what, k, n)
		}
	}
}
