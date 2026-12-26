package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/yatuk/tamga/internal/events"
	"github.com/yatuk/tamga/internal/providers"
	"github.com/yatuk/tamga/internal/scanner"
)

// The queries in this file answer the console from request_logs, the record
// of what the proxy scanned. Every one of them names an organisation and a
// time window, so it runs on idx_request_logs_org_time and prunes the monthly
// partitions outside the window, and every one is bounded by a LIMIT.

const (
	// historyGroupLimit bounds the rows an aggregate returns. An aggregate
	// that reaches it fails with ErrTooManyGroups: part of a total is not
	// handed back as the total.
	historyGroupLimit = 5000
	// riskCountCap is the count above which more findings of one type no
	// longer move a risk score (scanner.CalculateRisk adds for at most five
	// extra findings). Capping there keeps the distinct profiles few.
	riskCountCap = 6
	// timeseriesLimit covers 30 days of minute buckets.
	timeseriesLimit = 50000
	// ExportMaxRows is the most rows one export returns.
	ExportMaxRows = 50000
	exportTimeout = 60 * time.Second
)

// ErrTooManyGroups means an aggregate over request_logs had more groups than
// it may return, so its answer would have been partial.
var ErrTooManyGroups = errors.New("store: aggregate exceeds the group limit")

// RequestRecord is one request_logs row, with what the table holds about it.
// A value the row does not hold is nil or empty here, not zero: rows written
// by older versions lack most of what follows the latencies. The input risk
// is not stored; it is a function of the findings.
type RequestRecord struct {
	RequestID   string
	Provider    string
	Model       string
	ModelFamily string
	Endpoint    string
	ActionTaken string
	// InputTokens and OutputTokens are nil when the counts are not known.
	InputTokens   *int
	OutputTokens  *int
	Findings      json.RawMessage
	FindingsCount int
	// ScanLatencyMs and TotalLatencyMs are zero when they were not recorded.
	ScanLatencyMs  float64
	TotalLatencyMs float64
	CreatedAt      time.Time
	// CostUSD is nil when no cost is known.
	CostUSD     *float64
	CacheStatus string
	// OutputFindings and OutputRisk are nil when the response was not scanned.
	OutputFindings json.RawMessage
	OutputAction   string
	OutputRisk     json.RawMessage
	PolicyName     string
	PolicyVersion  string
	// RoutePool is empty when no ROUTE verdict named a pool for the request.
	RoutePool string
	// ClassifierScores is nil unless the classifier service ran a shadow
	// model for the request (events.ClassifierRecord).
	ClassifierScores json.RawMessage
}

// RequestCount is the number of requests for one provider, action and action
// on the answer, with the sum of their scan latencies. What such a request
// counts as is events.Outcome of the two actions.
type RequestCount struct {
	Provider         string
	Action           string // upper case
	OutputAction     string // upper case; empty when nothing was decided about the answer
	Requests         int64
	ScanLatencySumMs float64
	// ScanSamples is the number of those requests that have a scan latency.
	ScanSamples int64
}

// RequestBucket is one bucket of a request timeseries. Each request is in
// Total and in at most one of the others, by its outcome (events.Outcome).
type RequestBucket struct {
	Start       time.Time // UTC
	Total       int64
	Blocked     int64
	Redacted    int64
	Warned      int64
	Routed      int64 // answered by an internal pool (action ROUTE)
	Stripped    int64
	Logged      int64
	ScanP95Ms   float64
	ScanSamples int64
}

// FindingCount is the number of findings with one type, category and severity.
type FindingCount struct {
	Type     string
	Category string
	Severity string // lower case
	Count    int64
}

// ModelCount is the number of requests one provider and model served.
type ModelCount struct {
	Provider    string
	Model       string
	ModelFamily string
	Requests    int64
}

// RiskProfile is a set of findings, reduced to what a risk score depends on
// (type and severity), and the number of requests that had it.
type RiskProfile struct {
	Findings []scanner.Finding
	Requests int64
}

func scanRequestRecord(row pgx.Row) (RequestRecord, error) {
	var rec RequestRecord
	var findings, outputFindings, outputRisk, classifierScores []byte
	err := row.Scan(&rec.RequestID, &rec.Provider, &rec.Model, &rec.ModelFamily,
		&rec.Endpoint, &rec.ActionTaken, &rec.InputTokens, &rec.OutputTokens,
		&findings, &rec.FindingsCount, &rec.ScanLatencyMs, &rec.TotalLatencyMs, &rec.CreatedAt,
		&rec.CostUSD, &rec.CacheStatus, &outputFindings, &rec.OutputAction, &outputRisk,
		&rec.PolicyName, &rec.PolicyVersion, &rec.RoutePool, &classifierScores)
	if err != nil {
		return rec, err
	}
	rec.Findings = json.RawMessage(findingsOrEmpty(findings))
	if len(outputFindings) > 0 {
		rec.OutputFindings = json.RawMessage(outputFindings)
	}
	if len(outputRisk) > 0 {
		rec.OutputRisk = json.RawMessage(outputRisk)
	}
	if len(classifierScores) > 0 {
		rec.ClassifierScores = json.RawMessage(classifierScores)
	}
	return rec, nil
}

// requestRecordByID is the lookup of GetRequestRecord, after its column list.
// Equality on the organisation and the request id, a range and the order on
// the time: the shape of idx_request_logs_org_request.
const requestRecordByID = `
FROM request_logs
WHERE org_id = $1 AND created_at >= $2 AND request_id = $3
ORDER BY created_at DESC
LIMIT 1`

// GetRequestRecord returns the newest row with the given request id in the
// organisation, no older than since, or nil when there is none. The lookup is
// answered by idx_request_logs_org_request (migration 017), one probe for each
// monthly partition in the window; on a table without that index it walks the
// organisation's rows in the window.
func (s *PostgresStore) GetRequestRecord(ctx context.Context, orgID, requestID string, since time.Time) (*RequestRecord, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	if requestID == "" {
		return nil, nil
	}
	ctx2, cancel := context.WithTimeout(ctx, getStatsTimeout)
	defer cancel()
	rec, err := scanRequestRecord(s.pool.QueryRow(ctx2,
		"SELECT "+s.requestLogSchema(ctx2).selectSQL+requestRecordByID, org, since.UTC(), requestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// SQL for the action of a request_logs row in one direction, in upper case.
// Rows written by older versions hold either case.
const (
	inputActionSQL  = `upper(btrim(action_taken))`
	outputActionSQL = `upper(btrim(COALESCE(output_action, '')))`
	noActionSQL     = `''::text`
)

// outcomeSQL is events.Outcome in SQL, for two expressions that give an
// action in upper case. It is built from events.ActionOrder, so there is one
// order.
func outcomeSQL(input, output string) string {
	var b strings.Builder
	b.WriteString("CASE")
	for _, a := range events.ActionOrder() {
		fmt.Fprintf(&b, " WHEN '%s' IN (%s, %s) THEN '%s'", a, input, output, a)
	}
	b.WriteString(" ELSE 'PASS' END")
	return b.String()
}

// litellmAnswerSQL is true for a row that is an answer LiteLLM handed over
// (events.Event.Direction is "output"): the request is a row of its own, and
// this one holds the answer's verdict and findings in the columns of both
// directions. The endpoint is what says so in the table.
const litellmAnswerSQL = `(COALESCE(provider, '') = '` + providers.LiteLLMBridge + `' AND COALESCE(endpoint, '') LIKE '% (response)')`

// outputActionColumn is outputActionSQL, or no action on a table that has no
// column for it yet.
func (s *PostgresStore) outputActionColumn(ctx context.Context) string {
	if s.requestLogSchema(ctx).hasOutput() {
		return outputActionSQL
	}
	return noActionSQL
}

// searchable is p with what the table can be searched by.
func (s *PostgresStore) searchable(ctx context.Context, p EventSearchParams) EventSearchParams {
	p.noOutput = !s.requestLogSchema(ctx).hasOutput()
	return p
}

// RequestCounts counts the organisation's requests in [from, to] by provider,
// action and the action on the answer. A scan latency of zero is one that was not recorded (older
// versions stored whole milliseconds, or nothing), so it is in neither the
// sum nor the samples.
func (s *PostgresStore) RequestCounts(ctx context.Context, orgID string, from, to time.Time) ([]RequestCount, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	ctx2, cancel := context.WithTimeout(ctx, getStatsTimeout)
	defer cancel()
	rows, err := s.pool.Query(ctx2, `
SELECT COALESCE(provider,''), `+inputActionSQL+`, `+s.outputActionColumn(ctx2)+`, COUNT(*),
  COALESCE(SUM(scan_latency_ms::float8) FILTER (WHERE scan_latency_ms > 0), 0)::float8,
  COUNT(*) FILTER (WHERE scan_latency_ms > 0)
FROM request_logs
WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
GROUP BY 1, 2, 3
ORDER BY 4 DESC
LIMIT $4`, org, from.UTC(), to.UTC(), historyGroupLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestCount
	for rows.Next() {
		var c RequestCount
		if err := rows.Scan(&c.Provider, &c.Action, &c.OutputAction, &c.Requests, &c.ScanLatencySumMs, &c.ScanSamples); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > historyGroupLimit {
		return nil, ErrTooManyGroups
	}
	return out, nil
}

// RequestTimeseries counts the organisation's requests in [from, to] per
// bucket ("minute", "hour" or "day"), ascending. Buckets start on UTC
// boundaries; a bucket with no requests has no row. A request is counted by
// its outcome over both directions (see RequestBucket). The p95 is over the
// requests that have a scan latency (see RequestCounts).
func (s *PostgresStore) RequestTimeseries(ctx context.Context, orgID string, from, to time.Time, bucket string) ([]RequestBucket, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	switch bucket {
	case "minute", "hour", "day":
	default:
		return nil, fmt.Errorf("bucket %q: want minute, hour or day", bucket)
	}
	ctx2, cancel := context.WithTimeout(ctx, getStatsTimeout)
	defer cancel()
	rows, err := s.pool.Query(ctx2, `
SELECT date_trunc($4::text, created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS bucket,
  COUNT(*),
  COUNT(*) FILTER (WHERE outcome = 'BLOCK'),
  COUNT(*) FILTER (WHERE outcome = 'REDACT'),
  COUNT(*) FILTER (WHERE outcome = 'WARN'),
  COUNT(*) FILTER (WHERE outcome = 'ROUTE'),
  COUNT(*) FILTER (WHERE outcome = 'STRIP'),
  COUNT(*) FILTER (WHERE outcome = 'LOG'),
  COALESCE(round((percentile_disc(0.95) WITHIN GROUP (ORDER BY scan_latency_ms)
    FILTER (WHERE scan_latency_ms > 0))::numeric, 3), 0)::float8,
  COUNT(*) FILTER (WHERE scan_latency_ms > 0)
FROM (
  SELECT created_at, scan_latency_ms, `+outcomeSQL(inputActionSQL, s.outputActionColumn(ctx2))+` AS outcome
  FROM request_logs
  WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
) r
GROUP BY 1
ORDER BY 1 ASC
LIMIT $5`, org, from.UTC(), to.UTC(), bucket, timeseriesLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestBucket
	for rows.Next() {
		var b RequestBucket
		if err := rows.Scan(&b.Start, &b.Total, &b.Blocked, &b.Redacted, &b.Warned, &b.Routed, &b.Stripped, &b.Logged, &b.ScanP95Ms, &b.ScanSamples); err != nil {
			return nil, err
		}
		b.Start = b.Start.UTC()
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > timeseriesLimit {
		return nil, ErrTooManyGroups
	}
	return out, nil
}

// FindingCounts counts the findings of the organisation's requests in
// [from, to], and of their answers, by type, category and severity. A row
// that is an answer LiteLLM handed over holds its findings in both columns,
// and they are counted once.
func (s *PostgresStore) FindingCounts(ctx context.Context, orgID string, from, to time.Time) ([]FindingCount, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	ctx2, cancel := context.WithTimeout(ctx, getStatsTimeout)
	defer cancel()
	found := `
  SELECT findings AS list FROM request_logs
  WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
    AND findings_count > 0 AND jsonb_typeof(findings) = 'array'`
	if s.requestLogSchema(ctx2).hasOutput() {
		found += `
  UNION ALL
  SELECT output_findings FROM request_logs
  WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
    AND jsonb_typeof(output_findings) = 'array' AND NOT ` + litellmAnswerSQL
	}
	rows, err := s.pool.Query(ctx2, `
SELECT COALESCE(f->>'type',''), COALESCE(f->>'category',''), lower(COALESCE(f->>'severity','')), COUNT(*)
FROM (`+found+`
) r
CROSS JOIN LATERAL jsonb_array_elements(r.list) AS f
GROUP BY 1, 2, 3
ORDER BY 4 DESC
LIMIT $4`, org, from.UTC(), to.UTC(), historyGroupLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingCount
	for rows.Next() {
		var c FindingCount
		if err := rows.Scan(&c.Type, &c.Category, &c.Severity, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > historyGroupLimit {
		return nil, ErrTooManyGroups
	}
	return out, nil
}

// ModelCounts counts the organisation's requests in [from, to] by provider,
// model and model family.
func (s *PostgresStore) ModelCounts(ctx context.Context, orgID string, from, to time.Time) ([]ModelCount, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	ctx2, cancel := context.WithTimeout(ctx, getStatsTimeout)
	defer cancel()
	rows, err := s.pool.Query(ctx2, `
SELECT COALESCE(provider,''), COALESCE(model,''), COALESCE(model_family,''), COUNT(*)
FROM request_logs
WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
GROUP BY 1, 2, 3
ORDER BY 4 DESC
LIMIT $4`, org, from.UTC(), to.UTC(), historyGroupLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModelCount
	for rows.Next() {
		var c ModelCount
		if err := rows.Scan(&c.Provider, &c.Model, &c.ModelFamily, &c.Requests); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > historyGroupLimit {
		return nil, ErrTooManyGroups
	}
	return out, nil
}

// RiskProfiles groups the organisation's requests in [from, to] that had
// findings by what their risk score depends on: the type and severity of
// each finding and how many there were, counted up to riskCountCap. The
// score itself stays in scanner.CalculateRisk; a request with no findings
// has no profile and a risk of zero.
func (s *PostgresStore) RiskProfiles(ctx context.Context, orgID string, from, to time.Time) ([]RiskProfile, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	ctx2, cancel := context.WithTimeout(ctx, getStatsTimeout)
	defer cancel()
	rows, err := s.pool.Query(ctx2, `
SELECT p.profile::text, COUNT(*)
FROM (
  SELECT (
    SELECT jsonb_agg(jsonb_build_object('type', g.t, 'severity', g.sev, 'n', g.n) ORDER BY g.t, g.sev)
    FROM (
      SELECT COALESCE(f->>'type','') AS t, lower(btrim(COALESCE(f->>'severity',''))) AS sev,
        LEAST(COUNT(*), $5::bigint) AS n
      FROM jsonb_array_elements(r.findings) AS f
      GROUP BY 1, 2
    ) g
  ) AS profile
  FROM request_logs r
  WHERE r.org_id = $1 AND r.created_at >= $2 AND r.created_at <= $3
    AND r.findings_count > 0 AND jsonb_typeof(r.findings) = 'array'
) p
WHERE p.profile IS NOT NULL
GROUP BY p.profile
ORDER BY 2 DESC
LIMIT $4`, org, from.UTC(), to.UTC(), historyGroupLimit+1, riskCountCap)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RiskProfile
	for rows.Next() {
		var raw string
		var p RiskProfile
		if err := rows.Scan(&raw, &p.Requests); err != nil {
			return nil, err
		}
		var parts []struct {
			Type     string `json:"type"`
			Severity string `json:"severity"`
			N        int    `json:"n"`
		}
		if err := json.Unmarshal([]byte(raw), &parts); err != nil {
			return nil, fmt.Errorf("risk profile: %w", err)
		}
		for _, part := range parts {
			for i := 0; i < part.N; i++ {
				p.Findings = append(p.Findings, scanner.Finding{Type: part.Type, Severity: part.Severity})
			}
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > historyGroupLimit {
		return nil, ErrTooManyGroups
	}
	return out, nil
}

// ExportRequestRecords returns the organisation's rows that match p, newest
// first, up to max (at most ExportMaxRows), and whether more rows matched
// than were returned. Page and Limit in p are ignored.
func (s *PostgresStore) ExportRequestRecords(ctx context.Context, orgID string, p EventSearchParams, max int) ([]RequestRecord, bool, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, false, fmt.Errorf("org id: %w", err)
	}
	if max < 1 || max > ExportMaxRows {
		max = ExportMaxRows
	}
	ctx2, cancel := context.WithTimeout(ctx, exportTimeout)
	defer cancel()
	where, args := eventSearchWhere(org, s.searchable(ctx2, p))
	rows, err := s.pool.Query(ctx2, fmt.Sprintf(`
SELECT `+s.requestLogSchema(ctx2).selectSQL+`
FROM request_logs
%s
ORDER BY created_at DESC
LIMIT $%d`, where, len(args)+1), append(args, max+1)...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []RequestRecord
	for rows.Next() {
		rec, err := scanRequestRecord(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > max {
		return out[:max], true, nil
	}
	return out, false, nil
}

// EventActionCounts counts the organisation's rows that match p, by outcome
// (events.Outcome): each row once, as the stronger of the action on the
// request and the one on its answer. With p.Direction set it is the action in
// that direction. Page and Limit in p are
// ignored: the counts are of every matching row, so a list that shows one
// page of them can say how many there are of each kind.
func (s *PostgresStore) EventActionCounts(ctx context.Context, orgID string, p EventSearchParams) (map[string]int, error) {
	org, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	ctx2, cancel := context.WithTimeout(ctx, getStatsTimeout)
	defer cancel()
	p = s.searchable(ctx2, p)
	where, args := eventSearchWhere(org, p)
	rows, err := s.pool.Query(ctx2, `
SELECT `+outcomeSQL(searchedActions(p))+`, COUNT(*)
FROM request_logs
`+where+`
GROUP BY 1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var action string
		var n int
		if err := rows.Scan(&action, &n); err != nil {
			return nil, err
		}
		out[action] = n
	}
	return out, rows.Err()
}

// shadowCondition is the filter for shadow AI on request_logs, with the
// argument it takes at place arg. It is providers.IsShadow in SQL: a
// provider is named (a row with none, NULL or empty, is not shadow) and,
// without case or surrounding space, is not in providers.NotShadow. The
// list is an argument, so there is one list and no name is ever part of the
// statement.
func shadowCondition(arg int) (string, []string) {
	return fmt.Sprintf(`COALESCE(btrim(lower(provider)), '') <> '' AND NOT (btrim(lower(provider)) = ANY($%d::text[]))`, arg),
		providers.NotShadow()
}

// searchedActions are the expressions for the two actions a search with p
// looks at. A search of one direction sees the other as not judged
// (events.Event.Side).
func searchedActions(p EventSearchParams) (input, output string) {
	input, output = inputActionSQL, outputActionSQL
	if p.noOutput {
		output = noActionSQL
	}
	switch p.Direction {
	case events.DirectionInput:
		output = noActionSQL
	case events.DirectionOutput:
		input, output = output, noActionSQL
	}
	return input, output
}

// searchedFindings is the expression for the findings a search with p looks
// at, as one JSON array: the request's, the answer's, or both.
func searchedFindings(p EventSearchParams) string {
	const output = `COALESCE(output_findings, '[]'::jsonb)`
	switch {
	case p.noOutput && p.Direction == events.DirectionOutput:
		return `'[]'::jsonb`
	case p.noOutput || p.Direction == events.DirectionInput:
		return `findings`
	case p.Direction == events.DirectionOutput:
		return output
	}
	return `(findings || ` + output + `)`
}

// eventSearchWhere builds the WHERE clause and its arguments for a search of
// one organisation's request_logs. The window defaults to the last 7 days.
// It is events.MatchEventSearch in SQL: a filter by action or by finding
// matches either direction of a request unless p.Direction names one.
func eventSearchWhere(org uuid.UUID, p EventSearchParams) (string, []interface{}) {
	until := p.Until
	if until.IsZero() {
		until = time.Now().UTC()
	}
	since := p.Since
	if since.IsZero() {
		since = until.AddDate(0, 0, -7)
	}

	args := []interface{}{org, since, until}
	var where strings.Builder
	where.WriteString(`WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3`)
	next := func() int {
		return len(args) + 1
	}

	input, output := searchedActions(p)
	findings := searchedFindings(p)
	// One direction only: the rows in which something was judged there.
	switch p.Direction {
	case events.DirectionInput:
		where.WriteString(" AND NOT " + litellmAnswerSQL)
	case events.DirectionOutput:
		where.WriteString(" AND " + input + " <> ''")
	}
	if wanted := events.ActionSet(p.Action); len(wanted) > 0 {
		// PASS asks for what passed untouched, so it is matched by the
		// outcome; any other action by either direction.
		i := next()
		fmt.Fprintf(&where, " AND (%[2]s = ANY(array_remove($%[1]d::text[], 'PASS')) OR %[3]s = ANY(array_remove($%[1]d::text[], 'PASS')) OR ('PASS' = ANY($%[1]d::text[]) AND %[4]s = 'PASS'))",
			i, input, output, outcomeSQL(input, output))
		args = append(args, wanted)
	}
	prov := strings.ToLower(strings.TrimSpace(p.Provider))
	if p.ShadowOnly || prov == "shadow" {
		cond, known := shadowCondition(next())
		where.WriteString(" AND " + cond)
		args = append(args, known)
	} else if prov != "" && prov != "all" {
		i := next()
		fmt.Fprintf(&where, " AND lower(provider) = $%d", i)
		args = append(args, prov)
	}
	if ft := strings.TrimSpace(p.FindingType); ft != "" {
		i := next()
		fmt.Fprintf(&where, ` AND EXISTS (SELECT 1 FROM jsonb_array_elements(%s) elem WHERE lower(elem->>'type') = lower($%d))`, findings, i)
		args = append(args, ft)
	}
	if sev := strings.TrimSpace(p.Severity); sev != "" {
		i := next()
		fmt.Fprintf(&where, ` AND EXISTS (SELECT 1 FROM jsonb_array_elements(%s) elem WHERE lower(elem->>'severity') = lower($%d))`, findings, i)
		args = append(args, sev)
	}
	if cat := strings.TrimSpace(p.Category); cat != "" {
		i := next()
		fmt.Fprintf(&where, ` AND EXISTS (SELECT 1 FROM jsonb_array_elements(%s) elem WHERE elem->>'category' ILIKE $%d)`, findings, i)
		args = append(args, "%"+cat+"%")
	}
	if tech := strings.TrimSpace(p.Technique); tech != "" {
		i := next()
		fmt.Fprintf(&where, " AND %s::text ILIKE $%d", findings, i)
		args = append(args, "%"+tech+"%")
	}
	if q := strings.TrimSpace(p.Q); q != "" {
		pat := "%" + q + "%"
		i := next()
		fmt.Fprintf(&where, " AND (request_id ILIKE $%d OR %s::text ILIKE $%d)", i, findings, i)
		args = append(args, pat)
	}
	if rid := strings.TrimSpace(p.RequestID); rid != "" {
		// position() and not ILIKE: the text is a literal, not a pattern.
		i := next()
		fmt.Fprintf(&where, " AND position(lower($%d::text) in lower(request_id)) > 0", i)
		args = append(args, rid)
	}
	return where.String(), args
}
