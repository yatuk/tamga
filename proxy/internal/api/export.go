package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/yatuk/tamga/internal/events"
	"github.com/yatuk/tamga/internal/providers"
	"github.com/yatuk/tamga/internal/store"
)

// handleEventsExport returns filtered events as CSV or JSON: from
// request_logs when there is a database (newest first, at most
// store.ExportMaxRows rows; X-Tamga-Export-Truncated says when more
// matched), from the in-memory recent buffer otherwise.
//
// Query params (all optional):
//
//	format=csv|json (default csv)
//	action=BLOCK|ROUTE|STRIP|REDACT|WARN|LOG|PASS
//	direction=input|output (default: either)
//	provider=openai|anthropic|...|shadow
//	range=24h|7d|30d (default 7d)
//	request_id=<substring>
//	finding_type, severity, category, technique, q, since, until: as GET /events
func (cfg Config) handleEventsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.ToLower(q.Get("format"))
	if format == "" {
		format = "csv"
	}
	provider := strings.ToLower(strings.TrimSpace(q.Get("provider")))
	rng := strings.ToLower(q.Get("range"))
	if rng == "" {
		rng = "7d"
	}
	ridSub := strings.ToLower(strings.TrimSpace(q.Get("request_id")))

	// The filters and the window of the event list, so the file holds the
	// rows the list shows. The range is read as before ("1h" is one hour).
	p, err := parseEventSearchQuery(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_query"})
		return
	}
	if strings.TrimSpace(q.Get("since")) == "" {
		p.Since = time.Now().UTC().Add(-time.Duration(rangeMillis(rng)) * time.Millisecond)
	}
	p.RequestID = ridSub

	rows := []events.EventJSON{}
	source := sourceMemory
	truncated := false
	if h := cfg.history(); h != nil {
		ctx, cancel := context.WithTimeout(r.Context(), exportTimeout)
		recs, more, err := h.ExportRequestRecords(ctx, cfg.DefaultOrgID, p, store.ExportMaxRows)
		cancel()
		if err == nil {
			source = sourceDatabase
			truncated = more
			rows = make([]events.EventJSON, 0, len(recs))
			for _, rec := range recs {
				rows = append(rows, storedEventJSON(rec))
			}
		} else {
			historyUnavailable("events export", err)
		}
	}
	if source == sourceMemory && cfg.Recent != nil {
		evs := cfg.Recent.Latest(0)
		for _, e := range evs {
			if e.Timestamp.IsZero() || e.Timestamp.Before(p.Since) || e.Timestamp.After(p.Until) {
				continue
			}
			// A request's own event only, as in the database.
			if !requestEvent(e) || !cfg.ownEvent(e) {
				continue
			}
			side, judged := e.Side(p.Direction)
			if !judged || !events.MatchEventSearch(side, p.Action, "", false, p.FindingType, p.Severity, p.Category, p.Technique, p.Q, time.Time{}, time.Time{}) {
				continue
			}
			if provider != "" && provider != "all" {
				if provider == "shadow" {
					if !providers.IsShadow(e.Provider) {
						continue
					}
				} else if !strings.EqualFold(e.Provider, provider) {
					continue
				}
			}
			if ridSub != "" && !strings.Contains(strings.ToLower(e.RequestID), ridSub) {
				continue
			}
			rows = append(rows, events.EventToJSON(e))
		}
	}

	w.Header().Set(dataSourceHeader, source)
	if truncated {
		// More rows matched than one export returns: the file is the newest
		// store.ExportMaxRows of them, and says so.
		w.Header().Set(exportTruncatedHeader, "true")
	}

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=tamga-events-%s.json", time.Now().UTC().Format("20060102-150405")))
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"events": rows, "total": len(rows)})
	default:
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{"request_id", "timestamp", "provider", "model", "action", "event_type", "findings_count", "scan_latency_ms", "input_risk_pct", "output_action", "outcome"})
		for _, row := range rows {
			_ = cw.Write([]string{
				csvSafe(row.RequestID),
				row.Timestamp.Format(time.RFC3339Nano),
				csvSafe(row.Provider),
				csvSafe(row.Model),
				csvSafe(row.Action),
				csvSafe(row.EventType),
				fmt.Sprintf("%d", row.FindingsCount),
				fmt.Sprintf("%.2f", row.ScanLatencyMs),
				fmt.Sprintf("%d", row.InputRiskPct),
				csvSafe(row.OutputAction),
				csvSafe(row.Outcome),
			})
		}
		cw.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=tamga-events-%s.csv", time.Now().UTC().Format("20060102-150405")))
		_, _ = w.Write(buf.Bytes())
	}
}

// csvSafe neutralises spreadsheet formula injection for cells that start
// with =, @, +, or - by prefixing them with a single quote.
func csvSafe(v string) string {
	if len(v) > 0 && (v[0] == '=' || v[0] == '@' || v[0] == '+' || v[0] == '-') {
		return "'" + v
	}
	return v
}
