package api

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/yatuk/tamga/internal/classifier"
	"github.com/yatuk/tamga/internal/extract"
	"github.com/yatuk/tamga/internal/scanner"
	"github.com/yatuk/tamga/internal/store"
	"github.com/yatuk/tamga/internal/upstream"
	"github.com/yatuk/tamga/internal/webhooks"
)

// handleMetrics exposes a Prometheus text-format snapshot of the proxy.
//
// This is a minimal, dependency-free implementation that emits the key
// counters already tracked by events.Metrics plus a few runtime gauges. We
// intentionally keep it under adminAuth since it can reveal traffic volume.
func (cfg Config) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.1.1; charset=utf-8")

	if cfg.Metrics != nil {
		// A request is in at most one of the counters by action: by the
		// stronger of what was done about it and about its answer. What is
		// left of tamga_requests_total passed untouched.
		_, _ = fmt.Fprintln(w, "# HELP tamga_requests_total Total proxied requests scanned.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_requests_total counter")
		_, _ = fmt.Fprintf(w, "tamga_requests_total %d\n", cfg.Metrics.TotalRequests.Load())
		_, _ = fmt.Fprintln(w, "# HELP tamga_blocked_total Total requests blocked by policy, or whose answer was.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_blocked_total counter")
		_, _ = fmt.Fprintf(w, "tamga_blocked_total %d\n", cfg.Metrics.Blocked.Load())
		_, _ = fmt.Fprintln(w, "# HELP tamga_redacted_total Total requests with something redacted in them or in their answer.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_redacted_total counter")
		_, _ = fmt.Fprintf(w, "tamga_redacted_total %d\n", cfg.Metrics.Redacted.Load())
		_, _ = fmt.Fprintln(w, "# HELP tamga_warned_total Total requests that triggered a WARN action, on the way in or in the answer.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_warned_total counter")
		_, _ = fmt.Fprintf(w, "tamga_warned_total %d\n", cfg.Metrics.Warned.Load())
		_, _ = fmt.Fprintln(w, "# HELP tamga_routed_total Total requests answered by an internal pool (action ROUTE).")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_routed_total counter")
		_, _ = fmt.Fprintf(w, "tamga_routed_total %d\n", cfg.Metrics.Routed.Load())
		_, _ = fmt.Fprintln(w, "# HELP tamga_stripped_total Total requests that went on with a whole text stripped out (action STRIP).")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_stripped_total counter")
		_, _ = fmt.Fprintf(w, "tamga_stripped_total %d\n", cfg.Metrics.Stripped.Load())
		_, _ = fmt.Fprintln(w, "# HELP tamga_logged_total Total requests let through unchanged with their findings recorded (action LOG).")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_logged_total counter")
		_, _ = fmt.Fprintf(w, "tamga_logged_total %d\n", cfg.Metrics.Logged.Load())
		// The answers alone, whatever was done about their requests. One
		// answer is counted once, however many parts of a stream were judged.
		_, _ = fmt.Fprintln(w, "# HELP tamga_answer_actions_total Answers an action was taken on, by action.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_answer_actions_total counter")
		answers := loadCounters(&cfg.Metrics.Answers)
		for _, a := range []struct {
			action string
			count  int64
		}{{"block", answers.blocked}, {"strip", answers.stripped}, {"redact", answers.redacted}, {"warn", answers.warned}, {"log", answers.logged}} {
			_, _ = fmt.Fprintf(w, "tamga_answer_actions_total{action=%q} %d\n", a.action, a.count)
		}
	}

	// Latency histogram approximation from RecentBuffer — real bucket metrics
	// would be emitted by the proxy hot path. This derives approximate values
	// so a scraping Prometheus can plot p50/p95 without extra wiring.
	if cfg.Recent != nil {
		evs := cfg.Recent.Latest(500)
		lat := make([]float64, 0, len(evs))
		for _, e := range evs {
			if e.ScanLatencyMs > 0 {
				lat = append(lat, e.ScanLatencyMs)
			}
		}
		if len(lat) > 0 {
			sort.Float64s(lat)
			p := func(q float64) float64 {
				idx := int(float64(len(lat)-1) * q)
				if idx < 0 {
					idx = 0
				}
				if idx >= len(lat) {
					idx = len(lat) - 1
				}
				return lat[idx]
			}
			_, _ = fmt.Fprintln(w, "# HELP tamga_scan_latency_ms Scan latency in milliseconds (derived).")
			_, _ = fmt.Fprintln(w, "# TYPE tamga_scan_latency_ms summary")
			_, _ = fmt.Fprintf(w, "tamga_scan_latency_ms{quantile=\"0.5\"} %.2f\n", p(0.5))
			_, _ = fmt.Fprintf(w, "tamga_scan_latency_ms{quantile=\"0.9\"} %.2f\n", p(0.9))
			_, _ = fmt.Fprintf(w, "tamga_scan_latency_ms{quantile=\"0.99\"} %.2f\n", p(0.99))
		}
	}

	// DFA build metrics (referenced in PATTERN_UPDATE_RUNBOOK.md alert thresholds).
	buildCount, lastBuildMs, patternBytes, totalPatterns := scanner.DFAStats()
	_, _ = fmt.Fprintln(w, "# HELP tamga_dfa_build_seconds DFA automaton build duration in seconds.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_dfa_build_seconds gauge")
	_, _ = fmt.Fprintf(w, "tamga_dfa_build_seconds %.3f\n", float64(lastBuildMs)/1000.0)
	_, _ = fmt.Fprintln(w, "# HELP tamga_dfa_pattern_bytes Approximate memory occupied by DFA patterns.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_dfa_pattern_bytes gauge")
	_, _ = fmt.Fprintf(w, "tamga_dfa_pattern_bytes %d\n", patternBytes)
	_, _ = fmt.Fprintln(w, "# HELP tamga_dfa_patterns_total Total patterns loaded into the DFA.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_dfa_patterns_total gauge")
	_, _ = fmt.Fprintf(w, "tamga_dfa_patterns_total %d\n", totalPatterns)
	_, _ = fmt.Fprintln(w, "# HELP tamga_dfa_build_total Total DFA rebuilds since process start.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_dfa_build_total counter")
	_, _ = fmt.Fprintf(w, "tamga_dfa_build_total %d\n", buildCount)

	// Per-scanner detection counters.
	_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_detections_total Total findings per scanner type.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_detections_total counter")
	for name, count := range scanner.ScannerDetectionStats() {
		_, _ = fmt.Fprintf(w, "tamga_scanner_detections_total{scanner=\"%s\"} %d\n", name, count)
	}

	// Requests a ROUTE verdict could not send to its internal pool. Each was
	// blocked; none went to the provider instead.
	_, _ = fmt.Fprintln(w, "# HELP tamga_route_unavailable_total Requests blocked because the internal pool of a ROUTE verdict could not take them, by pool and reason.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_route_unavailable_total counter")
	for key, count := range upstream.RouteUnavailableStats() {
		_, _ = fmt.Fprintf(w, "tamga_route_unavailable_total{pool=%q,reason=%q} %d\n", key[0], key[1], count)
	}

	// Scans that ran with reduced coverage (scanner panic/error, pool shedding,
	// oversized response). The proxy fails open in these cases, so a non-zero
	// rate here means traffic is passing with less inspection than configured.
	_, _ = fmt.Fprintln(w, "# HELP tamga_scan_degraded_total Scans that completed with reduced coverage, by reason.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_scan_degraded_total counter")
	for reason, count := range scanner.ScanDegradedStats() {
		_, _ = fmt.Fprintf(w, "tamga_scan_degraded_total{reason=\"%s\"} %d\n", reason, count)
	}

	// JSON bodies that parsers can read differently (duplicate keys, invalid
	// UTF-8, not JSON). Blocked or raw-scanned according to scan.on_malformed.
	_, _ = fmt.Fprintln(w, "# HELP tamga_malformed_json_total Request bodies that were ambiguous JSON, by reason.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_malformed_json_total counter")
	for reason, count := range extract.MalformedStats() {
		_, _ = fmt.Fprintf(w, "tamga_malformed_json_total{reason=\"%s\"} %d\n", reason, count)
	}

	// How request bodies were scanned: by message ("segments") or as plain
	// bytes ("raw", for shapes the extractor does not know).
	_, _ = fmt.Fprintln(w, "# HELP tamga_scan_mode_total Request bodies scanned, by mode.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_scan_mode_total counter")
	for mode, count := range extract.ScanModeStats() {
		_, _ = fmt.Fprintf(w, "tamga_scan_mode_total{mode=\"%s\"} %d\n", mode, count)
	}

	// Content block types the extractor has no rule for. They are scanned
	// generically; a count here means a provider shipped something new.
	if classifierStats != nil {
		cs := classifierStats()
		_, _ = fmt.Fprintln(w, "# HELP tamga_classifier_calls_total Calls made to the inline classifier service.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_classifier_calls_total counter")
		_, _ = fmt.Fprintf(w, "tamga_classifier_calls_total %d\n", cs.Calls)
		_, _ = fmt.Fprintln(w, "# HELP tamga_classifier_errors_total Classifier calls that failed or timed out.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_classifier_errors_total counter")
		_, _ = fmt.Fprintf(w, "tamga_classifier_errors_total %d\n", cs.Errors)
		_, _ = fmt.Fprintln(w, "# HELP tamga_classifier_cached_texts_total Texts answered from the classifier cache.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_classifier_cached_texts_total counter")
		_, _ = fmt.Fprintf(w, "tamga_classifier_cached_texts_total %d\n", cs.CachedTexts)
		_, _ = fmt.Fprintln(w, "# HELP tamga_classifier_short_circuited_total Requests not sent to the classifier because its breaker was open.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_classifier_short_circuited_total counter")
		_, _ = fmt.Fprintf(w, "tamga_classifier_short_circuited_total %d\n", cs.ShortCircuited)
	}
	// Shadow mode: how a candidate model's scores compared with the verdict
	// of the model in service, text by text. Absent until a shadow answered.
	if shadow := classifier.ShadowStats(); len(shadow) > 0 {
		_, _ = fmt.Fprintln(w, "# HELP tamga_classifier_shadow_texts_total Texts scored by the classifier's shadow model, by how it compared with the model in service (both, neither, shadow_only, primary_only, missing).")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_classifier_shadow_texts_total counter")
		for _, c := range shadow {
			_, _ = fmt.Fprintf(w, "tamga_classifier_shadow_texts_total{shadow_model=%q,outcome=%q} %d\n", c.Model, c.Outcome, c.Texts)
		}
	}
	if topicStats != nil {
		ts := topicStats()
		_, _ = fmt.Fprintln(w, "# HELP tamga_topics_calls_total Calls made to the banned-topic model.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_topics_calls_total counter")
		_, _ = fmt.Fprintf(w, "tamga_topics_calls_total %d\n", ts.Calls)
		_, _ = fmt.Fprintln(w, "# HELP tamga_topics_errors_total Banned-topic calls that failed or timed out.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_topics_errors_total counter")
		_, _ = fmt.Fprintf(w, "tamga_topics_errors_total %d\n", ts.Errors)
		_, _ = fmt.Fprintln(w, "# HELP tamga_topics_cached_texts_total Texts answered from the banned-topic cache.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_topics_cached_texts_total counter")
		_, _ = fmt.Fprintf(w, "tamga_topics_cached_texts_total %d\n", ts.CachedTexts)
		_, _ = fmt.Fprintln(w, "# HELP tamga_topics_short_circuited_total Requests not sent to the banned-topic model because its breaker was open.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_topics_short_circuited_total counter")
		_, _ = fmt.Fprintf(w, "tamga_topics_short_circuited_total %d\n", ts.ShortCircuited)
	}

	_, _ = fmt.Fprintln(w, "# HELP tamga_extract_unknown_block_total Content blocks of a type the extractor has no rule for.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_extract_unknown_block_total counter")
	for blockType, count := range extract.UnknownBlockStats() {
		_, _ = fmt.Fprintf(w, "tamga_extract_unknown_block_total{type=%q} %d\n", blockType, count)
	}

	// Scanner worker pool metrics (only when pool is enabled).
	if cfg.ScannerPool != nil {
		stats := cfg.ScannerPool.Stats()

		_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_pool_workers Worker count by state.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_pool_workers gauge")
		idle := stats.Workers - int(stats.ActiveJobs)
		if idle < 0 {
			idle = 0
		}
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_workers{state=\"idle\"} %d\n", idle)
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_workers{state=\"active\"} %d\n", stats.ActiveJobs)

		_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_pool_queue_depth Current jobs in queue.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_pool_queue_depth gauge")
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_queue_depth %d\n", stats.QueueDepth)

		_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_pool_queue_size Maximum queue capacity.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_pool_queue_size gauge")
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_queue_size %d\n", stats.QueueSize)

		if stats.Workers > 0 {
			util := float64(stats.ActiveJobs) / float64(stats.Workers)
			_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_pool_utilization Pool saturation (0.0-1.0).")
			_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_pool_utilization gauge")
			_, _ = fmt.Fprintf(w, "tamga_scanner_pool_utilization %.4f\n", util)
		}

		_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_pool_jobs_total Job counts by status.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_pool_jobs_total counter")
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_jobs_total{status=\"submitted\"} %d\n", stats.Submitted)
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_jobs_total{status=\"completed\"} %d\n", stats.Completed)
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_jobs_total{status=\"failed\"} %d\n", stats.Failed)

		_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_pool_jobs_shed_total Jobs rejected due to queue full.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_pool_jobs_shed_total counter")
		_, _ = fmt.Fprintf(w, "tamga_scanner_pool_jobs_shed_total %d\n", stats.Shed)

		// Per-scanner average latency from pool job durations.
		if len(stats.PerScanner) > 0 {
			_, _ = fmt.Fprintln(w, "# HELP tamga_scanner_job_duration_ms_avg Mean job duration per scanner (milliseconds).")
			_, _ = fmt.Fprintln(w, "# TYPE tamga_scanner_job_duration_ms_avg gauge")
			for name, js := range stats.PerScanner {
				_, _ = fmt.Fprintf(w, "tamga_scanner_job_duration_ms_avg{scanner=\"%s\"} %.2f\n", name, js.AvgMs())
			}
		}
	}

	// Dropped events counter — alerts operators when the event bus buffer is
	// undersized for current throughput. Exposed via /health/detailed as
	// "events_dropped" and here for Prometheus scraping.
	if cfg.Bus != nil {
		dropped := cfg.Bus.Dropped()
		_, _ = fmt.Fprintln(w, "# HELP tamga_events_dropped_total Events silently dropped due to full bus buffer.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_events_dropped_total counter")
		_, _ = fmt.Fprintf(w, "tamga_events_dropped_total %d\n", dropped)
	}

	// Scanned requests that did not reach request_logs: what the console
	// counts is short by these.
	_, _ = fmt.Fprintln(w, "# HELP tamga_request_log_unrecorded_total Scanned requests that could not be stored in request_logs, by reason.")
	_, _ = fmt.Fprintln(w, "# TYPE tamga_request_log_unrecorded_total counter")
	for _, u := range store.UnrecordedRequests() {
		_, _ = fmt.Fprintf(w, "tamga_request_log_unrecorded_total{reason=%q} %d\n", u.Reason, u.Count)
	}

	// Alert deliveries, by destination kind. Never by URL: a webhook URL is
	// a credential and a label would publish it.
	if alertStats != nil {
		stats := alertStats()
		_, _ = fmt.Fprintln(w, "# HELP tamga_alerts_total Alerts for saved destinations and rule notify URLs, by destination kind and result (sent, failed, dropped: queue full, suppressed: correlation, blocked: refused by the egress guard, skipped: destination failing).")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_alerts_total counter")
		for _, st := range stats {
			_, _ = fmt.Fprintf(w, "tamga_alerts_total{kind=%q,result=\"sent\"} %d\n", st.Kind, st.Sent)
			_, _ = fmt.Fprintf(w, "tamga_alerts_total{kind=%q,result=\"failed\"} %d\n", st.Kind, st.Failed)
			_, _ = fmt.Fprintf(w, "tamga_alerts_total{kind=%q,result=\"dropped\"} %d\n", st.Kind, st.Dropped)
			_, _ = fmt.Fprintf(w, "tamga_alerts_total{kind=%q,result=\"suppressed\"} %d\n", st.Kind, st.Suppressed)
			_, _ = fmt.Fprintf(w, "tamga_alerts_total{kind=%q,result=\"blocked\"} %d\n", st.Kind, st.Blocked)
			_, _ = fmt.Fprintf(w, "tamga_alerts_total{kind=%q,result=\"skipped\"} %d\n", st.Kind, st.Skipped)
		}
	}

	// Cache hit/miss counters — expose prompt cache efficiency for
	// capacity planning and cache warming diagnostics.
	if cfg.Cache != nil {
		hits, misses, _ := cfg.Cache.Stats()
		_, _ = fmt.Fprintln(w, "# HELP tamga_cache_hits_total Cumulative prompt cache hits.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_cache_hits_total counter")
		_, _ = fmt.Fprintf(w, "tamga_cache_hits_total %d\n", hits)
		_, _ = fmt.Fprintln(w, "# HELP tamga_cache_misses_total Cumulative prompt cache misses.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_cache_misses_total counter")
		_, _ = fmt.Fprintf(w, "tamga_cache_misses_total %d\n", misses)
	}

	if !cfg.Started.IsZero() {
		_, _ = fmt.Fprintln(w, "# HELP tamga_uptime_seconds Process uptime in seconds.")
		_, _ = fmt.Fprintln(w, "# TYPE tamga_uptime_seconds gauge")
		_, _ = fmt.Fprintf(w, "tamga_uptime_seconds %.0f\n", time.Since(cfg.Started).Seconds())
	}
}

// classifierStats returns the inline classifier's counters; nil when no
// classifier is configured.
var classifierStats func() classifier.Stats

// SetClassifierStats registers the source of the classifier counters. Call
// once at startup.
func SetClassifierStats(fn func() classifier.Stats) { classifierStats = fn }

// topicStats returns the banned-topic counters; nil when no classifier
// service is configured.
var topicStats func() classifier.Stats

// SetTopicStats registers the source of the banned-topic counters. Call
// once at startup.
func SetTopicStats(fn func() classifier.Stats) { topicStats = fn }

// alertStats returns the alert delivery counters; nil when nothing delivers
// alerts.
var alertStats func() []webhooks.KindStats

// SetAlertStats registers the source of the alert delivery counters. Call
// once at startup.
func SetAlertStats(fn func() []webhooks.KindStats) { alertStats = fn }
