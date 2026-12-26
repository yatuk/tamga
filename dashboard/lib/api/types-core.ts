/** One pool entry from GET /api/v1/health/detailed when policy defines providers.pools */
export interface DashboardHealthProviderPool {
  pool: string;
  healthy_count: number;
  total_count: number;
  providers: Array<{
    name: string;
    state: string;
    success_rate_observed?: number;
    p95_latency_ms?: number;
    requests_in_window?: number;
    last_failure?: string;
    /** A fixed class, never the error text: see failureWords in components/console/health. */
    failure_reason?: "timeout" | "refused" | "dns" | "tls" | "upstream_5xx" | "not_allowed" | "other" | string;
  }>;
}

/**
 * What the health endpoints tell anyone. Everything beyond this describes
 * the deployment, and the proxy sends it only to a management key.
 */
export interface DashboardHealthPublic {
  proxy: "up" | string;
  proxy_status?: { up?: boolean };
  /** "degraded" when something the proxy depends on is failing. */
  status?: "ok" | "degraded" | string;
  /** True when the proxy accepted the key and this is the full body. Absent on older proxies. */
  authenticated?: boolean;
  scan_latency_ms_p50?: number;
  scan_latency_ms_p95?: number;
  scan_latency_ms_p99?: number;
}

export interface DashboardHealthDetailed extends DashboardHealthPublic {
  database: "connected" | "disconnected" | "not_configured" | string;
  redis?: "connected" | "disconnected" | "not_configured" | string;
  analyzer?: "reachable" | "unreachable" | "not_configured" | string;
  /** Events the bus could not deliver since the proxy started. */
  events_dropped?: number;
  scanner_count: number;
  uptime_seconds: number;
  policy_path: string;
  providers?: DashboardHealthProviderPool[];
}

export interface DashboardHealthDetail extends DashboardHealthDetailed {
  version?: string;
  policy_name?: string;
  tls_enabled: boolean;
  /** False when the proxy cannot write its policy file (a read-only mount). Absent on older proxies. */
  policy_writable?: boolean;
  mtls_enabled: boolean;
  redis_enabled: boolean;
  timestamp?: string;
  /** Base URL for Jaeger / Tempo UI — open trace by ID (from X-Tamga-Trace-Id). */
  trace_ui_url?: string;
  retention_enabled?: boolean;
  retention_last_run?: string;
}

/**
 * A request is counted once, by the stronger of what was done about it and
 * about its answer: the counts from `blocked_requests` to `passed_requests`
 * add up to `total_requests`.
 */
export interface DashboardStatsV2 {
  total_requests: number;
  blocked_requests: number;
  redacted_requests: number;
  warned_requests: number;
  /** Requests answered by an internal pool (action ROUTE). Absent from a proxy older than the action. */
  routed_requests?: number;
  /** Absent from an older proxy, as are the ones below; it counted these as passed. */
  stripped_requests?: number;
  logged_requests?: number;
  /** Passed untouched: nothing was done about the request or its answer, not even a line in the log. */
  passed_requests: number;
  /** Requests whose answer an action was taken on, whatever was done about the request. */
  answer_blocked_requests?: number;
  answer_redacted_requests?: number;
  answer_stripped_requests?: number;
  answer_warned_requests?: number;
  answer_logged_requests?: number;
  top_providers: Record<string, number>;
  top_finding_types: Record<string, number>;
  top_categories: Record<string, number>;
  uptime?: string;
  uptime_seconds?: number;
  scanner_latency_avg_ms: number;
  avg_input_risk_pct?: number;
}

export interface RiskScore {
  score: number;
  percentage: number;
  level: string;
  breakdown: Record<string, number>;
}

export interface SecurityEventConfidenceScore {
  total: number;
  action: string;
  reasoning: string;
  breakdown?: {
    format?: number;
    algorithm?: number;
    database?: number;
    context?: number;
  };
}

export interface SecurityFinding {
  type: string;
  severity: string;
  match: string;
  category: string;
  start_pos: number;
  end_pos: number;
  /** Who the text speaks for: system, user, assistant, tool, tool_definition, request. */
  role?: string;
  /** Location of the text in the request body, e.g. messages[2].content[0].text. */
  path?: string;
  confidence: number;
  confidence_score?: SecurityEventConfidenceScore;
  action_taken?: string;
  metadata?: Record<string, string>;
  scanner_version?: string;
  dataset_version?: string;
}

export interface SecurityEvent {
  request_id: string;
  provider?: string;
  model?: string;
  event_type: string;
  /** What was done about the request. */
  action?: string;
  /** What was done about its answer. Absent when nothing was decided about it. */
  output_action?: string;
  /** The stronger of the two. Absent from an older proxy. See components/console/outcome. */
  outcome?: string;
  findings: SecurityFinding[];
  findings_count: number;
  /** What was found in the answer. Absent when nothing was. */
  output_findings?: SecurityFinding[] | null;
  endpoint?: string;
  scan_latency_ms?: number;
  total_latency_ms?: number;
  content_type?: string;
  timestamp: string;
  input_risk_pct?: number;
  risk_level?: string;
  input_risk?: RiskScore | null;
  output_risk?: RiskScore | null;
  /**
   * The internal pool a ROUTE verdict named. With the action ROUTE the
   * request was answered there; with BLOCK the pool could not take it and
   * the request was stopped.
   */
  route_pool?: string;
}

/** A finding as the detail of a request carries it. */
export interface SecurityEventDetailFinding {
  type: string;
  category: string;
  severity: string;
  match: string;
  confidence: number;
  action_taken: string;
  /** Who the text speaks for: system, user, assistant, tool, tool_definition, request. */
  role?: string;
  /** Location of the text in the request body. */
  path?: string;
  position: { start: number; end: number };
}

/** Detail response from GET /api/v1/events/{request_id} */
export interface SecurityEventDetail {
  request_id: string;
  timestamp: string;
  provider?: string;
  model?: string;
  action?: string;
  /** See SecurityEvent. */
  output_action?: string;
  outcome?: string;
  event_type?: string;
  input_risk: RiskScore;
  output_risk: RiskScore;
  /** null, not an empty array, when the request had no findings. */
  findings: SecurityEventDetailFinding[] | null;
  /** Empty for an answer that was scanned and clean, absent for one that was not scanned. */
  output_findings?: SecurityEventDetailFinding[] | null;
  scan_latency_ms: number;
  total_latency_ms: number;
  policy_name: string;
  policy_version: string;
  input_tokens?: number;
  output_tokens?: number;
  endpoint?: string;
  /** See SecurityEvent.route_pool. */
  route_pool?: string;
}

/** Active policy documents (currently single-item array). */
export type TamgaPolicy = Record<string, unknown>;

export interface CustomEntity {
  name: string;
  pattern: string;
  description?: string;
  severity: "critical" | "high" | "medium" | "low";
  action: string;
  confidence?: number;
}





export interface TimeseriesPoint {
  t: string;
  total: number;
  blocked: number;
  redacted: number;
  warned: number;
  /** Answered by an internal pool (action ROUTE). Absent from a proxy older than the action. */
  routed?: number;
  stripped?: number;
  logged?: number;
  scan_p95: number;
}

export interface TimeseriesResponse {
  range: string;
  bucket: string;
  points: TimeseriesPoint[];
}

export interface BreakdownResponse {
  range: string;
  by_type: Record<string, number>;
  by_category: Record<string, number>;
  by_severity: Record<string, number>;
  type_by_category: Record<string, Record<string, number>>;
}

export interface ModelStatsResponse {
  range: string;
  by_model: Record<string, number>;
  by_family: Record<string, number>;
}

export interface MTTRStats {
  overall_mttr_minutes: number;
  by_severity: Record<string, number>;
  trend: "improving" | "stable" | "worsening";
  sla_compliance: number;
}

export interface IncidentComment {
  author: string;
  text: string;
  created_at: string;
}

export type IncidentStatus = "Open" | "In Progress" | "Closed" | "False Positive";

export interface IncidentState {
  request_id: string;
  status: IncidentStatus;
  assignee?: string;
  reason?: string;
  tags?: string[];
  comments?: IncidentComment[];
  /** Absent, with `created_at`, while nobody has touched the incident. */
  updated_at?: string;
  created_at?: string;
  /** Nobody has triaged this request: there is no record, and it is open. */
  untouched?: boolean;
}

export interface IncidentPatch {
  status?: IncidentStatus;
  assignee?: string;
  reason?: string;
  tags?: string[];
  add_comment?: { author: string; text: string };
}
