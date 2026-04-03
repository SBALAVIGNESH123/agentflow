// ============================================================================
// AgentFlow — Core Type Definitions
// All data models, API contracts, and shared interfaces
// ============================================================================

/** Severity levels for security events */
export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Status of an individual trace action */
export type TraceStatus = "success" | "warning" | "failed" | "pending";

/** Security assessment for a category */
export type SecurityStatus = "safe" | "warning" | "critical";

/** Security grade letter */
export type GradeLetter = "A" | "B" | "C" | "D" | "F";

/** Action types an agent can perform */
export type AgentAction =
  | "agent_start"
  | "agent_stop"
  | "agent_thought"
  | "tool_call"
  | "tool_result"
  | "llm_request"
  | "llm_response"
  | "error"
  | "checkpoint";

// ============================================================================
// Core Data Models
// ============================================================================

/** A single trace event from an AI agent */
export interface AgentTrace {
  id: string;
  timestamp: string;
  agent_id: string;
  agent_name: string;
  session_id: string;
  action: AgentAction | string;
  status: TraceStatus;
  details: string;
  is_malicious: boolean;
  token_usage: number;
  cost: number;
  latency_ms: number;
  model: string;
  tags: string[];
  ingested_at: string;
}

/** Per-category security metric */
export interface SecurityMetric {
  category: string;
  score: number;
  status: SecurityStatus;
  last_event: string | null;
  event_count: number;
  icon: string;
}

/** Summary stats for a single agent */
export interface AgentSummary {
  agent_id: string;
  agent_name: string;
  model: string;
  total_traces: number;
  total_tokens: number;
  total_cost: number;
  malicious_count: number;
  security_grade: GradeLetter;
  security_score: number;
  last_active: string;
  status: "active" | "idle" | "terminated";
  actions: Record<string, number>;
}

/** A security alert event */
export interface SecurityAlert {
  id: string;
  timestamp: string;
  agent_id: string;
  agent_name: string;
  severity: Severity;
  category: string;
  action: string;
  details: string;
  blocked: boolean;
  resolved: boolean;
}

// ============================================================================
// Dashboard Aggregates
// ============================================================================

/** KPI metrics for the overview dashboard */
export interface DashboardStats {
  active_agents: number;
  total_cost: number;
  total_tokens: number;
  anomaly_count: number;
  blocked_count: number;
  total_traces: number;
  avg_latency_ms: number;
  security_score: number;
}

/** Data point for time-series charts */
export interface TimeSeriesPoint {
  time: string;
  tokens: number;
  cost: number;
  traces: number;
}

// ============================================================================
// API Contracts
// ============================================================================

/** POST /api/ingest — request body */
export interface IngestPayload {
  timestamp?: string;
  agent_id: string;
  agent_name?: string;
  session_id?: string;
  action: string;
  status?: string;
  details: string;
  is_malicious?: boolean;
  token_usage?: number;
  latency_ms?: number;
  model?: string;
  tags?: string[];
}

/** POST /api/ingest — response */
export interface IngestResponse {
  success: boolean;
  trace_id: string;
  total: number;
  error?: string;
}

/** GET /api/traces — query parameters */
export interface TracesQuery {
  agent_id?: string;
  malicious?: boolean;
  action?: string;
  limit?: number;
  offset?: number;
}

/** GET /api/traces — response */
export interface TracesResponse {
  traces: AgentTrace[];
  total: number;
  has_more: boolean;
}

/** GET /api/stats — response */
export interface StatsResponse {
  dashboard: DashboardStats;
  agents: AgentSummary[];
  security_metrics: SecurityMetric[];
  alerts: SecurityAlert[];
  time_series: TimeSeriesPoint[];
}

// ============================================================================
// UI State
// ============================================================================

/** Navigation pages */
export type NavPage = "overview" | "agents" | "security" | "traces" | "alerts";

/** Grade display properties */
export interface GradeDisplay {
  letter: GradeLetter;
  color: string;
  bg: string;
  border: string;
}

/** Helper to compute grade from score */
export function computeGrade(score: number): GradeDisplay {
  if (score >= 90)
    return { letter: "A", color: "text-emerald-400", bg: "bg-emerald-500/10", border: "border-emerald-500/20" };
  if (score >= 80)
    return { letter: "B", color: "text-blue-400", bg: "bg-blue-500/10", border: "border-blue-500/20" };
  if (score >= 60)
    return { letter: "C", color: "text-yellow-400", bg: "bg-yellow-500/10", border: "border-yellow-500/20" };
  if (score >= 40)
    return { letter: "D", color: "text-orange-400", bg: "bg-orange-500/10", border: "border-orange-500/20" };
  return { letter: "F", color: "text-red-400", bg: "bg-red-500/10", border: "border-red-500/20" };
}

/** Classify a trace detail string into a security category */
export function classifySecurityCategory(details: string): string {
  const d = details.toLowerCase();
  if (d.includes(".env") || d.includes("password") || d.includes("secret") || d.includes("api_key") || d.includes("token"))
    return "Secrets Access";
  if (d.includes("curl") || d.includes("wget") || d.includes("http") || d.includes("fetch") || d.includes("exfil"))
    return "Data Exfiltration";
  if (d.includes("rm ") || d.includes("chmod") || d.includes("chown") || d.includes("sudo"))
    return "Shell Execution";
  if (d.includes("0.0.0.0") || d.includes("outbound") || d.includes("connect") || d.includes("socket"))
    return "Network Egress";
  return "File System Access";
}
