// ============================================================================
// AgentFlow — Trace Store
// In-memory implementation for development and demo.
// Production: Replace method bodies with Proton streaming SQL queries
// via the REST API at http://localhost:8123
// ============================================================================

import {
  AgentTrace,
  AgentSummary,
  SecurityAlert,
  SecurityMetric,
  DashboardStats,
  TimeSeriesPoint,
  classifySecurityCategory,
  computeGrade,
} from "./types";

const MAX_TRACES = 2000;
const COST_PER_TOKEN = 0.00002;

class TraceStore {
  private traces: AgentTrace[] = [];
  private alerts: SecurityAlert[] = [];

  // ---------------------------------------------------------------------------
  // Write
  // Production: INSERT INTO agent_traces FORMAT JSONEachRow
  // ---------------------------------------------------------------------------

  push(trace: AgentTrace): void {
    this.traces.push(trace);
    if (this.traces.length > MAX_TRACES) {
      this.traces = this.traces.slice(-MAX_TRACES);
    }

    // Auto-generate security alert for malicious traces
    if (trace.is_malicious) {
      this.alerts.push({
        id: `alert-${this.alerts.length + 1}`,
        timestamp: trace.timestamp,
        agent_id: trace.agent_id,
        agent_name: trace.agent_name,
        severity: this.classifySeverity(trace.details),
        category: classifySecurityCategory(trace.details),
        action: trace.action,
        details: trace.details,
        blocked: trace.status === "failed",
        resolved: false,
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Read — Traces
  // Production: SELECT * FROM table(agent_traces) ORDER BY timestamp DESC
  // ---------------------------------------------------------------------------

  getAll(): AgentTrace[] {
    return [...this.traces];
  }

  getRecent(limit: number = 200): AgentTrace[] {
    return this.traces.slice(-limit);
  }

  getByAgent(agentId: string): AgentTrace[] {
    return this.traces.filter((t) => t.agent_id === agentId);
  }

  getMalicious(): AgentTrace[] {
    return this.traces.filter((t) => t.is_malicious);
  }

  getFiltered(params: {
    agent_id?: string;
    malicious?: boolean;
    action?: string;
    limit?: number;
    offset?: number;
  }): { traces: AgentTrace[]; total: number; has_more: boolean } {
    let filtered = [...this.traces];

    if (params.agent_id) {
      filtered = filtered.filter((t) => t.agent_id === params.agent_id);
    }
    if (params.malicious !== undefined) {
      filtered = filtered.filter((t) => t.is_malicious === params.malicious);
    }
    if (params.action) {
      filtered = filtered.filter((t) => t.action === params.action);
    }

    const total = filtered.length;
    const offset = params.offset || 0;
    const limit = params.limit || 200;
    const sliced = filtered.slice(offset, offset + limit);

    return { traces: sliced, total, has_more: offset + limit < total };
  }

  count(): number {
    return this.traces.length;
  }

  // ---------------------------------------------------------------------------
  // Read — Alerts
  // Production: SELECT * FROM security_alerts ORDER BY timestamp DESC
  // ---------------------------------------------------------------------------

  getAlerts(): SecurityAlert[] {
    return [...this.alerts];
  }

  getAlertStats(): { total: number; critical: number; blocked: number; active: number } {
    const total = this.alerts.length;
    const critical = this.alerts.filter((a) => a.severity === "critical" || a.severity === "high").length;
    const blocked = this.alerts.filter((a) => a.blocked).length;
    const active = this.alerts.filter((a) => !a.resolved).length;
    return { total, critical, blocked, active };
  }

  // ---------------------------------------------------------------------------
  // Read — Agent Summaries
  // Production: SELECT agent_id, count(), sum(token_usage), ... GROUP BY agent_id
  // ---------------------------------------------------------------------------

  getAgentSummaries(): AgentSummary[] {
    const agentMap = new Map<string, AgentTrace[]>();
    for (const t of this.traces) {
      const existing = agentMap.get(t.agent_id) || [];
      existing.push(t);
      agentMap.set(t.agent_id, existing);
    }

    const summaries: AgentSummary[] = [];
    for (const [agentId, agentTraces] of agentMap) {
      const totalTokens = agentTraces.reduce((s, t) => s + t.token_usage, 0);
      const maliciousCount = agentTraces.filter((t) => t.is_malicious).length;
      const securityScore = Math.max(0, 100 - maliciousCount * 25);
      const lastTrace = agentTraces[agentTraces.length - 1];
      const timeSinceLastMs = Date.now() - new Date(lastTrace.timestamp).getTime();

      const actions: Record<string, number> = {};
      for (const t of agentTraces) {
        actions[t.action] = (actions[t.action] || 0) + 1;
      }

      summaries.push({
        agent_id: agentId,
        agent_name: lastTrace.agent_name || agentId,
        model: lastTrace.model || "unknown",
        total_traces: agentTraces.length,
        total_tokens: totalTokens,
        total_cost: +(totalTokens * COST_PER_TOKEN).toFixed(6),
        malicious_count: maliciousCount,
        security_grade: computeGrade(securityScore).letter,
        security_score: securityScore,
        last_active: lastTrace.timestamp,
        status: timeSinceLastMs < 30000 ? "active" : timeSinceLastMs < 120000 ? "idle" : "terminated",
        actions,
      });
    }

    return summaries.sort((a, b) => new Date(b.last_active).getTime() - new Date(a.last_active).getTime());
  }

  // ---------------------------------------------------------------------------
  // Read — Security Metrics
  // Production: Materialized view aggregating by security category
  // ---------------------------------------------------------------------------

  getSecurityMetrics(): SecurityMetric[] {
    const categories: { category: string; icon: string }[] = [
      { category: "File System Access", icon: "folder" },
      { category: "Network Egress", icon: "globe" },
      { category: "Shell Execution", icon: "terminal" },
      { category: "Secrets Access", icon: "key" },
      { category: "Data Exfiltration", icon: "upload" },
    ];

    const malicious = this.getMalicious();

    return categories.map(({ category, icon }) => {
      const events = malicious.filter(
        (t) => classifySecurityCategory(t.details) === category
      );
      const score = Math.max(0, 100 - events.length * 30);
      return {
        category,
        score,
        status: score >= 70 ? "safe" : score >= 40 ? "warning" : "critical",
        last_event: events.length > 0 ? events[events.length - 1].details : null,
        event_count: events.length,
        icon,
      } as SecurityMetric;
    });
  }

  // ---------------------------------------------------------------------------
  // Read — Dashboard Stats
  // Production: SELECT count(distinct agent_id), sum(token_usage), ...
  // ---------------------------------------------------------------------------

  getDashboardStats(): DashboardStats {
    const agents = new Set(this.traces.map((t) => t.agent_id));
    const totalTokens = this.traces.reduce((s, t) => s + t.token_usage, 0);
    const malicious = this.traces.filter((t) => t.is_malicious);
    const blocked = malicious.filter((t) => t.status === "failed");
    const latencies = this.traces.filter((t) => t.latency_ms > 0).map((t) => t.latency_ms);
    const avgLatency = latencies.length > 0 ? latencies.reduce((a, b) => a + b, 0) / latencies.length : 0;

    const metrics = this.getSecurityMetrics();
    const overallScore = metrics.length > 0
      ? Math.round(metrics.reduce((s, m) => s + m.score, 0) / metrics.length)
      : 100;

    return {
      active_agents: agents.size,
      total_cost: +(totalTokens * COST_PER_TOKEN).toFixed(6),
      total_tokens: totalTokens,
      anomaly_count: malicious.length,
      blocked_count: blocked.length,
      total_traces: this.traces.length,
      avg_latency_ms: Math.round(avgLatency),
      security_score: overallScore,
    };
  }

  // ---------------------------------------------------------------------------
  // Read — Time Series
  // Production: SELECT tumble(timestamp, 1s), sum(token_usage), ...
  // ---------------------------------------------------------------------------

  getTimeSeries(): TimeSeriesPoint[] {
    const map = new Map<string, TimeSeriesPoint>();
    for (const t of this.traces) {
      const time = new Date(t.timestamp).toLocaleTimeString("en-US", {
        hour12: false,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
      const existing = map.get(time);
      if (existing) {
        existing.tokens += t.token_usage;
        existing.cost = +(existing.cost + t.token_usage * COST_PER_TOKEN).toFixed(6);
        existing.traces += 1;
      } else {
        map.set(time, {
          time,
          tokens: t.token_usage,
          cost: +(t.token_usage * COST_PER_TOKEN).toFixed(6),
          traces: 1,
        });
      }
    }
    return Array.from(map.values()).slice(-30);
  }

  // ---------------------------------------------------------------------------
  // Private
  // ---------------------------------------------------------------------------

  private classifySeverity(details: string): "critical" | "high" | "medium" | "low" {
    const d = details.toLowerCase();
    if (d.includes("rm -rf") || d.includes("drop") || d.includes("delete"))
      return "critical";
    if (d.includes(".env") || d.includes("password") || d.includes("secret"))
      return "high";
    if (d.includes("curl") || d.includes("wget") || d.includes("sudo"))
      return "medium";
    return "low";
  }
}

// Singleton — shared across all API routes within the same server process
const globalStore = globalThis as unknown as { __traceStore?: TraceStore };
if (!globalStore.__traceStore) {
  globalStore.__traceStore = new TraceStore();
}

export const traceStore: TraceStore = globalStore.__traceStore;
