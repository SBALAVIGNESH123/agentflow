// ============================================================================
// AgentFlow — Prometheus Metrics (Production)
// In-process counters, gauges, and histograms for self-observability.
//
// Exposed at GET /api/metrics in Prometheus exposition format.
// ============================================================================

import { setProtonMetricsHook } from "./proton";

// ── Counter ────────────────────────────────────────────────────────────────

class Counter {
  private value = 0;
  readonly name: string;
  readonly help: string;

  constructor(name: string, help: string) {
    this.name = name;
    this.help = help;
  }

  inc(amount = 1): void {
    this.value += amount;
  }

  get(): number {
    return this.value;
  }

  toPrometheus(): string {
    return `# HELP ${this.name} ${this.help}\n# TYPE ${this.name} counter\n${this.name} ${this.value}`;
  }
}

// ── Gauge ──────────────────────────────────────────────────────────────────

class Gauge {
  private value = 0;
  readonly name: string;
  readonly help: string;

  constructor(name: string, help: string) {
    this.name = name;
    this.help = help;
  }

  set(value: number): void {
    this.value = value;
  }

  inc(amount = 1): void {
    this.value += amount;
  }

  dec(amount = 1): void {
    this.value -= amount;
  }

  get(): number {
    return this.value;
  }

  toPrometheus(): string {
    return `# HELP ${this.name} ${this.help}\n# TYPE ${this.name} gauge\n${this.name} ${this.value}`;
  }
}

// ── Histogram ──────────────────────────────────────────────────────────────

class Histogram {
  private buckets: Map<number, number>;
  private sum = 0;
  private count = 0;
  readonly name: string;
  readonly help: string;

  constructor(name: string, help: string, bucketBounds: number[]) {
    this.name = name;
    this.help = help;
    this.buckets = new Map(bucketBounds.map((b) => [b, 0]));
  }

  observe(value: number): void {
    this.sum += value;
    this.count++;
    for (const [bound] of this.buckets) {
      if (value <= bound) {
        this.buckets.set(bound, (this.buckets.get(bound) || 0) + 1);
      }
    }
  }

  toPrometheus(): string {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} histogram`];
    let cumulative = 0;
    for (const [bound, count] of Array.from(this.buckets.entries()).sort((a, b) => a[0] - b[0])) {
      cumulative += count;
      lines.push(`${this.name}_bucket{le="${bound}"} ${cumulative}`);
    }
    lines.push(`${this.name}_bucket{le="+Inf"} ${this.count}`);
    lines.push(`${this.name}_sum ${this.sum}`);
    lines.push(`${this.name}_count ${this.count}`);
    return lines.join("\n");
  }
}

// ============================================================================
// Metrics Registry
// ============================================================================

export const metrics = {
  // ── Ingest ────────────────────────────────────────────────────────────
  tracesIngestedTotal: new Counter(
    "agentflow_traces_ingested_total",
    "Total number of traces ingested",
  ),
  tracesMaliciousTotal: new Counter(
    "agentflow_traces_malicious_total",
    "Total number of malicious traces detected",
  ),
  tracesBlockedTotal: new Counter(
    "agentflow_traces_blocked_total",
    "Total number of malicious traces that were blocked",
  ),
  ingestLatencyMs: new Histogram(
    "agentflow_ingest_latency_ms",
    "Ingest endpoint processing latency in milliseconds",
    [1, 5, 10, 25, 50, 100, 250, 500, 1000],
  ),

  // ── Alerts ────────────────────────────────────────────────────────────
  alertsDispatchedTotal: new Counter(
    "agentflow_alerts_dispatched_total",
    "Total number of alerts dispatched to webhook channels",
  ),
  alertsSuppressedTotal: new Counter(
    "agentflow_alerts_suppressed_total",
    "Total number of alerts suppressed by cooldown",
  ),

  // ── Proton ────────────────────────────────────────────────────────────
  protonQueriesTotal: new Counter(
    "agentflow_proton_queries_total",
    "Total number of Proton queries executed",
  ),
  protonErrorsTotal: new Counter(
    "agentflow_proton_errors_total",
    "Total number of Proton query failures",
  ),
  protonLatencyMs: new Histogram(
    "agentflow_proton_latency_ms",
    "Proton query latency in milliseconds",
    [1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 10000],
  ),

  // ── Auth ──────────────────────────────────────────────────────────────
  loginSuccessTotal: new Counter(
    "agentflow_login_success_total",
    "Total number of successful logins",
  ),
  loginFailureTotal: new Counter(
    "agentflow_login_failure_total",
    "Total number of failed login attempts",
  ),
  loginLockoutsTotal: new Counter(
    "agentflow_login_lockouts_total",
    "Total number of login lockout events",
  ),

  // ── SSE ───────────────────────────────────────────────────────────────
  sseConnectionsActive: new Gauge(
    "agentflow_sse_connections_active",
    "Number of active SSE connections",
  ),

  // ── Rate Limiting ─────────────────────────────────────────────────────
  rateLimitHitsTotal: new Counter(
    "agentflow_rate_limit_hits_total",
    "Total number of rate limit rejections",
  ),

  // ── Security Engine ──────────────────────────────────────────────────
  securityScansTotal: new Counter(
    "agentflow_security_scans_total",
    "Total number of security engine scans performed",
  ),
  securityDetectionsTotal: new Counter(
    "agentflow_security_detections_total",
    "Total number of threats detected by security engine",
  ),
};

/**
 * Render all metrics in Prometheus exposition format.
 */
export function renderMetrics(): string {
  const processMetrics = [
    `# HELP process_uptime_seconds Process uptime in seconds`,
    `# TYPE process_uptime_seconds gauge`,
    `process_uptime_seconds ${Math.round(process.uptime())}`,
    ``,
    `# HELP process_heap_bytes Process heap memory usage in bytes`,
    `# TYPE process_heap_bytes gauge`,
    `process_heap_bytes ${process.memoryUsage().heapUsed}`,
    ``,
    `# HELP process_rss_bytes Process RSS memory in bytes`,
    `# TYPE process_rss_bytes gauge`,
    `process_rss_bytes ${process.memoryUsage().rss}`,
  ];

  const allMetrics = Object.values(metrics).map((m) => m.toPrometheus());

  return [...processMetrics, "", ...allMetrics, ""].join("\n");
}

// ── Wire up Proton metrics hook ────────────────────────────────────────────

setProtonMetricsHook((operation: string, success: boolean, durationMs: number) => {
  metrics.protonQueriesTotal.inc();
  metrics.protonLatencyMs.observe(durationMs);
  if (!success) {
    metrics.protonErrorsTotal.inc();
  }
});
