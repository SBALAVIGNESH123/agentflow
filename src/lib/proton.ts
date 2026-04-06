// ============================================================================
// AgentFlow — Timeplus Proton REST Client (Production)
// Direct HTTP interface to Proton's query engine at port 8123
//
// Production features:
//   - Circuit breaker (CLOSED → OPEN → HALF_OPEN → CLOSED)
//   - Retry logic for transient failures
//   - Connection health tracking
//   - Configurable timeouts
//   - Metrics hooks for Prometheus counters
// ============================================================================

import { logger } from "./logger";

export interface ProtonConfig {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
}

export interface ProtonQueryResult<T = Record<string, unknown>> {
  data: T[];
  rows: number;
  elapsed: number;
}

// ── Circuit Breaker ────────────────────────────────────────────────────────

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

interface CircuitBreakerConfig {
  failureThreshold: number;   // failures before opening circuit
  resetTimeoutMs: number;     // time in OPEN state before trying HALF_OPEN
  halfOpenMaxAttempts: number; // successful attempts in HALF_OPEN to close
}

const DEFAULT_CIRCUIT_CONFIG: CircuitBreakerConfig = {
  failureThreshold: 3,
  resetTimeoutMs: 30_000,
  halfOpenMaxAttempts: 2,
};

class CircuitBreaker {
  private state: CircuitState = "CLOSED";
  private consecutiveFailures = 0;
  private consecutiveSuccesses = 0;
  private lastFailureTime = 0;
  private config: CircuitBreakerConfig;

  constructor(config?: Partial<CircuitBreakerConfig>) {
    this.config = { ...DEFAULT_CIRCUIT_CONFIG, ...config };
  }

  get currentState(): CircuitState {
    // Check if we should transition from OPEN → HALF_OPEN
    if (
      this.state === "OPEN" &&
      Date.now() - this.lastFailureTime >= this.config.resetTimeoutMs
    ) {
      this.state = "HALF_OPEN";
      this.consecutiveSuccesses = 0;
      logger.info("Circuit breaker: OPEN → HALF_OPEN (probing recovery)");
    }
    return this.state;
  }

  /** Returns true if request should be allowed through */
  allowRequest(): boolean {
    const state = this.currentState;
    if (state === "CLOSED") return true;
    if (state === "HALF_OPEN") return true; // allow probe requests
    return false; // OPEN — reject immediately
  }

  /** Record a successful operation */
  recordSuccess(): void {
    if (this.state === "HALF_OPEN") {
      this.consecutiveSuccesses++;
      if (this.consecutiveSuccesses >= this.config.halfOpenMaxAttempts) {
        this.state = "CLOSED";
        this.consecutiveFailures = 0;
        this.consecutiveSuccesses = 0;
        logger.info("Circuit breaker: HALF_OPEN → CLOSED (recovered)");
      }
    } else {
      this.consecutiveFailures = 0;
    }
  }

  /** Record a failed operation */
  recordFailure(): void {
    this.consecutiveFailures++;
    this.lastFailureTime = Date.now();

    if (this.state === "HALF_OPEN") {
      this.state = "OPEN";
      logger.warn("Circuit breaker: HALF_OPEN → OPEN (probe failed)");
    } else if (this.consecutiveFailures >= this.config.failureThreshold) {
      if (this.state !== "OPEN") {
        this.state = "OPEN";
        logger.error("Circuit breaker: CLOSED → OPEN", {
          consecutiveFailures: this.consecutiveFailures,
          threshold: this.config.failureThreshold,
        });
      }
    }
  }

  /** Get circuit breaker stats for health endpoint */
  getStats() {
    return {
      state: this.currentState,
      consecutiveFailures: this.consecutiveFailures,
      lastFailureTime: this.lastFailureTime > 0
        ? new Date(this.lastFailureTime).toISOString()
        : null,
      config: this.config,
    };
  }
}

// ── Timeouts ───────────────────────────────────────────────────────────────

const MAX_RETRIES = 1;
const RETRY_DELAY_MS = 500;
const QUERY_TIMEOUT_MS = 10_000;
const INSERT_TIMEOUT_MS = 10_000;
const DDL_TIMEOUT_MS = 15_000;

// ── Metrics Hook ───────────────────────────────────────────────────────────

type MetricsCallback = (operation: string, success: boolean, durationMs: number) => void;
let metricsHook: MetricsCallback | null = null;

/** Register a callback for Proton operation metrics (called by metrics.ts) */
export function setProtonMetricsHook(cb: MetricsCallback): void {
  metricsHook = cb;
}

// ============================================================================
// Proton Client
// ============================================================================

export class ProtonClient {
  private baseUrl: string;
  private auth: string;
  private database: string;
  private _healthy: boolean = false;
  private _lastCheck: number = 0;
  private circuitBreaker: CircuitBreaker;

  constructor(config?: Partial<ProtonConfig>) {
    const host = config?.host || process.env.PROTON_HOST || "localhost";
    const port = config?.port || parseInt(process.env.PROTON_PORT || "8123", 10);
    this.database = config?.database || process.env.PROTON_DATABASE || "default";
    const user = config?.user || process.env.PROTON_USER || "default";
    const password = config?.password || process.env.PROTON_PASSWORD || "";

    this.baseUrl = `http://${host}:${port}`;
    this.auth = password
      ? `Basic ${Buffer.from(`${user}:${password}`).toString("base64")}`
      : "";
    this.circuitBreaker = new CircuitBreaker();
  }

  /** Whether the last health check succeeded */
  get isHealthy(): boolean {
    return this._healthy;
  }

  /** Timestamp of the last health check */
  get lastHealthCheck(): number {
    return this._lastCheck;
  }

  /** Current circuit breaker state */
  get circuitState(): CircuitState {
    return this.circuitBreaker.currentState;
  }

  /** Get full circuit breaker stats for health endpoint */
  getCircuitBreakerStats() {
    return this.circuitBreaker.getStats();
  }

  /**
   * Execute a SELECT query with retry logic and circuit breaker.
   */
  async query<T = Record<string, unknown>>(sql: string): Promise<ProtonQueryResult<T>> {
    if (!this.circuitBreaker.allowRequest()) {
      throw new Error("Proton circuit breaker is OPEN — queries rejected");
    }

    return this.withRetry(async () => {
      const url = `${this.baseUrl}/?database=${this.database}&default_format=JSON`;
      const headers: Record<string, string> = { "Content-Type": "text/plain" };
      if (this.auth) headers["Authorization"] = this.auth;

      const res = await fetch(url, {
        method: "POST",
        headers,
        body: sql,
        signal: AbortSignal.timeout(QUERY_TIMEOUT_MS),
      });

      if (!res.ok) {
        const body = await res.text();
        throw new Error(`Proton query failed (${res.status}): ${body.slice(0, 200)}`);
      }

      const json = await res.json();
      this._healthy = true;
      return {
        data: (json.data || []) as T[],
        rows: json.rows || 0,
        elapsed: json.statistics?.elapsed || 0,
      };
    }, "query");
  }

  /**
   * Execute an INSERT with JSONEachRow format.
   */
  async insert(table: string, rows: Record<string, unknown>[]): Promise<void> {
    if (rows.length === 0) return;

    if (!this.circuitBreaker.allowRequest()) {
      throw new Error("Proton circuit breaker is OPEN — inserts rejected");
    }

    return this.withRetry(async () => {
      const url = `${this.baseUrl}/?database=${this.database}&query=INSERT+INTO+${encodeURIComponent(table)}+FORMAT+JSONEachRow`;
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (this.auth) headers["Authorization"] = this.auth;

      const body = rows.map((r) => JSON.stringify(r)).join("\n");

      const res = await fetch(url, {
        method: "POST",
        headers,
        body,
        signal: AbortSignal.timeout(INSERT_TIMEOUT_MS),
      });

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Proton insert failed (${res.status}): ${text.slice(0, 200)}`);
      }

      this._healthy = true;
    }, "insert");
  }

  /**
   * Execute a DDL or mutation statement.
   */
  async execute(sql: string): Promise<string> {
    if (!this.circuitBreaker.allowRequest()) {
      throw new Error("Proton circuit breaker is OPEN — DDL rejected");
    }

    const url = `${this.baseUrl}/?database=${this.database}`;
    const headers: Record<string, string> = { "Content-Type": "text/plain" };
    if (this.auth) headers["Authorization"] = this.auth;

    const start = Date.now();
    const res = await fetch(url, {
      method: "POST",
      headers,
      body: sql,
      signal: AbortSignal.timeout(DDL_TIMEOUT_MS),
    });

    if (!res.ok) {
      const text = await res.text();
      this.circuitBreaker.recordFailure();
      metricsHook?.("execute", false, Date.now() - start);
      throw new Error(`Proton execute failed (${res.status}): ${text.slice(0, 200)}`);
    }

    this._healthy = true;
    this.circuitBreaker.recordSuccess();
    metricsHook?.("execute", true, Date.now() - start);
    return res.text();
  }

  /**
   * Health check — verifies the Proton server is reachable.
   */
  async ping(): Promise<boolean> {
    this._lastCheck = Date.now();
    try {
      const res = await fetch(`${this.baseUrl}/ping`, {
        signal: AbortSignal.timeout(3_000),
      });
      this._healthy = res.ok;
      if (res.ok) {
        this.circuitBreaker.recordSuccess();
      } else {
        this.circuitBreaker.recordFailure();
      }
      return res.ok;
    } catch {
      this._healthy = false;
      this.circuitBreaker.recordFailure();
      return false;
    }
  }

  /**
   * Retry wrapper with circuit breaker integration and metrics.
   */
  private async withRetry<T>(fn: () => Promise<T>, operation: string): Promise<T> {
    let lastError: Error | null = null;
    const start = Date.now();

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      try {
        const result = await fn();
        this.circuitBreaker.recordSuccess();
        metricsHook?.(operation, true, Date.now() - start);
        return result;
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));

        if (attempt < MAX_RETRIES) {
          logger.warn(`Proton ${operation} failed, retrying in ${RETRY_DELAY_MS}ms`, {
            attempt: attempt + 1,
            error: lastError.message,
          });
          await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS));
        }
      }
    }

    this._healthy = false;
    this.circuitBreaker.recordFailure();
    metricsHook?.(operation, false, Date.now() - start);
    logger.error(`Proton ${operation} failed after ${MAX_RETRIES + 1} attempts`, {
      error: lastError?.message,
      circuitState: this.circuitBreaker.currentState,
    });
    throw lastError;
  }
}

// Singleton
const globalClient = globalThis as unknown as { __protonClient?: ProtonClient };
if (!globalClient.__protonClient) {
  globalClient.__protonClient = new ProtonClient();
}
export const protonClient: ProtonClient = globalClient.__protonClient;
