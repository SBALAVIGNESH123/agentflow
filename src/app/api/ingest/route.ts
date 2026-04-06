import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";
import type { AgentTrace, TraceStatus } from "@/lib/types";
import { logger } from "@/lib/logger";
import { analyzeTrace } from "@/lib/security-engine";
import { dispatchAlert } from "@/lib/alerter";
import { metrics } from "@/lib/metrics";

// ---------------------------------------------------------------------------
// Rate limiter — sliding-window per agent_id with TTL eviction
// ---------------------------------------------------------------------------
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 300;
const MAX_PAYLOAD_BYTES = 64 * 1024;
const EVICTION_INTERVAL_MS = 60_000;

const VALID_STATUSES = new Set<string>(["success", "warning", "failed", "pending"]);

const rateLimitMap = new Map<string, { count: number; resetAt: number }>();

// Periodic eviction of expired rate limit entries
let evictionTimer: ReturnType<typeof setInterval> | null = null;
if (!evictionTimer) {
  evictionTimer = setInterval(() => {
    const now = Date.now();
    let evicted = 0;
    for (const [key, entry] of rateLimitMap) {
      if (now > entry.resetAt) {
        rateLimitMap.delete(key);
        evicted++;
      }
    }
    if (evicted > 0) {
      logger.debug("Rate limiter eviction", { evicted, remaining: rateLimitMap.size });
    }
  }, EVICTION_INTERVAL_MS);

  if (evictionTimer.unref) evictionTimer.unref();
}

function getRateLimitInfo(agentId: string): { limited: boolean; remaining: number; resetAt: number } {
  const now = Date.now();
  const entry = rateLimitMap.get(agentId);

  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(agentId, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return { limited: false, remaining: RATE_LIMIT_MAX_REQUESTS - 1, resetAt: now + RATE_LIMIT_WINDOW_MS };
  }

  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    return { limited: true, remaining: 0, resetAt: entry.resetAt };
  }

  entry.count++;
  return { limited: false, remaining: RATE_LIMIT_MAX_REQUESTS - entry.count, resetAt: entry.resetAt };
}

// ---------------------------------------------------------------------------
// Input sanitization
// ---------------------------------------------------------------------------
function sanitizeString(value: unknown, maxLength: number = 1024): string {
  if (typeof value !== "string") return "";
  return value.slice(0, maxLength).trim();
}

function sanitizeNumber(value: unknown, defaultVal: number, min: number, max: number): number {
  const num = typeof value === "number" ? value : Number(value);
  if (isNaN(num) || num < min) return defaultVal;
  return Math.min(num, max);
}

function sanitizeStatus(value: unknown): TraceStatus {
  const s = sanitizeString(value, 16);
  return VALID_STATUSES.has(s) ? (s as TraceStatus) : "success";
}
// ---------------------------------------------------------------------------
// Idempotency — prevent duplicate traces from SDK retries
// ---------------------------------------------------------------------------
const IDEMPOTENCY_TTL_MS = 5 * 60 * 1000; // 5 minutes
const idempotencyCache = new Map<string, { response: Record<string, unknown>; expiresAt: number }>();

// Periodic cleanup of expired idempotency keys
let idempotencyTimer: ReturnType<typeof setInterval> | null = null;
if (!idempotencyTimer) {
  idempotencyTimer = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of idempotencyCache) {
      if (now > entry.expiresAt) idempotencyCache.delete(key);
    }
  }, 60_000);
  if (idempotencyTimer.unref) idempotencyTimer.unref();
}

// POST /api/ingest — receives OTel-compatible JSON from AI agents
export async function POST(req: Request) {
  const requestId = req.headers.get("x-request-id") || `req-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const ingestStart = Date.now();

  // Check idempotency key
  const idempotencyKey = req.headers.get("idempotency-key");
  if (idempotencyKey) {
    const cached = idempotencyCache.get(idempotencyKey);
    if (cached && Date.now() < cached.expiresAt) {
      return NextResponse.json(cached.response, {
        headers: { "X-Request-ID": requestId, "X-Idempotent-Replay": "true" },
      });
    }
  }


  try {
    // Check Content-Length to reject oversized payloads early
    const contentLength = parseInt(req.headers.get("content-length") || "0", 10);
    if (contentLength > MAX_PAYLOAD_BYTES) {
      logger.warn("Payload too large", { requestId, contentLength, max: MAX_PAYLOAD_BYTES });
      return NextResponse.json(
        { success: false, error: "Payload too large", trace_id: "" },
        { status: 413 }
      );
    }

    const data = await req.json();

    // Validate required fields
    if (!data.agent_id || !data.details) {
      logger.warn("Missing required fields", { requestId, hasAgentId: !!data.agent_id, hasDetails: !!data.details });
      return NextResponse.json(
        { success: false, error: "Missing required fields: agent_id, details" },
        { status: 400 }
      );
    }

    const agentId = sanitizeString(data.agent_id, 128);

    // Rate limiting with standard headers
    const rateInfo = getRateLimitInfo(agentId);
    const rateLimitHeaders: Record<string, string> = {
      "X-RateLimit-Limit": String(RATE_LIMIT_MAX_REQUESTS),
      "X-RateLimit-Remaining": String(rateInfo.remaining),
      "X-RateLimit-Reset": String(Math.ceil(rateInfo.resetAt / 1000)),
    };

    if (rateInfo.limited) {
      logger.warn("Rate limit exceeded", { requestId, agentId });
      metrics.rateLimitHitsTotal.inc();
      return NextResponse.json(
        { success: false, error: "Rate limit exceeded. Max 300 traces/min per agent.", trace_id: "" },
        {
          status: 429,
          headers: {
            ...rateLimitHeaders,
            "Retry-After": String(Math.ceil((rateInfo.resetAt - Date.now()) / 1000)),
          },
        }
      );
    }

    const traceId = `trace-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const tokenUsage = sanitizeNumber(data.token_usage, 0, 0, 1_000_000);
    const details = sanitizeString(data.details, 2048);

    // Run security engine analysis
    const analysis = analyzeTrace(details);
    metrics.securityScansTotal.inc();

    // Use security engine result OR explicit is_malicious flag from caller
    const isMalicious = data.is_malicious === true || analysis.is_malicious;

    if (analysis.is_malicious) {
      metrics.securityDetectionsTotal.inc();
    }

    const trace: AgentTrace = {
      id: traceId,
      timestamp: sanitizeString(data.timestamp, 64) || new Date().toISOString(),
      agent_id: agentId,
      agent_name: sanitizeString(data.agent_name, 128) || agentId,
      session_id: sanitizeString(data.session_id, 128) || `session-${agentId}`,
      action: sanitizeString(data.action, 64) || "unknown",
      status: sanitizeStatus(data.status),
      details,
      is_malicious: isMalicious,
      token_usage: tokenUsage,
      cost: +(tokenUsage * 0.00002).toFixed(6),
      latency_ms: sanitizeNumber(data.latency_ms, Math.floor(Math.random() * 200) + 20, 0, 600_000),
      model: sanitizeString(data.model, 64) || "unknown",
      tags: Array.isArray(data.tags)
        ? data.tags.slice(0, 20).map((t: unknown) => sanitizeString(t, 64)).filter(Boolean)
        : [],
      ingested_at: new Date().toISOString(),
    };

    await traceStore.push(trace);
    metrics.tracesIngestedTotal.inc();

    // Dispatch webhook alerts for malicious traces
    if (isMalicious) {
      metrics.tracesMaliciousTotal.inc();
      if (trace.status === "failed") {
        metrics.tracesBlockedTotal.inc();
      }

      dispatchAlert({
        id: `alert-${traceId}`,
        timestamp: trace.timestamp,
        agent_id: trace.agent_id,
        agent_name: trace.agent_name,
        severity: analysis.severity,
        category: analysis.category,
        action: trace.action,
        details: trace.details,
        blocked: trace.status === "failed",
      });
    }

    logger.info("Trace ingested", {
      requestId,
      traceId,
      agentId: trace.agent_id,
      action: trace.action,
      isMalicious,
      ...(analysis.is_malicious ? {
        threatScore: analysis.threat_score,
        matchedRules: analysis.matched_rules.map((r) => r.id),
      } : {}),
    });

    const total = await traceStore.count();

    metrics.ingestLatencyMs.observe(Date.now() - ingestStart);

    const responseBody = { success: true, trace_id: traceId, total };

    // Cache for idempotency replay
    if (idempotencyKey) {
      idempotencyCache.set(idempotencyKey, {
        response: responseBody,
        expiresAt: Date.now() + IDEMPOTENCY_TTL_MS,
      });
    }

    return NextResponse.json(responseBody, {
      headers: { ...rateLimitHeaders, "X-Request-ID": requestId },
    });
  } catch (err) {
    logger.error("Ingest failed", {
      requestId,
      error: err instanceof Error ? err.message : String(err),
    });
    metrics.ingestLatencyMs.observe(Date.now() - ingestStart);
    return NextResponse.json(
      { success: false, error: "Invalid JSON payload", trace_id: "" },
      { status: 400 }
    );
  }
}
