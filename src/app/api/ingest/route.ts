import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";
import type { AgentTrace, TraceStatus } from "@/lib/types";
import { logger } from "@/lib/logger";
import { analyzeTrace } from "@/lib/security-engine";
import { dispatchAlert } from "@/lib/alerter";
import { metrics } from "@/lib/metrics";
import { stateStore } from "@/lib/state-store";

// ---------------------------------------------------------------------------
// Rate limiter — sliding-window per agent_id via shared state store
// Works across multiple instances when STATE_BACKEND=redis
// ---------------------------------------------------------------------------
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 300;
const MAX_PAYLOAD_BYTES = 64 * 1024;

const VALID_STATUSES = new Set<string>(["success", "warning", "failed", "pending"]);

async function getRateLimitInfo(agentId: string): Promise<{ limited: boolean; remaining: number; resetAt: number }> {
  const key = `ratelimit:${agentId}`;
  const now = Date.now();
  const entry = await stateStore.get<{ count: number; resetAt: number }>(key);

  if (!entry || now > entry.resetAt) {
    const resetAt = now + RATE_LIMIT_WINDOW_MS;
    await stateStore.set(key, { count: 1, resetAt }, RATE_LIMIT_WINDOW_MS);
    return { limited: false, remaining: RATE_LIMIT_MAX_REQUESTS - 1, resetAt };
  }

  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    return { limited: true, remaining: 0, resetAt: entry.resetAt };
  }

  entry.count++;
  await stateStore.set(key, entry, entry.resetAt - now);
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
// Uses shared state store for multi-instance consistency
// ---------------------------------------------------------------------------
const IDEMPOTENCY_TTL_MS = 5 * 60 * 1000; // 5 minutes

// ---------------------------------------------------------------------------
// Body size limiting — streaming reader to prevent unbounded memory
// ---------------------------------------------------------------------------
async function readBodyWithLimit(req: Request, maxBytes: number): Promise<string> {
  const contentLength = parseInt(req.headers.get("content-length") || "0", 10);
  if (contentLength > maxBytes) {
    throw new PayloadTooLargeError(contentLength, maxBytes);
  }

  // For chunked transfer encoding (no content-length), read with limit
  const reader = req.body?.getReader();
  if (!reader) {
    throw new Error("Request body is not readable");
  }

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        reader.cancel();
        throw new PayloadTooLargeError(totalBytes, maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const decoder = new TextDecoder();
  return chunks.map((c) => decoder.decode(c, { stream: true })).join("") + decoder.decode();
}

class PayloadTooLargeError extends Error {
  constructor(public actual: number, public max: number) {
    super(`Payload too large: ${actual} bytes (max: ${max})`);
    this.name = "PayloadTooLargeError";
  }
}

// POST /api/ingest — receives OTel-compatible JSON from AI agents
export async function POST(req: Request) {
  const requestId = req.headers.get("x-request-id") || `req-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const ingestStart = Date.now();

  // Check idempotency key via shared state store
  const idempotencyKey = req.headers.get("idempotency-key");
  if (idempotencyKey) {
    const cached = await stateStore.get<Record<string, unknown>>(`idempotency:${idempotencyKey}`);
    if (cached) {
      return NextResponse.json(cached, {
        headers: { "X-Request-ID": requestId, "X-Idempotent-Replay": "true" },
      });
    }
  }

  try {
    // Read body with streaming size limit (works even without Content-Length)
    let rawBody: string;
    try {
      rawBody = await readBodyWithLimit(req, MAX_PAYLOAD_BYTES);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        logger.warn("Payload too large", { requestId, actual: err.actual, max: err.max });
        return NextResponse.json(
          { success: false, error: "Payload too large", trace_id: "" },
          { status: 413 }
        );
      }
      throw err;
    }

    let data: Record<string, unknown>;
    try {
      data = JSON.parse(rawBody);
    } catch {
      return NextResponse.json(
        { success: false, error: "Invalid JSON payload", trace_id: "" },
        { status: 400 }
      );
    }

    // Validate required fields
    if (!data.agent_id || !data.details) {
      logger.warn("Missing required fields", { requestId, hasAgentId: !!data.agent_id, hasDetails: !!data.details });
      return NextResponse.json(
        { success: false, error: "Missing required fields: agent_id, details" },
        { status: 400 }
      );
    }

    const agentId = sanitizeString(data.agent_id, 128);

    // Rate limiting with standard headers (via shared state store)
    const rateInfo = await getRateLimitInfo(agentId);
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
      latency_ms: sanitizeNumber(data.latency_ms, 0, 0, 600_000),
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

    // Cache for idempotency replay (via shared state store)
    if (idempotencyKey) {
      await stateStore.set(`idempotency:${idempotencyKey}`, responseBody, IDEMPOTENCY_TTL_MS);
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
