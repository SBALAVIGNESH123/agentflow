// ============================================================================
// AgentFlow — Data Retention Manager (Production)
// Periodic cleanup for in-memory store to prevent unbounded growth.
// Proton mode relies on stream-level retention (logstore_retention_ms).
// ============================================================================

import { logger } from "./logger";
import { metrics } from "./metrics";

const MAX_TRACE_AGE_MS = parseInt(process.env.MAX_TRACE_AGE_MS || String(24 * 60 * 60 * 1000), 10); // 24h default
const RETENTION_CHECK_INTERVAL_MS = 5 * 60 * 1000; // every 5 minutes
const STORE_MODE = process.env.STORE_MODE || "memory";

// Track evictions in metrics
let retentionTimer: ReturnType<typeof setInterval> | null = null;

/**
 * Start retention cleanup for in-memory stores.
 * Called once at module load. No-op in Proton mode.
 */
export function startRetention(
  getTraces: () => Array<{ timestamp: string }>,
  evictBefore: (cutoffIso: string) => number,
): void {
  // Proton handles its own retention via logstore_retention_ms
  if (STORE_MODE === "proton") {
    logger.info("Retention: Proton mode — retention handled by stream settings");
    return;
  }

  if (retentionTimer) return; // already started

  logger.info("Retention started", {
    maxAgeMs: MAX_TRACE_AGE_MS,
    checkIntervalMs: RETENTION_CHECK_INTERVAL_MS,
  });

  retentionTimer = setInterval(() => {
    try {
      const cutoff = new Date(Date.now() - MAX_TRACE_AGE_MS).toISOString();
      const evicted = evictBefore(cutoff);
      if (evicted > 0) {
        logger.info("Retention eviction", { evicted, cutoff });
        metrics.tracesIngestedTotal.inc(0); // touch to keep metric alive
      }
    } catch (err) {
      logger.error("Retention check failed", {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }, RETENTION_CHECK_INTERVAL_MS);

  if (retentionTimer.unref) retentionTimer.unref();
}
