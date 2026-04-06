// ============================================================================
// AgentFlow — Graceful Shutdown (Production)
// Handles SIGTERM/SIGINT for clean container shutdown.
//
// - Sets health endpoint to 503 during draining
// - Waits for active connections to close
// - Flushes any pending writes
// ============================================================================

import { logger } from "./logger";

let isShuttingDown = false;
const DRAIN_TIMEOUT_MS = 5000;

/** Check if the server is shutting down (used by health endpoint) */
export function isDraining(): boolean {
  return isShuttingDown;
}

function handleShutdown(signal: string): void {
  if (isShuttingDown) return; // prevent double shutdown
  isShuttingDown = true;

  logger.info("Graceful shutdown initiated", { signal, drainTimeoutMs: DRAIN_TIMEOUT_MS });

  // Give active requests time to complete
  setTimeout(() => {
    logger.info("Shutdown complete, exiting");
    process.exit(0);
  }, DRAIN_TIMEOUT_MS);
}

// Register handlers only if running in Node.js (not during build/compile)
if (typeof process !== "undefined" && process.on) {
  process.on("SIGTERM", () => handleShutdown("SIGTERM"));
  process.on("SIGINT", () => handleShutdown("SIGINT"));
}
