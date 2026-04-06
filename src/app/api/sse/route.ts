import { traceStore } from "@/lib/store";
import { logger } from "@/lib/logger";
import { metrics } from "@/lib/metrics";

// ============================================================================
// GET /api/sse — Server-Sent Events for real-time dashboard updates
// Replaces aggressive polling with efficient push-based streaming.
//
// Events emitted:
//   - "stats"  → full dashboard payload (every 2s)
//   - "ping"   → keepalive (every 15s)
//
// Usage: const es = new EventSource("/api/sse");
//        es.onmessage = (e) => { const data = JSON.parse(e.data); ... };
// ============================================================================

const SSE_INTERVAL_MS = 2000;
const PING_INTERVAL_MS = 15000;

export async function GET() {
  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    start(controller) {
      logger.info("SSE client connected");
      metrics.sseConnectionsActive.inc();

      let closed = false;

      // Send data event
      function send(data: Record<string, unknown>, event?: string) {
        if (closed) return;
        try {
          let msg = "";
          if (event) msg += `event: ${event}\n`;
          msg += `data: ${JSON.stringify(data)}\n\n`;
          controller.enqueue(encoder.encode(msg));
        } catch {
          closed = true;
        }
      }

      // Send full stats payload
      async function emitStats() {
        if (closed) return;
        try {
          const [dashboard, agents, security_metrics, alerts, time_series, traces] =
            await Promise.all([
              traceStore.getDashboardStats(),
              traceStore.getAgentSummaries(),
              traceStore.getSecurityMetrics(),
              traceStore.getAlerts(),
              traceStore.getTimeSeries(),
              traceStore.getRecent(200),
            ]);

          send({ dashboard, agents, security_metrics, alerts, time_series, traces });
        } catch (err) {
          logger.error("SSE stats emit failed", {
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      // Initial payload (fire async — errors caught inside emitStats)
      emitStats().catch((err) => {
        logger.error("SSE initial stats failed", {
          error: err instanceof Error ? err.message : String(err),
        });
      });

      // Periodic stats emission
      const statsTimer = setInterval(emitStats, SSE_INTERVAL_MS);

      // Keepalive ping
      const pingTimer = setInterval(() => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(": ping\n\n"));
        } catch {
          closed = true;
        }
      }, PING_INTERVAL_MS);

      // Cleanup handler — called when client disconnects
      const cleanup = () => {
        if (closed) return;
        closed = true;
        clearInterval(statsTimer);
        clearInterval(pingTimer);
        metrics.sseConnectionsActive.dec();
        logger.info("SSE client disconnected");
        try {
          controller.close();
        } catch {
          // Already closed
        }
      };

      // Store cleanup for use in cancel
      (controller as unknown as { _cleanup: () => void })._cleanup = cleanup;
    },

    cancel(controller) {
      const cleanup = (controller as unknown as { _cleanup?: () => void })?._cleanup;
      cleanup?.();
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
