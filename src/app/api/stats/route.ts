import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";
import { logger } from "@/lib/logger";

// GET /api/stats — consolidated dashboard data
// Works with both MemoryStore (sync) and ProtonStore (async)
export async function GET() {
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

    return NextResponse.json(
      { dashboard, agents, security_metrics, alerts, time_series, traces },
      {
        headers: {
          "Cache-Control": "no-store, no-cache, must-revalidate",
        },
      }
    );
  } catch (err) {
    logger.error("Stats endpoint failed", {
      error: err instanceof Error ? err.message : String(err),
    });
    return NextResponse.json(
      { error: "Failed to fetch stats" },
      { status: 500 }
    );
  }
}
