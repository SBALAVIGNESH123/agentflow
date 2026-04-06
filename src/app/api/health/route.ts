import { NextResponse } from "next/server";
import { traceStore, isStoreFallback } from "@/lib/store";
import { logger } from "@/lib/logger";
import { protonClient } from "@/lib/proton";
import { isDraining } from "@/lib/shutdown";

// GET /api/health — Production health check for load balancers and monitoring
// Returns 503 during graceful shutdown (drain period)
export async function GET() {
  // If draining, return 503 immediately so LB stops sending traffic
  if (isDraining()) {
    return NextResponse.json(
      { status: "draining", message: "Server is shutting down" },
      { status: 503 }
    );
  }

  const uptime = process.uptime();
  const traceCount = await traceStore.count();
  const storeMode = process.env.STORE_MODE || "memory";
  const memoryUsage = process.memoryUsage();

  let protonHealthy: boolean | null = null;
  let circuitBreaker = null;
  if (storeMode === "proton") {
    protonHealthy = await protonClient.ping();
    circuitBreaker = protonClient.getCircuitBreakerStats();
  }

  const usingFallback = isStoreFallback();
  const healthy = storeMode === "memory" || (protonHealthy === true && !usingFallback);
  const degraded = storeMode === "proton" && usingFallback;

  logger.debug("Health check", { uptime, traceCount, storeMode, protonHealthy, usingFallback });

  const status = healthy ? "healthy" : degraded ? "degraded" : "unhealthy";

  return NextResponse.json(
    {
      status,
      service: "agentflow",
      version: "1.0.0",
      uptime_seconds: Math.round(uptime),
      traces_stored: traceCount,
      store: {
        mode: storeMode,
        proton_connected: protonHealthy,
        using_fallback: usingFallback,
        circuit_breaker: circuitBreaker,
      },
      memory: {
        heap_used_mb: Math.round(memoryUsage.heapUsed / 1024 / 1024),
        heap_total_mb: Math.round(memoryUsage.heapTotal / 1024 / 1024),
        rss_mb: Math.round(memoryUsage.rss / 1024 / 1024),
        external_mb: Math.round(memoryUsage.external / 1024 / 1024),
      },
      timestamp: new Date().toISOString(),
    },
    { status: healthy ? 200 : degraded ? 200 : 503 }
  );
}
