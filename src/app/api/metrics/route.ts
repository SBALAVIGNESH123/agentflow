import { renderMetrics } from "@/lib/metrics";

// GET /api/metrics — Prometheus exposition format
// Public endpoint (standard for metrics scraping — no auth required)
export async function GET() {
  return new Response(renderMetrics(), {
    headers: {
      "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}
