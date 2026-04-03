import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";

// GET /api/stats — consolidated dashboard data
// Production: Multiple streaming SQL queries via Proton REST API
//   SELECT count(distinct agent_id), sum(token_usage), ... FROM table(agent_traces)
//   SELECT * FROM table(security_alerts) ORDER BY timestamp DESC
//   SELECT tumble(timestamp, 1s), sum(token_usage) FROM table(agent_traces) GROUP BY 1
export async function GET() {
  const dashboard = traceStore.getDashboardStats();
  const agents = traceStore.getAgentSummaries();
  const security_metrics = traceStore.getSecurityMetrics();
  const alerts = traceStore.getAlerts();
  const time_series = traceStore.getTimeSeries();
  const traces = traceStore.getRecent(200);

  return NextResponse.json({
    dashboard,
    agents,
    security_metrics,
    alerts,
    time_series,
    traces,
  });
}
