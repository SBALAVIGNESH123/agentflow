import { NextResponse } from "next/server";
import { requirePermission } from "@/lib/guard";
import { getDLQ, retryAllDLQ } from "@/lib/alerter";

// GET /api/admin/dlq — view dead letter queue
export async function GET(req: Request) {
  const guard = await requirePermission("admin:access", req);
  if (!guard.authorized) {
    return NextResponse.json(
      { error: guard.error },
      { status: guard.userId === "anonymous" ? 401 : 403 }
    );
  }

  const dlq = getDLQ();
  return NextResponse.json({
    count: dlq.length,
    entries: dlq.map((entry, index) => ({
      index,
      alertId: entry.alert.id,
      channel: entry.channel.type,
      error: entry.error,
      failedAt: entry.failedAt,
      attempts: entry.attempts,
      severity: entry.alert.severity,
      category: entry.alert.category,
    })),
  });
}

// POST /api/admin/dlq — retry all failed alerts
export async function POST(req: Request) {
  const guard = await requirePermission("admin:access", req);
  if (!guard.authorized) {
    return NextResponse.json(
      { error: guard.error },
      { status: guard.userId === "anonymous" ? 401 : 403 }
    );
  }

  const result = await retryAllDLQ();
  return NextResponse.json({
    success: true,
    ...result,
  });
}
