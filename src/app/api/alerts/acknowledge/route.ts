import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";
import { recordAudit } from "@/lib/audit";
import { requirePermission } from "@/lib/guard";

// POST /api/alerts/acknowledge — mark an alert as resolved
export async function POST(req: Request) {
  // RBAC: require alerts:acknowledge permission
  const guard = await requirePermission("alerts:acknowledge", req);
  if (!guard.authorized) {
    return NextResponse.json(
      { error: guard.error },
      { status: guard.userId === "anonymous" ? 401 : 403 }
    );
  }

  try {
    const { alert_id } = await req.json();

    if (!alert_id || typeof alert_id !== "string") {
      return NextResponse.json(
        { success: false, error: "Missing alert_id" },
        { status: 400 }
      );
    }

    const alerts = await traceStore.getAlerts();
    const alert = alerts.find((a) => a.id === alert_id);

    if (!alert) {
      return NextResponse.json(
        { success: false, error: "Alert not found" },
        { status: 404 }
      );
    }

    (alert as { resolved: boolean }).resolved = true;

    recordAudit({
      user_id: guard.userId,
      user_email: guard.userEmail,
      user_role: guard.userRole,
      action: "alert.acknowledge",
      resource: `alert:${alert_id}`,
      details: `Acknowledged alert: ${alert.category} — ${alert.details.slice(0, 100)}`,
      ip_address: req.headers.get("x-forwarded-for") || req.headers.get("x-real-ip") || "unknown",
      user_agent: req.headers.get("user-agent") || "unknown",
    });

    return NextResponse.json({ success: true, alert_id });
  } catch {
    return NextResponse.json(
      { success: false, error: "Invalid request" },
      { status: 400 }
    );
  }
}
