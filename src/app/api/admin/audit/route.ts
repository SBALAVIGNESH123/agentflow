import { NextResponse } from "next/server";
import { getAuditLog } from "@/lib/audit";
import { requirePermission } from "@/lib/guard";

// GET /api/admin/audit — query audit logs (admin only)
export async function GET(req: Request) {
  // RBAC: require audit:read permission
  const guard = await requirePermission("audit:read", req);
  if (!guard.authorized) {
    return NextResponse.json(
      { error: guard.error },
      { status: guard.userId === "anonymous" ? 401 : 403 }
    );
  }

  const { searchParams } = new URL(req.url);
  const limit = Math.min(parseInt(searchParams.get("limit") || "100", 10), 500);
  const offset = Math.max(parseInt(searchParams.get("offset") || "0", 10), 0);
  const user_id = searchParams.get("user_id") || undefined;
  const action = searchParams.get("action") || undefined;

  const result = await getAuditLog({ user_id, action, limit, offset });

  return NextResponse.json(result);
}
