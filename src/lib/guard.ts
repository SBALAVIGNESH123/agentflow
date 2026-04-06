// ============================================================================
// AgentFlow — RBAC Guard (Enterprise)
// Server-side permission enforcement for API routes.
// Every protected route MUST call requirePermission() before processing.
// ============================================================================

import { getServerSession } from "next-auth";
import { authOptions } from "./auth";
import { hasPermission, type Permission, type UserRole } from "./rbac";
import { recordAudit } from "./audit";
import { logger } from "./logger";

export interface GuardResult {
  authorized: boolean;
  userId: string;
  userEmail: string;
  userRole: string;
  error?: string;
}

/**
 * Check if the current session has the required permission.
 * Returns user info if authorized, or a structured error if not.
 *
 * Usage in API routes:
 *   const guard = await requirePermission("audit:read", req);
 *   if (!guard.authorized) return NextResponse.json({ error: guard.error }, { status: 403 });
 */
export async function requirePermission(
  permission: Permission,
  req?: Request,
): Promise<GuardResult> {
  const session = await getServerSession(authOptions);

  if (!session?.user) {
    return {
      authorized: false,
      userId: "anonymous",
      userEmail: "anonymous",
      userRole: "none",
      error: "Authentication required",
    };
  }

  const userId = (session.user as { id?: string }).id || "unknown";
  const userEmail = session.user.email || "unknown";
  const userRole = (session.user as { role?: string }).role || "viewer";

  if (!hasPermission(userRole as UserRole, permission)) {
    logger.warn("RBAC denied", {
      userId,
      userEmail,
      userRole,
      permission,
      path: req ? new URL(req.url).pathname : "unknown",
    });

    recordAudit({
      user_id: userId,
      user_email: userEmail,
      user_role: userRole,
      action: "rbac.denied",
      resource: permission,
      details: `Permission denied: ${permission}`,
      ip_address: req?.headers.get("x-forwarded-for") || "unknown",
      user_agent: req?.headers.get("user-agent") || "unknown",
    });

    return {
      authorized: false,
      userId,
      userEmail,
      userRole,
      error: `Forbidden. Required permission: ${permission}`,
    };
  }

  return {
    authorized: true,
    userId,
    userEmail,
    userRole,
  };
}
