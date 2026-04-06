// ============================================================================
// AgentFlow — RBAC (Role-Based Access Control)
// Enterprise role definitions and permission checks
// ============================================================================

export type UserRole = "admin" | "operator" | "viewer";

export interface UserRecord {
  id: string;
  email: string;
  name: string;
  password_hash: string;
  role: UserRole;
  created_at: string;
}

/** Permission actions */
export type Permission =
  | "dashboard:read"
  | "traces:read"
  | "alerts:read"
  | "alerts:acknowledge"
  | "config:read"
  | "config:write"
  | "users:manage"
  | "ingest:write"
  | "audit:read"
  | "admin:access";

/** Role → Permission matrix */
const ROLE_PERMISSIONS: Record<UserRole, Set<Permission>> = {
  admin: new Set([
    "dashboard:read",
    "traces:read",
    "alerts:read",
    "alerts:acknowledge",
    "config:read",
    "config:write",
    "users:manage",
    "ingest:write",
    "audit:read",
    "admin:access",
  ]),
  operator: new Set([
    "dashboard:read",
    "traces:read",
    "alerts:read",
    "alerts:acknowledge",
    "config:read",
    "ingest:write",
  ]),
  viewer: new Set([
    "dashboard:read",
    "traces:read",
    "alerts:read",
    "config:read",
  ]),
};

/** Check if a role has a specific permission */
export function hasPermission(role: UserRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.has(permission) ?? false;
}

/** Get all permissions for a role */
export function getPermissions(role: UserRole): Permission[] {
  return Array.from(ROLE_PERMISSIONS[role] || []);
}

/** Role display metadata */
export function getRoleDisplay(role: UserRole) {
  switch (role) {
    case "admin":
      return { label: "Admin", color: "text-red-400", bg: "bg-red-500/10", border: "border-red-500/20" };
    case "operator":
      return { label: "Operator", color: "text-blue-400", bg: "bg-blue-500/10", border: "border-blue-500/20" };
    case "viewer":
      return { label: "Viewer", color: "text-gray-400", bg: "bg-gray-500/10", border: "border-gray-500/20" };
  }
}

// ============================================================================
// Default users — loaded from AGENTFLOW_USERS env or defaults
// Format: email:password:role,email:password:role,...
// In production, use a proper user database or SSO provider
// ============================================================================
import { hashSync } from "bcryptjs";

function loadUsers(): UserRecord[] {
  const usersEnv = process.env.AGENTFLOW_USERS || "";

  if (usersEnv) {
    return usersEnv.split(",").map((entry, i) => {
      const [email, password, role] = entry.trim().split(":");
      return {
        id: `user-${i + 1}`,
        email: email || "admin@agentflow.io",
        name: email?.split("@")[0] || "Admin",
        password_hash: hashSync(password || "admin", 10),
        role: (role as UserRole) || "admin",
        created_at: new Date().toISOString(),
      };
    });
  }

  // Default admin user
  return [
    {
      id: "user-1",
      email: "admin@agentflow.io",
      name: "Admin",
      password_hash: hashSync(process.env.ADMIN_PASSWORD || "agentflow2026", 10),
      role: "admin" as UserRole,
      created_at: new Date().toISOString(),
    },
    {
      id: "user-2",
      email: "viewer@agentflow.io",
      name: "Viewer",
      password_hash: hashSync("viewer2026", 10),
      role: "viewer" as UserRole,
      created_at: new Date().toISOString(),
    },
  ];
}

// Singleton user store
const globalUsers = globalThis as unknown as { __users?: UserRecord[] };
if (!globalUsers.__users) {
  globalUsers.__users = loadUsers();
}
export const users: UserRecord[] = globalUsers.__users;

export function findUserByEmail(email: string): UserRecord | undefined {
  return users.find((u) => u.email.toLowerCase() === email.toLowerCase());
}
