// ============================================================================
// AgentFlow — Audit Logger (Production)
// Records all write operations for compliance and forensics.
//
// Dual-backend:
//   - STORE_MODE=memory → in-memory ring buffer (dev/demo)
//   - STORE_MODE=proton → writes to Proton audit_log stream + in-memory cache
// ============================================================================

import { logger } from "./logger";
import { protonClient } from "./proton";

export interface AuditEntry {
  id: string;
  timestamp: string;
  user_id: string;
  user_email: string;
  user_role: string;
  action: string;
  resource: string;
  details: string;
  ip_address: string;
  user_agent: string;
}

const MAX_ENTRIES = 10000;
const STORE_MODE = process.env.STORE_MODE || "memory";

// In-memory cache (always active — serves as read-through cache in Proton mode)
const auditLog: AuditEntry[] = [];

/**
 * Record an audit event.
 * Always writes to in-memory cache.
 * In Proton mode, also writes to the audit_log stream (fire-and-forget).
 */
export function recordAudit(entry: Omit<AuditEntry, "id" | "timestamp">): void {
  const full: AuditEntry = {
    id: `audit-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
    ...entry,
  };

  // Always write to in-memory cache
  auditLog.push(full);
  if (auditLog.length > MAX_ENTRIES) {
    auditLog.splice(0, auditLog.length - MAX_ENTRIES);
  }

  // Write to Proton audit_log stream (fire-and-forget, non-blocking)
  if (STORE_MODE === "proton") {
    protonClient
      .insert("audit_log", [{
        id: full.id,
        timestamp: full.timestamp,
        user_id: full.user_id,
        user_email: full.user_email,
        user_role: full.user_role,
        action: full.action,
        resource: full.resource,
        details: full.details,
        ip_address: full.ip_address,
        user_agent: full.user_agent,
      }])
      .catch((err) => {
        logger.error("Audit write to Proton failed", {
          auditId: full.id,
          error: err instanceof Error ? err.message : String(err),
        });
      });
  }

  logger.info("Audit event", {
    auditId: full.id,
    action: full.action,
    resource: full.resource,
    userId: full.user_id,
    userEmail: full.user_email,
  });
}

/**
 * Get audit entries with optional filtering.
 * In Proton mode, queries the audit_log stream for persistent history.
 * Falls back to in-memory cache if Proton query fails.
 */
export async function getAuditLog(params?: {
  user_id?: string;
  action?: string;
  limit?: number;
  offset?: number;
}): Promise<{ entries: AuditEntry[]; total: number }> {
  const limit = Math.min(params?.limit || 100, 500);
  const offset = params?.offset || 0;

  // Try Proton first in proton mode
  if (STORE_MODE === "proton") {
    try {
      const conditions: string[] = [];
      if (params?.user_id) conditions.push(`user_id = '${params.user_id.replace(/'/g, "\\'")}'`);
      if (params?.action) conditions.push(`action = '${params.action.replace(/'/g, "\\'")}'`);
      const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";

      const [countResult, dataResult] = await Promise.all([
        protonClient.query<{ cnt: number }>(
          `SELECT count() as cnt FROM table(audit_log) ${where}`
        ),
        protonClient.query<AuditEntry>(
          `SELECT * FROM table(audit_log) ${where} ORDER BY timestamp DESC LIMIT ${limit} OFFSET ${offset}`
        ),
      ]);

      return {
        entries: dataResult.data,
        total: countResult.data[0]?.cnt || 0,
      };
    } catch (err) {
      logger.warn("Audit query from Proton failed, using in-memory cache", {
        error: err instanceof Error ? err.message : String(err),
      });
      // Fall through to in-memory
    }
  }

  // In-memory fallback
  let filtered = [...auditLog];

  if (params?.user_id) {
    filtered = filtered.filter((e) => e.user_id === params.user_id);
  }
  if (params?.action) {
    filtered = filtered.filter((e) => e.action === params.action);
  }

  const total = filtered.length;

  return {
    entries: filtered.slice(offset, offset + limit).reverse(),
    total,
  };
}
