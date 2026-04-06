import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";
import { requirePermission } from "@/lib/guard";
import { recordAudit } from "@/lib/audit";

// GET /api/admin/export — export traces as JSON or CSV
// Query params: format=json|csv, limit=1000, agent_id=..., malicious=true|false
export async function GET(req: Request) {
  // RBAC: require admin:access permission
  const guard = await requirePermission("admin:access", req);
  if (!guard.authorized) {
    return NextResponse.json(
      { error: guard.error },
      { status: guard.userId === "anonymous" ? 401 : 403 }
    );
  }

  const { searchParams } = new URL(req.url);
  const format = searchParams.get("format") || "json";
  const limit = Math.min(parseInt(searchParams.get("limit") || "1000", 10), 10000);

  const result = await traceStore.getFiltered({
    agent_id: searchParams.get("agent_id") || undefined,
    malicious: searchParams.get("malicious") !== null
      ? searchParams.get("malicious") === "true"
      : undefined,
    limit,
    offset: 0,
  });

  // Record audit event
  recordAudit({
    user_id: guard.userId,
    user_email: guard.userEmail,
    user_role: guard.userRole,
    action: "data.export",
    resource: `traces:${result.total}`,
    details: `Exported ${result.traces.length} traces as ${format}`,
    ip_address: req.headers.get("x-forwarded-for") || "unknown",
    user_agent: req.headers.get("user-agent") || "unknown",
  });

  if (format === "csv") {
    // Generate CSV
    const headers = [
      "id", "timestamp", "agent_id", "agent_name", "session_id",
      "action", "status", "details", "is_malicious", "token_usage",
      "cost", "latency_ms", "model",
    ];

    const csvRows = [headers.join(",")];
    for (const trace of result.traces) {
      const row = headers.map((h) => {
        const val = (trace as unknown as Record<string, unknown>)[h];
        const str = String(val ?? "");
        // Escape CSV: wrap in quotes if contains comma, newline, or quote
        if (str.includes(",") || str.includes("\n") || str.includes('"')) {
          return `"${str.replace(/"/g, '""')}"`;
        }
        return str;
      });
      csvRows.push(row.join(","));
    }

    return new Response(csvRows.join("\n"), {
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="agentflow-export-${new Date().toISOString().slice(0, 10)}.csv"`,
        "Cache-Control": "no-store",
      },
    });
  }

  // JSON format (default)
  return NextResponse.json(
    {
      exported_at: new Date().toISOString(),
      total: result.total,
      count: result.traces.length,
      traces: result.traces,
    },
    {
      headers: {
        "Content-Disposition": `attachment; filename="agentflow-export-${new Date().toISOString().slice(0, 10)}.json"`,
        "Cache-Control": "no-store",
      },
    }
  );
}
