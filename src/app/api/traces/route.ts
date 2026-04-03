import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";

// GET /api/traces — returns traces with optional filtering
// Production: SELECT * FROM table(agent_traces) WHERE ... ORDER BY timestamp DESC FORMAT JSON
export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);

  const result = traceStore.getFiltered({
    agent_id: searchParams.get("agent_id") || undefined,
    malicious:
      searchParams.get("malicious") !== null
        ? searchParams.get("malicious") === "true"
        : undefined,
    action: searchParams.get("action") || undefined,
    limit: searchParams.get("limit")
      ? parseInt(searchParams.get("limit")!, 10)
      : 200,
    offset: searchParams.get("offset")
      ? parseInt(searchParams.get("offset")!, 10)
      : 0,
  });

  return NextResponse.json(result);
}
