import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";

// GET /api/traces — returns traces with optional filtering
// Works with both MemoryStore (sync) and ProtonStore (async)
export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);

  // Bounds-check limit and offset
  const rawLimit = searchParams.get("limit");
  const rawOffset = searchParams.get("offset");
  const limit = rawLimit ? Math.min(Math.max(parseInt(rawLimit, 10) || 200, 1), 1000) : 200;
  const offset = rawOffset ? Math.max(parseInt(rawOffset, 10) || 0, 0) : 0;

  const result = await traceStore.getFiltered({
    agent_id: searchParams.get("agent_id") || undefined,
    malicious:
      searchParams.get("malicious") !== null
        ? searchParams.get("malicious") === "true"
        : undefined,
    action: searchParams.get("action") || undefined,
    limit,
    offset,
  });

  return NextResponse.json(result);
}
