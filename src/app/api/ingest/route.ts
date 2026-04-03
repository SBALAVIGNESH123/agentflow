import { NextResponse } from "next/server";
import { traceStore } from "@/lib/store";
import type { IngestPayload, AgentTrace } from "@/lib/types";

// POST /api/ingest — receives OTel-compatible JSON from AI agents
// Production: INSERT INTO agent_traces FORMAT JSONEachRow via Proton REST API
export async function POST(req: Request) {
  try {
    const data: IngestPayload = await req.json();

    // Validate required fields
    if (!data.agent_id || !data.details) {
      return NextResponse.json(
        { success: false, error: "Missing required fields: agent_id, details" },
        { status: 400 }
      );
    }

    const traceId = `trace-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    const trace: AgentTrace = {
      id: traceId,
      timestamp: data.timestamp || new Date().toISOString(),
      agent_id: data.agent_id,
      agent_name: data.agent_name || data.agent_id,
      session_id: data.session_id || `session-${data.agent_id}`,
      action: data.action || "unknown",
      status: (data.status as AgentTrace["status"]) || "success",
      details: data.details,
      is_malicious: data.is_malicious || false,
      token_usage: data.token_usage || 0,
      cost: (data.token_usage || 0) * 0.00002,
      latency_ms: data.latency_ms || Math.floor(Math.random() * 200) + 20,
      model: data.model || "unknown",
      tags: data.tags || [],
      ingested_at: new Date().toISOString(),
    };

    traceStore.push(trace);

    console.log(
      `[AgentFlow] ${trace.is_malicious ? "🚨 ALERT" : "✓"} ${trace.agent_id} | ${trace.action} | ${trace.details}`
    );

    return NextResponse.json({
      success: true,
      trace_id: traceId,
      total: traceStore.count(),
    });
  } catch {
    return NextResponse.json(
      { success: false, error: "Invalid JSON payload", trace_id: "" },
      { status: 400 }
    );
  }
}
