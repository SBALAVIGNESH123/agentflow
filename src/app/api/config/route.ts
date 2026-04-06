import { NextResponse } from "next/server";
import { requirePermission } from "@/lib/guard";

// GET /api/config — Returns runtime configuration for the settings page
// All values are read-only (configure via environment variables)
export async function GET(req: Request) {
  // RBAC: require config:read or admin:access
  const guard = await requirePermission("dashboard:read", req);
  if (!guard.authorized) {
    return NextResponse.json(
      { error: guard.error },
      { status: guard.userId === "anonymous" ? 401 : 403 }
    );
  }

  return NextResponse.json({
    proton: {
      host: process.env.PROTON_HOST || "localhost",
      http_port: process.env.PROTON_PORT || "8123",
      native_port: process.env.PROTON_NATIVE_PORT || "3218",
      database: process.env.PROTON_DATABASE || "default",
      traces_table: "agent_traces",
      alerts_view: "security_alerts",
    },
    otel: {
      otlp_http: process.env.OTLP_HTTP_ENDPOINT || "http://localhost:4318",
      otlp_grpc: process.env.OTLP_GRPC_ENDPOINT || "localhost:4317",
      service_name: process.env.OTEL_SERVICE_NAME || "agentflow",
    },
    alerts: {
      webhook_url: process.env.ALERT_WEBHOOK_URL ? "••••••••(configured)" : "(not configured)",
      cooldown: process.env.ALERT_COOLDOWN || "30s",
      critical_threshold: process.env.ALERT_CRITICAL_THRESHOLD || "1",
      auto_block: process.env.AUTO_BLOCK !== "false" ? "enabled" : "disabled",
    },
    security: {
      secrets_detection: process.env.SECRETS_DETECTION !== "false" ? "enabled" : "disabled",
      shell_guard: process.env.SHELL_GUARD !== "false" ? "enabled" : "disabled",
      exfiltration_detection: process.env.EXFIL_DETECTION !== "false" ? "enabled" : "disabled",
      network_egress: process.env.NETWORK_EGRESS_MODE || "monitor",
      file_scope: process.env.FILE_SCOPE || "/app/workspace",
    },
    runtime: {
      store_mode: process.env.STORE_MODE || "memory",
      log_level: process.env.LOG_LEVEL || "info",
      node_env: process.env.NODE_ENV || "development",
      api_key_configured: process.env.AGENTFLOW_API_KEY ? "true" : "false",
    },
  });
}
