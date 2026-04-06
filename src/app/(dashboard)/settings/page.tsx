"use client";

import { useState, useEffect } from "react";
import { motion } from "framer-motion";
import {
  Settings as SettingsIcon, Database, Globe, Bell, Shield,
  Server, Zap, ExternalLink, Lock, Info,
} from "lucide-react";
import PageHeader from "@/components/header";

interface ConfigSection {
  title: string;
  icon: React.ReactNode;
  fields: Array<{ label: string; value: string; description: string }>;
}

export default function SettingsPage() {
  const [config, setConfig] = useState<Record<string, Record<string, string>> | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch("/api/config")
      .then((r) => r.json())
      .then((data) => {
        setConfig(data);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  }, []);

  const sections: ConfigSection[] = config
    ? [
        {
          title: "Proton Connection",
          icon: <Database size={16} className="text-violet-400" />,
          fields: [
            { label: "Host", value: config.proton?.host || "—", description: "Proton server hostname (PROTON_HOST)" },
            { label: "HTTP Port", value: config.proton?.http_port || "—", description: "REST API port (PROTON_PORT)" },
            { label: "Native Port", value: config.proton?.native_port || "—", description: "Native protocol port (PROTON_NATIVE_PORT)" },
            { label: "Database", value: config.proton?.database || "—", description: "Target database (PROTON_DATABASE)" },
            { label: "Traces Table", value: config.proton?.traces_table || "—", description: "Stream name for trace ingestion" },
            { label: "Alerts View", value: config.proton?.alerts_view || "—", description: "Materialized view for alerts" },
          ],
        },
        {
          title: "OpenTelemetry Collector",
          icon: <Globe size={16} className="text-cyan-400" />,
          fields: [
            { label: "OTLP HTTP Endpoint", value: config.otel?.otlp_http || "—", description: "OTel HTTP receiver (OTLP_HTTP_ENDPOINT)" },
            { label: "OTLP gRPC Endpoint", value: config.otel?.otlp_grpc || "—", description: "OTel gRPC receiver (OTLP_GRPC_ENDPOINT)" },
            { label: "Service Name", value: config.otel?.service_name || "—", description: "Service identifier (OTEL_SERVICE_NAME)" },
          ],
        },
        {
          title: "Alert Configuration",
          icon: <Bell size={16} className="text-yellow-400" />,
          fields: [
            { label: "Webhook URL", value: config.alerts?.webhook_url || "—", description: "Slack webhook (ALERT_WEBHOOK_URL)" },
            { label: "Alert Cooldown", value: config.alerts?.cooldown || "—", description: "Min time between duplicates (ALERT_COOLDOWN)" },
            { label: "Critical Threshold", value: config.alerts?.critical_threshold || "—", description: "Events to trigger critical (ALERT_CRITICAL_THRESHOLD)" },
            { label: "Auto-Block", value: config.alerts?.auto_block || "—", description: "Auto-block malicious actions (AUTO_BLOCK)" },
          ],
        },
        {
          title: "Security Policies",
          icon: <Shield size={16} className="text-red-400" />,
          fields: [
            { label: "Secrets Detection", value: config.security?.secrets_detection || "—", description: "Block .env, credentials (SECRETS_DETECTION)" },
            { label: "Shell Execution Guard", value: config.security?.shell_guard || "—", description: "Block destructive commands (SHELL_GUARD)" },
            { label: "Exfiltration Detection", value: config.security?.exfiltration_detection || "—", description: "Alert on data transfer (EXFIL_DETECTION)" },
            { label: "Network Egress", value: config.security?.network_egress || "—", description: "Monitor/block outbound (NETWORK_EGRESS_MODE)" },
            { label: "File System Scope", value: config.security?.file_scope || "—", description: "Allowed FS boundary (FILE_SCOPE)" },
          ],
        },
      ]
    : [];

  return (
    <div className="space-y-6">
      <PageHeader title="Settings" subtitle="Platform configuration & integrations" traceCount={0} />

      {/* Read-only notice */}
      <div className="glass-panel p-4 flex items-center gap-3 border-blue-500/20 bg-blue-500/5">
        <Lock size={16} className="text-blue-400 shrink-0" />
        <div className="flex-1">
          <p className="text-xs text-blue-300 font-medium">Configuration is read-only</p>
          <p className="text-[10px] text-blue-400/60 mt-0.5">
            All settings are controlled via environment variables. Update your <code className="text-blue-300">.env</code> or <code className="text-blue-300">docker-compose.yml</code> and restart.
          </p>
        </div>
      </div>

      {/* Runtime info */}
      {config?.runtime && (
        <div className="glass-panel p-4">
          <div className="flex items-center gap-6 text-xs">
            <div className="flex items-center gap-2">
              <Info size={12} className="text-gray-500" />
              <span className="text-gray-500">Store:</span>
              <span className={`font-mono font-bold ${config.runtime.store_mode === "proton" ? "text-violet-400" : "text-yellow-400"}`}>
                {config.runtime.store_mode}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-gray-500">Env:</span>
              <span className="text-gray-300 font-mono">{config.runtime.node_env}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-gray-500">Log Level:</span>
              <span className="text-gray-300 font-mono">{config.runtime.log_level}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-gray-500">API Key:</span>
              <span className={`font-mono font-bold ${config.runtime.api_key_configured === "true" ? "text-emerald-400" : "text-yellow-400"}`}>
                {config.runtime.api_key_configured === "true" ? "configured" : "not set"}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Architecture diagram */}
      <div className="glass-panel p-6">
        <h2 className="text-base font-semibold flex items-center gap-2 mb-4">
          <Zap className="text-violet-400" size={16} />
          Production Architecture
        </h2>
        <div className="bg-black/40 rounded-lg border border-white/5 p-6 font-mono text-xs text-gray-400">
          <pre className="whitespace-pre overflow-x-auto">{`
┌─────────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   AI Agent Fleet    │     │  OTel Collector   │     │ Timeplus Proton │
│                     │────▶│                   │────▶│                 │
│ • OpenClaw          │     │ • OTLP Receiver   │     │ • Streaming SQL │
│ • Claude Code       │     │ • Batch Processor │     │ • agent_traces  │
│ • Langsmith         │     │ • Proton Exporter │     │ • MV: alerts    │
│ • Custom Agents     │     │                   │     │ • MV: stats     │
└─────────────────────┘     └──────────────────┘     └────────┬────────┘
                                                              │
                                                              │ SSE / REST
                                                              ▼
                                                    ┌─────────────────┐
                                                    │ AgentFlow UI    │
                                                    │                 │
                                                    │ • Overview      │
                                                    │ • Agents        │
                                                    │ • Security      │
                                                    │ • Traces        │
                                                    │ • Alerts        │
                                                    └─────────────────┘`}
          </pre>
        </div>
      </div>

      {/* Config sections — read-only */}
      {loading ? (
        <div className="glass-panel p-12 text-center">
          <div className="animate-pulse text-gray-500 text-sm">Loading configuration…</div>
        </div>
      ) : (
        sections.map((section, si) => (
          <motion.div
            key={section.title}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: si * 0.05 }}
            className="glass-panel p-6"
          >
            <h2 className="text-base font-semibold flex items-center gap-2 mb-4">
              {section.icon}
              {section.title}
            </h2>
            <div className="space-y-3">
              {section.fields.map((field) => (
                <div
                  key={field.label}
                  className="flex items-center gap-4 py-2 border-b border-white/[0.03] last:border-0"
                >
                  <div className="flex-1 min-w-0">
                    <label className="text-xs font-medium text-gray-300 block">
                      {field.label}
                    </label>
                    <p className="text-[10px] text-gray-600 mt-0.5">
                      {field.description}
                    </p>
                  </div>
                  <div className="bg-black/40 border border-white/[0.03] rounded-lg px-3 py-1.5 text-xs w-[300px] font-mono text-gray-400">
                    {field.value}
                  </div>
                </div>
              ))}
            </div>
          </motion.div>
        ))
      )}

      {/* Quick deploy section */}
      <div className="glass-panel p-6">
        <h2 className="text-base font-semibold flex items-center gap-2 mb-4">
          <Server className="text-emerald-400" size={16} />
          Quick Deploy
        </h2>
        <p className="text-xs text-gray-400 mb-4">
          Deploy AgentFlow with Proton in one command:
        </p>
        <div className="bg-black/60 rounded-lg border border-white/5 p-4 font-mono text-xs">
          <div className="text-gray-500 mb-2"># Start everything</div>
          <div className="text-emerald-400">docker compose up</div>
          <div className="text-gray-500 mt-3 mb-2"># Dashboard</div>
          <div className="text-blue-400">→ http://localhost:3000</div>
          <div className="text-gray-500 mt-3 mb-2"># Ingest traces</div>
          <div className="text-violet-400">POST http://localhost:3000/api/ingest</div>
          <div className="text-gray-500 mt-3 mb-2"># Real-time stream</div>
          <div className="text-cyan-400">GET http://localhost:3000/api/sse</div>
        </div>
      </div>
    </div>
  );
}
