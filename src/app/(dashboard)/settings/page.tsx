"use client";

import { useState } from "react";
import { motion } from "framer-motion";
import {
  Settings as SettingsIcon, Database, Globe, Bell, Shield,
  CheckCircle, Server, Zap, ExternalLink,
} from "lucide-react";
import PageHeader from "@/components/header";

interface ConfigField {
  label: string;
  value: string;
  description: string;
  editable: boolean;
}

interface ConfigSection {
  title: string;
  icon: React.ReactNode;
  fields: ConfigField[];
}

const CONFIG_SECTIONS: ConfigSection[] = [
  {
    title: "Proton Connection",
    icon: <Database size={16} className="text-violet-400" />,
    fields: [
      { label: "Host", value: "localhost", description: "Proton server hostname", editable: true },
      { label: "HTTP Port", value: "8123", description: "REST API port for queries", editable: true },
      { label: "Native Port", value: "3218", description: "Native protocol for streaming", editable: true },
      { label: "Database", value: "default", description: "Target database name", editable: true },
      { label: "Traces Table", value: "agent_traces", description: "Stream name for trace ingestion", editable: false },
      { label: "Alerts View", value: "security_alerts", description: "Materialized view for alerts", editable: false },
    ],
  },
  {
    title: "OpenTelemetry Collector",
    icon: <Globe size={16} className="text-cyan-400" />,
    fields: [
      { label: "OTLP HTTP Endpoint", value: "http://localhost:4318", description: "OTel Collector HTTP receiver", editable: true },
      { label: "OTLP gRPC Endpoint", value: "localhost:4317", description: "OTel Collector gRPC receiver", editable: true },
      { label: "Service Name", value: "agentflow", description: "Service identifier in traces", editable: true },
      { label: "Export Format", value: "otlp", description: "Trace export format (otlp/json/protobuf)", editable: true },
    ],
  },
  {
    title: "Alert Configuration",
    icon: <Bell size={16} className="text-yellow-400" />,
    fields: [
      { label: "Webhook URL", value: "https://hooks.slack.com/services/T.../B.../xxx", description: "Slack webhook for critical alerts", editable: true },
      { label: "Alert Cooldown", value: "30s", description: "Minimum time between duplicate alerts", editable: true },
      { label: "Critical Threshold", value: "1", description: "Number of malicious events to trigger critical alert", editable: true },
      { label: "Auto-Block", value: "enabled", description: "Automatically block detected malicious actions", editable: true },
    ],
  },
  {
    title: "Security Policies",
    icon: <Shield size={16} className="text-red-400" />,
    fields: [
      { label: "Secrets Detection", value: "enabled", description: "Block access to .env, credentials, API keys", editable: true },
      { label: "Shell Execution Guard", value: "enabled", description: "Block destructive commands (rm -rf, drop, format)", editable: true },
      { label: "Exfiltration Detection", value: "enabled", description: "Alert on outbound data transfer to unknown hosts", editable: true },
      { label: "Network Egress Control", value: "monitor", description: "Monitor or block outbound network connections", editable: true },
      { label: "File System Scope", value: "/app/workspace", description: "Allowed file system access boundary", editable: true },
    ],
  },
];

export default function SettingsPage() {
  const [saved, setSaved] = useState(false);

  function handleSave() {
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Settings" subtitle="Platform configuration & integrations" traceCount={0}>
        <button
          onClick={handleSave}
          className={`px-4 py-2 rounded-lg text-xs font-medium transition-all ${
            saved
              ? "bg-emerald-500/20 border border-emerald-500/30 text-emerald-400"
              : "bg-violet-500/10 border border-violet-500/20 text-violet-400 hover:bg-violet-500/20"
          }`}
        >
          {saved ? (
            <span className="flex items-center gap-1.5">
              <CheckCircle size={12} /> Saved
            </span>
          ) : (
            "Save Configuration"
          )}
        </button>
      </PageHeader>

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

      {/* Config sections */}
      {CONFIG_SECTIONS.map((section, si) => (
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
                <input
                  type="text"
                  defaultValue={field.value}
                  readOnly={!field.editable}
                  className={`bg-black/40 border rounded-lg px-3 py-1.5 text-xs w-[300px] font-mono transition-colors ${
                    field.editable
                      ? "border-white/5 text-white focus:outline-none focus:border-violet-500/30"
                      : "border-white/[0.03] text-gray-500 cursor-not-allowed"
                  }`}
                />
              </div>
            ))}
          </div>
        </motion.div>
      ))}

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
          <div className="text-blue-400">
            → http://localhost:3000
          </div>
          <div className="text-gray-500 mt-3 mb-2"># Ingest traces</div>
          <div className="text-violet-400">
            POST http://localhost:3000/api/ingest
          </div>
        </div>
      </div>
    </div>
  );
}
