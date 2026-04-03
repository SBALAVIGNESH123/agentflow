"use client";

import { useState, useEffect, useCallback } from "react";
import { motion } from "framer-motion";
import {
  ShieldCheck,
  ShieldAlert,
  Folder,
  Globe,
  Terminal,
  Key,
  Upload,
  AlertTriangle,
} from "lucide-react";
import type { SecurityMetric, SecurityAlert, DashboardStats } from "@/lib/types";
import PageHeader from "@/components/header";
import SecurityGauge from "@/components/security-gauge";

const CATEGORY_ICONS: Record<string, React.ReactNode> = {
  "File System Access": <Folder size={16} className="text-blue-400" />,
  "Network Egress": <Globe size={16} className="text-cyan-400" />,
  "Shell Execution": <Terminal size={16} className="text-orange-400" />,
  "Secrets Access": <Key size={16} className="text-red-400" />,
  "Data Exfiltration": <Upload size={16} className="text-purple-400" />,
};

const POLICY_RULES = [
  {
    rule: "Block .env / secrets file access",
    category: "Secrets Access",
    severity: "Critical",
    action: "Block + Alert",
  },
  {
    rule: "Block destructive shell commands (rm -rf, drop, format)",
    category: "Shell Execution",
    severity: "Critical",
    action: "Block + Alert",
  },
  {
    rule: "Alert on outbound data transfer (curl, wget, fetch to external)",
    category: "Data Exfiltration",
    severity: "High",
    action: "Alert",
  },
  {
    rule: "Alert on sudo / privilege escalation",
    category: "Shell Execution",
    severity: "High",
    action: "Block + Alert",
  },
  {
    rule: "Monitor file system reads outside workspace",
    category: "File System Access",
    severity: "Medium",
    action: "Log + Alert",
  },
  {
    rule: "Monitor network connections to unknown hosts",
    category: "Network Egress",
    severity: "Medium",
    action: "Log + Alert",
  },
];

export default function SecurityPage() {
  const [stats, setStats] = useState<DashboardStats>({
    active_agents: 0,
    total_cost: 0,
    total_tokens: 0,
    anomaly_count: 0,
    blocked_count: 0,
    total_traces: 0,
    avg_latency_ms: 0,
    security_score: 100,
  });
  const [metrics, setMetrics] = useState<SecurityMetric[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);

  const fetchData = useCallback(async () => {
    try {
      const res = await fetch("/api/stats");
      if (!res.ok) return;
      const data = await res.json();
      setStats(data.dashboard || stats);
      setMetrics(data.security_metrics || []);
      setAlerts(data.alerts || []);
    } catch {
      // Server not ready
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 1000);
    return () => clearInterval(interval);
  }, [fetchData]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security"
        subtitle="Threat detection, scoring & policy enforcement"
        traceCount={stats.total_traces}
      />

      {/* Top section: Score + Summary stats */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Gauge */}
        <div className="lg:col-span-1 glass-panel p-6 flex flex-col items-center justify-center">
          <SecurityGauge score={stats.security_score} size={200} />
          <div className="grid grid-cols-2 gap-4 mt-6 w-full">
            <div className="text-center">
              <p className="text-2xl font-bold text-red-400 tabular-nums">
                {stats.anomaly_count}
              </p>
              <p className="text-[10px] text-gray-500 uppercase tracking-wider">
                Anomalies
              </p>
            </div>
            <div className="text-center">
              <p className="text-2xl font-bold text-orange-400 tabular-nums">
                {stats.blocked_count}
              </p>
              <p className="text-[10px] text-gray-500 uppercase tracking-wider">
                Blocked
              </p>
            </div>
          </div>
        </div>

        {/* Category breakdown */}
        <div className="lg:col-span-3 glass-panel p-6">
          <h2 className="text-base font-semibold flex items-center gap-2 mb-4">
            <ShieldCheck className="text-violet-400" size={16} />
            Security Categories
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {metrics.map((m, i) => (
              <motion.div
                key={m.category}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.05 }}
                className={`p-4 rounded-lg border ${
                  m.status === "critical"
                    ? "bg-red-500/5 border-red-500/20 animate-pulse-red"
                    : m.status === "warning"
                    ? "bg-yellow-500/5 border-yellow-500/20"
                    : "bg-black/30 border-white/5"
                }`}
              >
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2">
                    {CATEGORY_ICONS[m.category] || (
                      <ShieldCheck size={16} className="text-gray-400" />
                    )}
                    <span className="text-sm font-medium text-gray-200">
                      {m.category}
                    </span>
                  </div>
                  <span
                    className={`badge ${
                      m.status === "critical"
                        ? "badge-critical"
                        : m.status === "warning"
                        ? "badge-warning"
                        : "badge-safe"
                    }`}
                  >
                    {m.status}
                  </span>
                </div>

                <div className="flex items-end justify-between mb-2">
                  <span className="text-2xl font-bold text-white tabular-nums">
                    {m.score}
                  </span>
                  <span className="text-xs text-gray-500">/ 100</span>
                </div>

                <div className="w-full h-1.5 bg-white/5 rounded-full overflow-hidden">
                  <motion.div
                    className={`h-full rounded-full ${
                      m.score >= 80
                        ? "bg-emerald-500"
                        : m.score >= 40
                        ? "bg-yellow-500"
                        : "bg-red-500"
                    }`}
                    initial={{ width: 0 }}
                    animate={{ width: `${m.score}%` }}
                    transition={{ duration: 0.8, ease: "easeOut" }}
                  />
                </div>

                {m.last_event && (
                  <p className="text-[10px] text-red-400/70 font-mono mt-2 truncate">
                    Latest: {m.last_event}
                  </p>
                )}
                <p className="text-[10px] text-gray-600 mt-1">
                  {m.event_count} event{m.event_count !== 1 ? "s" : ""} detected
                </p>
              </motion.div>
            ))}
          </div>
        </div>
      </div>

      {/* Threat Timeline */}
      <div className="glass-panel p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-semibold flex items-center gap-2">
            <AlertTriangle className="text-red-400" size={16} />
            Threat Timeline
          </h2>
          <span className="text-xs text-gray-600 font-mono">
            {alerts.length} event{alerts.length !== 1 ? "s" : ""}
          </span>
        </div>

        {alerts.length === 0 ? (
          <div className="py-12 text-center">
            <ShieldCheck size={32} className="text-emerald-500/30 mx-auto mb-2" />
            <p className="text-gray-500 text-sm">No threats detected</p>
            <p className="text-gray-600 text-xs mt-1">
              All agent actions are within policy
            </p>
          </div>
        ) : (
          <div className="space-y-2 max-h-[400px] overflow-y-auto">
            {[...alerts].reverse().map((alert, i) => (
              <motion.div
                key={alert.id}
                initial={{ opacity: 0, x: -10 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: i * 0.03 }}
                className={`flex items-start gap-3 p-3 rounded-lg border ${
                  alert.severity === "critical" || alert.severity === "high"
                    ? "bg-red-500/5 border-red-500/15"
                    : "bg-black/30 border-white/5"
                }`}
              >
                <ShieldAlert
                  size={16}
                  className={
                    alert.severity === "critical"
                      ? "text-red-400 shrink-0 mt-0.5"
                      : alert.severity === "high"
                      ? "text-orange-400 shrink-0 mt-0.5"
                      : "text-yellow-400 shrink-0 mt-0.5"
                  }
                />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span
                      className={`badge ${
                        alert.severity === "critical"
                          ? "badge-critical"
                          : alert.severity === "high"
                          ? "badge-warning"
                          : "badge-info"
                      }`}
                    >
                      {alert.severity}
                    </span>
                    <span className="text-xs text-gray-400">
                      {alert.category}
                    </span>
                    {alert.blocked && (
                      <span className="badge badge-warning">BLOCKED</span>
                    )}
                  </div>
                  <p className="text-sm text-white mt-1 font-medium">
                    {alert.details}
                  </p>
                  <div className="flex items-center gap-3 mt-1 text-[10px] text-gray-500">
                    <span className="text-violet-400 font-medium">
                      {alert.agent_id}
                    </span>
                    <span className="font-mono tabular-nums">
                      {new Date(alert.timestamp).toLocaleTimeString("en-US", {
                        hour12: false,
                      })}
                    </span>
                  </div>
                </div>
              </motion.div>
            ))}
          </div>
        )}
      </div>

      {/* Policy Rules Table */}
      <div className="glass-panel p-6">
        <h2 className="text-base font-semibold flex items-center gap-2 mb-4">
          <ShieldCheck className="text-violet-400" size={16} />
          Active Policies
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-white/5 text-gray-500 uppercase tracking-wider">
                <th className="text-left py-2 px-3 font-medium">Rule</th>
                <th className="text-left py-2 px-3 font-medium">Category</th>
                <th className="text-left py-2 px-3 font-medium">Severity</th>
                <th className="text-left py-2 px-3 font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {POLICY_RULES.map((rule, i) => (
                <tr
                  key={i}
                  className="border-b border-white/[0.03] hover:bg-white/[0.02]"
                >
                  <td className="py-2.5 px-3 text-gray-300">{rule.rule}</td>
                  <td className="py-2.5 px-3 text-gray-400">{rule.category}</td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`badge ${
                        rule.severity === "Critical"
                          ? "badge-critical"
                          : rule.severity === "High"
                          ? "badge-warning"
                          : "badge-info"
                      }`}
                    >
                      {rule.severity}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-gray-400 font-mono">
                    {rule.action}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
