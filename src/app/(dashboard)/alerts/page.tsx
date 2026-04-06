"use client";

import { useState, useCallback } from "react";
import { useSession } from "next-auth/react";
import { motion } from "framer-motion";
import { Bell, ShieldAlert, ShieldCheck, XCircle, CheckCircle2 } from "lucide-react";
import type { SecurityAlert, DashboardStats } from "@/lib/types";
import { useSSE } from "@/lib/use-sse";
import PageHeader from "@/components/header";
import KpiCard from "@/components/kpi-card";
import { showToast } from "@/components/toast";

export default function AlertsPage() {
  const { data: session } = useSession();
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [stats, setStats] = useState<DashboardStats>({
    active_agents: 0, total_cost: 0, total_tokens: 0,
    anomaly_count: 0, blocked_count: 0, total_traces: 0,
    avg_latency_ms: 0, security_score: 100,
  });
  const [filterSeverity, setFilterSeverity] = useState("all");
  const [acknowledging, setAcknowledging] = useState<string | null>(null);

  const handleMessage = useCallback((data: Record<string, unknown>) => {
    const d = data as { alerts?: SecurityAlert[]; dashboard?: DashboardStats };
    if (d.alerts) setAlerts(d.alerts);
    if (d.dashboard) setStats(d.dashboard);
  }, []);

  const { connected } = useSSE({ url: "/api/sse", onMessage: handleMessage });

  const canAcknowledge = session?.user?.role === "admin" || session?.user?.role === "operator";

  async function handleAcknowledge(alertId: string) {
    setAcknowledging(alertId);
    try {
      const res = await fetch("/api/alerts/acknowledge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alert_id: alertId }),
      });
      if (res.ok) {
        setAlerts((prev) => prev.map((a) => a.id === alertId ? { ...a, resolved: true } : a));
        showToast("Alert acknowledged", "success");
      } else {
        showToast("Failed to acknowledge alert", "error");
      }
    } catch {
      showToast("Network error", "error");
    }
    setAcknowledging(null);
  }

  const filtered = filterSeverity === "all"
    ? alerts : alerts.filter((a) => a.severity === filterSeverity);
  const sorted = [...filtered].reverse();
  const alertStats = {
    total: alerts.length,
    critical: alerts.filter((a) => a.severity === "critical" || a.severity === "high").length,
    blocked: alerts.filter((a) => a.blocked).length,
    resolved: alerts.filter((a) => a.resolved).length,
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Alerts" subtitle="Security alert timeline & response tracking" traceCount={stats.total_traces} connected={connected} />

      {/* Alert KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard label="Total Alerts" value={alertStats.total} icon={Bell} color="text-violet-400" iconBg="bg-violet-500/10" delay={0} />
        <KpiCard label="Critical" value={alertStats.critical} icon={ShieldAlert} color="text-red-400" iconBg="bg-red-500/10" delay={1} />
        <KpiCard label="Blocked" value={alertStats.blocked} icon={XCircle} color="text-orange-400" iconBg="bg-orange-500/10" delay={2} />
        <KpiCard label="Resolved" value={alertStats.resolved} icon={CheckCircle2} color="text-emerald-400" iconBg="bg-emerald-500/10" delay={3} />
      </div>

      {/* Filter */}
      <div className="glass-panel p-4 flex items-center gap-3">
        <span className="text-xs text-gray-500">Filter:</span>
        {["all", "critical", "high", "medium", "low"].map((s) => (
          <button key={s} onClick={() => setFilterSeverity(s)}
            className={`text-xs px-3 py-1.5 rounded-lg border transition-colors ${
              filterSeverity === s ? "bg-violet-500/10 border-violet-500/20 text-violet-400" : "border-white/5 text-gray-500 hover:text-white"
            }`}
          >{s === "all" ? "All" : s.charAt(0).toUpperCase() + s.slice(1)}</button>
        ))}
        <span className="text-[10px] text-gray-600 ml-auto">{sorted.length} alerts</span>
      </div>

      {/* Alert timeline */}
      <div className="glass-panel p-6">
        {sorted.length === 0 ? (
          <div className="py-16 text-center">
            <ShieldCheck size={40} className="text-emerald-500/20 mx-auto mb-3" />
            <p className="text-gray-500 text-sm">No alerts to display</p>
            <p className="text-gray-600 text-xs mt-1">All agents operating within policy</p>
          </div>
        ) : (
          <div className="space-y-3 max-h-[600px] overflow-y-auto">
            {sorted.map((alert, i) => (
              <motion.div key={alert.id} initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: i * 0.02 }}
                className={`flex items-start gap-4 p-4 rounded-lg border ${
                  alert.resolved ? "bg-emerald-500/[0.02] border-emerald-500/10 opacity-60" :
                  alert.severity === "critical" ? "bg-red-500/[0.06] border-red-500/20" :
                  alert.severity === "high" ? "bg-orange-500/[0.04] border-orange-500/15" :
                  "bg-black/30 border-white/5"
                }`}
              >
                {/* Timeline dot */}
                <div className="flex flex-col items-center gap-1 pt-1">
                  <div className={`w-3 h-3 rounded-full ${
                    alert.resolved ? "bg-emerald-500" :
                    alert.severity === "critical" ? "bg-red-500 animate-pulse" :
                    alert.severity === "high" ? "bg-orange-500" :
                    alert.severity === "medium" ? "bg-yellow-500" : "bg-gray-500"
                  }`} />
                  <div className="w-px h-full bg-white/5" />
                </div>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`badge ${
                      alert.severity === "critical" ? "badge-critical" :
                      alert.severity === "high" ? "badge-warning" : "badge-info"
                    }`}>{alert.severity}</span>
                    <span className="text-xs text-gray-400">{alert.category}</span>
                    {alert.blocked && <span className="badge badge-warning">BLOCKED</span>}
                    {alert.resolved && <span className="badge badge-safe">RESOLVED</span>}
                  </div>
                  <p className="text-sm text-white mt-1.5 font-medium">{alert.details}</p>
                  <p className="text-xs text-gray-500 mt-1">
                    Agent: <span className="text-violet-400">{alert.agent_id}</span>
                    <span className="mx-2">·</span>
                    Action: <span className="text-gray-300">{alert.action}</span>
                    <span className="mx-2">·</span>
                    <span className="font-mono tabular-nums">
                      {new Date(alert.timestamp).toLocaleTimeString("en-US", { hour12: false })}
                    </span>
                  </p>
                </div>

                {/* Acknowledge button — operator+ only */}
                {canAcknowledge && !alert.resolved && (
                  <button
                    onClick={() => handleAcknowledge(alert.id)}
                    disabled={acknowledging === alert.id}
                    className="shrink-0 flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[10px] font-medium border border-emerald-500/20 text-emerald-400 bg-emerald-500/5 hover:bg-emerald-500/10 transition-colors disabled:opacity-50"
                  >
                    {acknowledging === alert.id ? (
                      <div className="w-3 h-3 border border-emerald-400/30 border-t-emerald-400 rounded-full animate-spin" />
                    ) : (
                      <CheckCircle2 size={12} />
                    )}
                    Acknowledge
                  </button>
                )}
              </motion.div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
