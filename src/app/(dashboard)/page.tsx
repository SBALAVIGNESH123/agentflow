"use client";

import { useState, useRef, useCallback } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Activity,
  ShieldCheck,
  ShieldAlert,
  Terminal,
  Zap,
  TrendingUp,
  Bot,
  DollarSign,
  Cpu,
  Clock,
  ShieldOff,
  WifiOff,
  RefreshCw,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import type {
  AgentTrace,
  DashboardStats,
  SecurityMetric,
  TimeSeriesPoint,
  SecurityAlert,
} from "@/lib/types";
import { computeGrade } from "@/lib/types";
import { useSSE } from "@/lib/use-sse";
import KpiCard from "@/components/kpi-card";
import PageHeader from "@/components/header";
import TraceRow from "@/components/trace-row";
import SecurityGauge from "@/components/security-gauge";
import { showToast } from "@/components/toast";

// Custom Recharts Tooltip
function ChartTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ color: string; name: string; value: number }>; label?: string }) {
  if (!active || !payload) return null;
  return (
    <div className="glass-panel px-3 py-2 text-xs">
      <p className="text-gray-400 mb-1">{label}</p>
      {payload.map((p, i: number) => (
        <p key={i} style={{ color: p.color }} className="font-medium">
          {p.name}: {p.value}
        </p>
      ))}
    </div>
  );
}

const DEFAULT_STATS: DashboardStats = {
  active_agents: 0,
  total_cost: 0,
  total_tokens: 0,
  anomaly_count: 0,
  blocked_count: 0,
  total_traces: 0,
  avg_latency_ms: 0,
  security_score: 100,
};

export default function OverviewPage() {
  const [traces, setTraces] = useState<AgentTrace[]>([]);
  const [stats, setStats] = useState<DashboardStats>(DEFAULT_STATS);
  const [securityMetrics, setSecurityMetrics] = useState<SecurityMetric[]>([]);
  const [timeSeries, setTimeSeries] = useState<TimeSeriesPoint[]>([]);
  const [alertVisible, setAlertVisible] = useState(false);
  const [alertMessage, setAlertMessage] = useState("");
  const lastTraceCountRef = useRef(0);

  const handleMessage = useCallback((data: Record<string, unknown>) => {
    const d = data as {
      traces?: AgentTrace[];
      dashboard?: DashboardStats;
      security_metrics?: SecurityMetric[];
      time_series?: TimeSeriesPoint[];
      alerts?: SecurityAlert[];
    };

    if (d.traces) setTraces(d.traces);
    if (d.dashboard) setStats(d.dashboard);
    if (d.security_metrics) setSecurityMetrics(d.security_metrics);
    if (d.time_series) setTimeSeries(d.time_series);

    // Check for new malicious traces to trigger alert
    const newAlerts = d.alerts || [];
    const traceCount = d.traces?.length || 0;
    if (newAlerts.length > 0 && traceCount > lastTraceCountRef.current) {
      const latestAlert = newAlerts[newAlerts.length - 1];
      setAlertMessage(`🚨 ${latestAlert.agent_id}: ${latestAlert.details}`);
      setAlertVisible(true);
      setTimeout(() => setAlertVisible(false), 5000);
    }
    lastTraceCountRef.current = traceCount;
  }, []);

  const { connected, error, reconnect } = useSSE({
    url: "/api/sse",
    onMessage: handleMessage,
  });

  const grade = computeGrade(stats.security_score);

  return (
    <div className="space-y-6">
      {/* Critical Alert Banner */}
      <AnimatePresence>
        {alertVisible && (
          <motion.div
            initial={{ opacity: 0, y: -20, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -20, scale: 0.95 }}
            className="fixed top-4 left-1/2 -translate-x-1/2 z-50 bg-red-500/90 backdrop-blur-xl text-white px-6 py-3 rounded-xl shadow-2xl shadow-red-500/20 border border-red-400/30 flex items-center gap-3 max-w-[600px]"
          >
            <ShieldAlert size={20} className="shrink-0" />
            <span className="text-sm font-medium truncate">
              {alertMessage}
            </span>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Connection Error Banner */}
      {!connected && error && (
        <div className="glass-panel p-4 flex items-center gap-3 border-yellow-500/20 bg-yellow-500/5">
          <WifiOff size={16} className="text-yellow-400 shrink-0" />
          <span className="text-xs text-yellow-300 flex-1">{error}</span>
          <button
            onClick={reconnect}
            className="flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium bg-yellow-500/10 border border-yellow-500/20 text-yellow-400 hover:bg-yellow-500/20 transition-colors"
          >
            <RefreshCw size={12} />
            Reconnect
          </button>
        </div>
      )}

      <PageHeader
        title="Overview"
        subtitle="Real-time AI agent monitoring & threat detection"
        traceCount={stats.total_traces}
        connected={connected}
      />

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <KpiCard
          label="Active Agents"
          value={stats.active_agents || "—"}
          icon={Bot}
          color="text-violet-400"
          iconBg="bg-violet-500/10"
          delay={0}
        />
        <KpiCard
          label="Total Cost"
          value={`$${stats.total_cost.toFixed(4)}`}
          icon={DollarSign}
          color="text-emerald-400"
          iconBg="bg-emerald-500/10"
          delay={1}
        />
        <KpiCard
          label="Tokens"
          value={stats.total_tokens.toLocaleString()}
          icon={Cpu}
          color="text-blue-400"
          iconBg="bg-blue-500/10"
          delay={2}
        />
        <KpiCard
          label="Anomalies"
          value={stats.anomaly_count}
          icon={stats.anomaly_count > 0 ? ShieldAlert : ShieldCheck}
          color={stats.anomaly_count > 0 ? "text-red-400" : "text-emerald-400"}
          iconBg={
            stats.anomaly_count > 0 ? "bg-red-500/10" : "bg-emerald-500/10"
          }
          delay={3}
        />
        <KpiCard
          label="Blocked"
          value={stats.blocked_count}
          icon={ShieldOff}
          color="text-orange-400"
          iconBg="bg-orange-500/10"
          delay={4}
        />
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Token Velocity Chart */}
        <div
          className="col-span-1 lg:col-span-2 glass-panel p-6 flex flex-col"
          style={{ minHeight: 380 }}
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-semibold flex items-center gap-2">
              <Activity className="text-violet-400" size={16} />
              Token Velocity
            </h2>
            <div className="flex items-center gap-2">
              <span className="relative flex h-2 w-2">
                <span className={`animate-ping absolute inline-flex h-full w-full rounded-full ${connected ? 'bg-violet-400' : 'bg-gray-500'} opacity-50`} />
                <span className={`relative inline-flex rounded-full h-2 w-2 ${connected ? 'bg-violet-500' : 'bg-gray-600'}`} />
              </span>
              <span className="text-xs text-gray-500 font-mono">{connected ? 'LIVE' : 'OFFLINE'}</span>
            </div>
          </div>
          <div className="flex-1">
            {timeSeries.length === 0 ? (
              <div className="h-full rounded-lg border border-dashed border-white/10 bg-black/30 flex flex-col items-center justify-center gap-2">
                <TrendingUp size={28} className="text-gray-700" />
                <span className="text-gray-600 font-mono text-xs">
                  Waiting for agent traces…
                </span>
              </div>
            ) : (
              <ResponsiveContainer width="100%" height={280}>
                <AreaChart data={timeSeries}>
                  <defs>
                    <linearGradient
                      id="tokenGrad"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >
                      <stop
                        offset="5%"
                        stopColor="#8b5cf6"
                        stopOpacity={0.3}
                      />
                      <stop
                        offset="95%"
                        stopColor="#8b5cf6"
                        stopOpacity={0}
                      />
                    </linearGradient>
                  </defs>
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="rgba(255,255,255,0.03)"
                  />
                  <XAxis
                    dataKey="time"
                    stroke="#555"
                    tick={{ fontSize: 10 }}
                  />
                  <YAxis stroke="#555" tick={{ fontSize: 10 }} />
                  <Tooltip content={<ChartTooltip />} />
                  <Area
                    type="monotone"
                    dataKey="tokens"
                    stroke="#8b5cf6"
                    fill="url(#tokenGrad)"
                    strokeWidth={2}
                    name="Tokens"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Security Scorecard */}
        <motion.div
          className={`col-span-1 glass-panel p-6 flex flex-col transition-all duration-500 ${
            stats.anomaly_count > 0
              ? "border-red-500/30 shadow-lg shadow-red-500/5"
              : ""
          }`}
          style={{ minHeight: 380 }}
          animate={
            stats.anomaly_count > 0
              ? {
                  borderColor: [
                    "rgba(239,68,68,0.3)",
                    "rgba(239,68,68,0.1)",
                    "rgba(239,68,68,0.3)",
                  ],
                }
              : {}
          }
          transition={{
            repeat: stats.anomaly_count > 0 ? Infinity : 0,
            duration: 2,
          }}
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-semibold flex items-center gap-2">
              <ShieldCheck
                className={
                  stats.anomaly_count > 0
                    ? "text-red-400"
                    : "text-emerald-400"
                }
                size={16}
              />
              Security
            </h2>
            <motion.span
              key={grade.letter}
              initial={{ scale: 1.5, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              className={`text-sm font-bold px-3 py-1 rounded-full border ${grade.bg} ${grade.border} ${grade.color}`}
            >
              Grade {grade.letter}
            </motion.span>
          </div>

          {/* Gauge */}
          <div className="flex justify-center mb-4">
            <SecurityGauge score={stats.security_score} size={140} showLabel={false} />
          </div>

          {/* Category breakdown */}
          <div className="flex-1 space-y-2 overflow-y-auto">
            {securityMetrics.map((m, i) => (
              <motion.div
                key={i}
                className={`p-3 rounded-lg border flex flex-col gap-1.5 ${
                  m.status === "critical"
                    ? "bg-red-500/5 border-red-500/20"
                    : "bg-black/30 border-white/5"
                }`}
                animate={
                  m.status === "critical"
                    ? {
                        backgroundColor: [
                          "rgba(239,68,68,0.05)",
                          "rgba(239,68,68,0.12)",
                          "rgba(239,68,68,0.05)",
                        ],
                      }
                    : {}
                }
                transition={{
                  repeat: m.status === "critical" ? Infinity : 0,
                  duration: 1.5,
                }}
              >
                <div className="flex justify-between items-center text-xs">
                  <span className="text-gray-300">{m.category}</span>
                  <span
                    className={
                      m.status === "critical"
                        ? "text-red-400 font-bold"
                        : m.status === "warning"
                        ? "text-yellow-400"
                        : "text-emerald-400"
                    }
                  >
                    {m.status === "critical"
                      ? "⚠ CRITICAL"
                      : m.status === "warning"
                      ? "Warning"
                      : "Safe"}
                  </span>
                </div>
                <div className="w-full h-1 bg-white/5 rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-700 ${
                      m.score >= 80
                        ? "bg-emerald-500"
                        : m.score >= 40
                        ? "bg-yellow-500"
                        : "bg-red-500"
                    }`}
                    style={{ width: `${m.score}%` }}
                  />
                </div>
                {m.last_event && (
                  <span className="text-[10px] text-red-400/70 font-mono truncate">
                    → {m.last_event}
                  </span>
                )}
              </motion.div>
            ))}
          </div>
        </motion.div>
      </div>

      {/* Trace Log */}
      <div className="glass-panel p-6 flex flex-col" style={{ minHeight: 350 }}>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-semibold flex items-center gap-2">
            <Terminal className="text-gray-400" size={16} />
            Agent Execution Traces
          </h2>
          <span className="text-xs text-gray-600 font-mono">
            {traces.length} events
          </span>
        </div>
        <div className="flex-1 bg-black/60 rounded-lg border border-white/5 p-4 font-mono text-xs overflow-y-auto max-h-[300px] space-y-0.5">
          {traces.length === 0 ? (
            <div className="text-gray-600 flex items-center gap-2">
              <Clock size={12} />
              Waiting for OpenTelemetry traces…
            </div>
          ) : (
            [...traces]
              .reverse()
              .slice(0, 100)
              .map((t, i) => <TraceRow key={`${t.id}-${i}`} trace={t} />)
          )}
        </div>
      </div>

      {/* Footer */}
      <footer className="text-center text-gray-700 text-xs py-4 border-t border-white/5">
        AgentFlow — AI Agent Security & Observability Platform — Powered by
        Timeplus Proton
      </footer>
    </div>
  );
}
