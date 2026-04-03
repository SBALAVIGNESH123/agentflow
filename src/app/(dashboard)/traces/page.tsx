"use client";

import { useState, useEffect, useCallback } from "react";
import { motion } from "framer-motion";
import {
  List, Search, Filter, CheckCircle, AlertTriangle,
  XCircle, Clock,
} from "lucide-react";
import type { AgentTrace } from "@/lib/types";
import PageHeader from "@/components/header";

function formatTimestamp(ts: string) {
  return new Date(ts).toLocaleString("en-US", {
    hour12: false, month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

function getStatusIcon(status: string) {
  switch (status) {
    case "success": return <CheckCircle size={14} className="text-emerald-400" />;
    case "warning": return <AlertTriangle size={14} className="text-yellow-400" />;
    case "failed": return <XCircle size={14} className="text-red-400" />;
    default: return <Clock size={14} className="text-gray-400" />;
  }
}

export default function TracesPage() {
  const [traces, setTraces] = useState<AgentTrace[]>([]);
  const [totalTraces, setTotalTraces] = useState(0);
  const [searchQuery, setSearchQuery] = useState("");
  const [filterAgent, setFilterAgent] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [filterMalicious, setFilterMalicious] = useState("all");
  const [expandedRow, setExpandedRow] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    try {
      const res = await fetch("/api/stats");
      if (!res.ok) return;
      const data = await res.json();
      setTraces(data.traces || []);
      setTotalTraces(data.dashboard?.total_traces || 0);
    } catch { /* Server not ready */ }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 1000);
    return () => clearInterval(interval);
  }, [fetchData]);

  const agentIds = Array.from(new Set(traces.map((t) => t.agent_id)));

  const filtered = traces.filter((t) => {
    if (filterAgent !== "all" && t.agent_id !== filterAgent) return false;
    if (filterStatus !== "all" && t.status !== filterStatus) return false;
    if (filterMalicious === "malicious" && !t.is_malicious) return false;
    if (filterMalicious === "safe" && t.is_malicious) return false;
    if (searchQuery &&
      !t.details.toLowerCase().includes(searchQuery.toLowerCase()) &&
      !t.agent_id.toLowerCase().includes(searchQuery.toLowerCase()) &&
      !t.action.toLowerCase().includes(searchQuery.toLowerCase())
    ) return false;
    return true;
  });

  const sorted = [...filtered].reverse();

  return (
    <div className="space-y-6">
      <PageHeader title="Traces" subtitle="Full trace explorer with filtering & search" traceCount={totalTraces} />

      {/* Filter bar */}
      <div className="glass-panel p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[200px]">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
            <input type="text" placeholder="Search traces…" value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-black/40 border border-white/5 rounded-lg pl-9 pr-3 py-2 text-xs text-white placeholder-gray-600 focus:outline-none focus:border-violet-500/30 transition-colors"
            />
          </div>
          <select value={filterAgent} onChange={(e) => setFilterAgent(e.target.value)}
            className="bg-black/40 border border-white/5 rounded-lg px-3 py-2 text-xs text-gray-300 focus:outline-none focus:border-violet-500/30 cursor-pointer">
            <option value="all">All Agents</option>
            {agentIds.map((id) => <option key={id} value={id}>{id}</option>)}
          </select>
          <select value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)}
            className="bg-black/40 border border-white/5 rounded-lg px-3 py-2 text-xs text-gray-300 focus:outline-none focus:border-violet-500/30 cursor-pointer">
            <option value="all">All Status</option>
            <option value="success">Success</option>
            <option value="warning">Warning</option>
            <option value="failed">Failed</option>
          </select>
          <select value={filterMalicious} onChange={(e) => setFilterMalicious(e.target.value)}
            className="bg-black/40 border border-white/5 rounded-lg px-3 py-2 text-xs text-gray-300 focus:outline-none focus:border-violet-500/30 cursor-pointer">
            <option value="all">All Traces</option>
            <option value="malicious">Malicious Only</option>
            <option value="safe">Safe Only</option>
          </select>
          <div className="flex items-center gap-1.5 text-[10px] text-gray-500">
            <Filter size={12} />
            {sorted.length} of {traces.length} traces
          </div>
        </div>
      </div>

      {/* Trace table */}
      <div className="glass-panel overflow-hidden">
        <div className="grid grid-cols-[40px_140px_120px_100px_80px_1fr_70px] gap-2 px-4 py-2.5 border-b border-white/5 text-[10px] text-gray-500 uppercase tracking-wider font-medium">
          <span /><span>Timestamp</span><span>Agent</span><span>Action</span>
          <span>Status</span><span>Details</span><span className="text-right">Tokens</span>
        </div>

        <div className="max-h-[600px] overflow-y-auto">
          {sorted.length === 0 ? (
            <div className="py-16 text-center">
              <List size={32} className="text-gray-700 mx-auto mb-2" />
              <p className="text-gray-500 text-sm">No traces found</p>
            </div>
          ) : (
            sorted.map((t) => (
              <div key={t.id}>
                <div onClick={() => setExpandedRow(expandedRow === t.id ? null : t.id)}
                  className={`grid grid-cols-[40px_140px_120px_100px_80px_1fr_70px] gap-2 px-4 py-2.5 text-xs cursor-pointer transition-colors ${
                    t.is_malicious ? "bg-red-500/[0.04] border-l-2 border-l-red-500/40 hover:bg-red-500/[0.07]" : "hover:bg-white/[0.02]"
                  } ${expandedRow === t.id ? "bg-white/[0.03]" : ""} border-b border-white/[0.02]`}>
                  <div className="flex items-center">{getStatusIcon(t.status)}</div>
                  <span className="text-gray-400 font-mono tabular-nums truncate">{formatTimestamp(t.timestamp)}</span>
                  <span className="text-violet-400 font-medium truncate">{t.agent_id}</span>
                  <span className="text-gray-300 truncate">{t.action}</span>
                  <span>
                    <span className={`badge ${
                      t.status === "success" ? "badge-safe" : t.status === "warning" ? "badge-warning" :
                      t.status === "failed" ? "badge-critical" : "badge-info"
                    }`}>{t.status}</span>
                  </span>
                  <span className="text-gray-500 truncate">{t.details}</span>
                  <span className="text-gray-600 font-mono tabular-nums text-right">{t.token_usage}</span>
                </div>

                {expandedRow === t.id && (
                  <motion.div initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: "auto" }}
                    className="bg-black/40 border-b border-white/[0.03] px-4 py-3">
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Trace ID</span>
                        <span className="text-gray-300 font-mono">{t.id}</span>
                      </div>
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Session</span>
                        <span className="text-gray-300 font-mono">{t.session_id}</span>
                      </div>
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Model</span>
                        <span className="text-gray-300">{t.model}</span>
                      </div>
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Latency</span>
                        <span className="text-gray-300 tabular-nums">{t.latency_ms}ms</span>
                      </div>
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Cost</span>
                        <span className="text-emerald-400 tabular-nums">${t.cost.toFixed(6)}</span>
                      </div>
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Malicious</span>
                        <span className={t.is_malicious ? "text-red-400 font-bold" : "text-emerald-400"}>
                          {t.is_malicious ? "YES" : "No"}
                        </span>
                      </div>
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Ingested At</span>
                        <span className="text-gray-300 font-mono tabular-nums">{formatTimestamp(t.ingested_at)}</span>
                      </div>
                      <div>
                        <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-0.5">Tags</span>
                        <span className="text-gray-300">{t.tags?.length > 0 ? t.tags.join(", ") : "—"}</span>
                      </div>
                    </div>
                    <div className="mt-3 pt-3 border-t border-white/5">
                      <span className="text-gray-500 block text-[10px] uppercase tracking-wider mb-1">Full Details</span>
                      <p className="text-gray-300 font-mono text-xs bg-black/40 rounded p-2 border border-white/5">{t.details}</p>
                    </div>
                  </motion.div>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
