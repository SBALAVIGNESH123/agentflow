"use client";

import { useState, useCallback } from "react";
import { motion } from "framer-motion";
import {
  Bot,
  Cpu,
  DollarSign,
  ShieldCheck,
  ShieldAlert,
  Clock,
  Activity,
} from "lucide-react";
import type { AgentSummary, AgentTrace } from "@/lib/types";
import { computeGrade } from "@/lib/types";
import { useSSE } from "@/lib/use-sse";
import PageHeader from "@/components/header";
import TraceRow from "@/components/trace-row";

export default function AgentsPage() {
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [traces, setTraces] = useState<AgentTrace[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<string | null>(null);
  const [totalTraces, setTotalTraces] = useState(0);

  const handleMessage = useCallback((data: Record<string, unknown>) => {
    const d = data as { agents?: AgentSummary[]; traces?: AgentTrace[]; dashboard?: { total_traces?: number } };
    if (d.agents) setAgents(d.agents);
    if (d.traces) setTraces(d.traces);
    if (d.dashboard?.total_traces !== undefined) setTotalTraces(d.dashboard.total_traces);
  }, []);

  const { connected } = useSSE({ url: "/api/sse", onMessage: handleMessage });

  const selectedTraces = selectedAgent
    ? traces.filter((t) => t.agent_id === selectedAgent)
    : [];

  function getStatusColor(status: string) {
    switch (status) {
      case "active":
        return "text-emerald-400";
      case "idle":
        return "text-yellow-400";
      default:
        return "text-gray-500";
    }
  }

  function getStatusDot(status: string) {
    switch (status) {
      case "active":
        return "bg-emerald-500";
      case "idle":
        return "bg-yellow-500";
      default:
        return "bg-gray-600";
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Agents"
        subtitle="Active AI agent inventory & performance"
        traceCount={totalTraces}
        connected={connected}
      />

      {agents.length === 0 ? (
        <div className="glass-panel p-12 flex flex-col items-center justify-center gap-3">
          <Bot size={40} className="text-gray-700" />
          <p className="text-gray-500 text-sm">No agents detected yet</p>
          <p className="text-gray-600 text-xs font-mono">
            Send traces to /api/ingest to see agents here
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
          {agents.map((agent, i) => {
            const grade = computeGrade(agent.security_score);
            const isSelected = selectedAgent === agent.agent_id;

            return (
              <motion.div
                key={agent.agent_id}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.05 }}
                onClick={() =>
                  setSelectedAgent(isSelected ? null : agent.agent_id)
                }
                className={`glass-panel p-5 cursor-pointer transition-all duration-200 hover:border-white/10 ${
                  isSelected ? "border-violet-500/30 shadow-lg shadow-violet-500/5" : ""
                } ${
                  agent.malicious_count > 0
                    ? "border-red-500/15"
                    : ""
                }`}
              >
                {/* Agent header */}
                <div className="flex items-start justify-between mb-4">
                  <div className="flex items-center gap-3">
                    <div className="p-2 rounded-lg bg-violet-500/10 border border-violet-500/20">
                      <Bot size={18} className="text-violet-400" />
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-white">
                        {agent.agent_name}
                      </h3>
                      <div className="flex items-center gap-2 mt-0.5">
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${getStatusDot(
                            agent.status
                          )}`}
                        />
                        <span
                          className={`text-[10px] font-medium uppercase tracking-wider ${getStatusColor(
                            agent.status
                          )}`}
                        >
                          {agent.status}
                        </span>
                      </div>
                    </div>
                  </div>
                  <span
                    className={`text-xs font-bold px-2.5 py-1 rounded-full border ${grade.bg} ${grade.border} ${grade.color}`}
                  >
                    {grade.letter}
                  </span>
                </div>

                {/* Stats grid */}
                <div className="grid grid-cols-2 gap-3">
                  <div className="flex items-center gap-2">
                    <Activity size={12} className="text-gray-500" />
                    <div>
                      <p className="text-[10px] text-gray-500 uppercase tracking-wider">
                        Traces
                      </p>
                      <p className="text-sm font-bold text-white tabular-nums">
                        {agent.total_traces}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Cpu size={12} className="text-gray-500" />
                    <div>
                      <p className="text-[10px] text-gray-500 uppercase tracking-wider">
                        Tokens
                      </p>
                      <p className="text-sm font-bold text-blue-400 tabular-nums">
                        {agent.total_tokens.toLocaleString()}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <DollarSign size={12} className="text-gray-500" />
                    <div>
                      <p className="text-[10px] text-gray-500 uppercase tracking-wider">
                        Cost
                      </p>
                      <p className="text-sm font-bold text-emerald-400 tabular-nums">
                        ${agent.total_cost.toFixed(4)}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {agent.malicious_count > 0 ? (
                      <ShieldAlert size={12} className="text-red-400" />
                    ) : (
                      <ShieldCheck size={12} className="text-gray-500" />
                    )}
                    <div>
                      <p className="text-[10px] text-gray-500 uppercase tracking-wider">
                        Anomalies
                      </p>
                      <p
                        className={`text-sm font-bold tabular-nums ${
                          agent.malicious_count > 0
                            ? "text-red-400"
                            : "text-emerald-400"
                        }`}
                      >
                        {agent.malicious_count}
                      </p>
                    </div>
                  </div>
                </div>

                {/* Model + last active */}
                <div className="mt-3 pt-3 border-t border-white/5 flex items-center justify-between text-[10px] text-gray-500">
                  <span className="font-mono">{agent.model}</span>
                  <span className="flex items-center gap-1">
                    <Clock size={10} />
                    {new Date(agent.last_active).toLocaleTimeString("en-US", {
                      hour12: false,
                      hour: "2-digit",
                      minute: "2-digit",
                      second: "2-digit",
                    })}
                  </span>
                </div>
              </motion.div>
            );
          })}
        </div>
      )}

      {/* Selected agent trace history */}
      {selectedAgent && selectedTraces.length > 0 && (
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          className="glass-panel p-6"
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-semibold text-white">
              Trace History —{" "}
              <span className="text-violet-400">{selectedAgent}</span>
            </h2>
            <button
              onClick={() => setSelectedAgent(null)}
              className="text-xs text-gray-500 hover:text-white transition-colors"
            >
              Close ✕
            </button>
          </div>
          <div className="bg-black/60 rounded-lg border border-white/5 p-4 font-mono text-xs overflow-y-auto max-h-[400px] space-y-0.5">
            {[...selectedTraces].reverse().map((t, i) => (
              <TraceRow key={`${t.id}-${i}`} trace={t} />
            ))}
          </div>
        </motion.div>
      )}
    </div>
  );
}
