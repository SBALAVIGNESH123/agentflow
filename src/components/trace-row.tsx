"use client";

import { CheckCircle, AlertTriangle, XCircle, Clock } from "lucide-react";
import { AgentTrace } from "@/lib/types";

function getStatusIcon(status: string) {
  switch (status) {
    case "success":
      return <CheckCircle size={14} className="text-emerald-400 shrink-0" />;
    case "warning":
      return <AlertTriangle size={14} className="text-yellow-400 shrink-0" />;
    case "failed":
      return <XCircle size={14} className="text-red-400 shrink-0" />;
    default:
      return <Clock size={14} className="text-gray-400 shrink-0" />;
  }
}

function formatTime(ts: string) {
  return new Date(ts).toLocaleTimeString("en-US", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

interface TraceRowProps {
  trace: AgentTrace;
  compact?: boolean;
}

export default function TraceRow({ trace, compact = false }: TraceRowProps) {
  return (
    <div
      className={`trace-table-row flex items-start gap-2 py-1.5 px-2 rounded ${
        trace.is_malicious ? "malicious" : ""
      } ${compact ? "text-[11px]" : "text-xs"}`}
    >
      {getStatusIcon(trace.status)}
      <span className="text-gray-600 shrink-0 font-mono tabular-nums">
        {formatTime(trace.timestamp)}
      </span>
      <span className="text-violet-400 shrink-0 font-medium">
        [{trace.agent_id}]
      </span>
      <span
        className={`font-medium ${
          trace.status === "failed"
            ? "text-red-400"
            : trace.status === "warning"
            ? "text-yellow-400"
            : "text-gray-300"
        }`}
      >
        {trace.action}
      </span>
      <span className="text-gray-500 truncate min-w-0">{trace.details}</span>
      <span className="text-gray-700 ml-auto shrink-0 tabular-nums">
        {trace.token_usage} tok
      </span>
    </div>
  );
}
