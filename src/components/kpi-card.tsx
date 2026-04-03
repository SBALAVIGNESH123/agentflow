"use client";

import { LucideIcon } from "lucide-react";
import { motion } from "framer-motion";

interface KpiCardProps {
  label: string;
  value: string | number;
  icon: LucideIcon;
  color: string;
  iconBg: string;
  trend?: { value: string; positive: boolean };
  delay?: number;
}

export default function KpiCard({
  label,
  value,
  icon: Icon,
  color,
  iconBg,
  trend,
  delay = 0,
}: KpiCardProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: delay * 0.05, duration: 0.3 }}
      className="glass-panel p-5 flex items-start justify-between"
    >
      <div className="min-w-0">
        <span className="text-gray-500 text-xs font-medium uppercase tracking-wider">
          {label}
        </span>
        <div className={`text-3xl font-bold mt-1 ${color} tabular-nums`}>
          {value}
        </div>
        {trend && (
          <div
            className={`text-[10px] mt-1 font-medium ${
              trend.positive ? "text-emerald-400" : "text-red-400"
            }`}
          >
            {trend.positive ? "↑" : "↓"} {trend.value}
          </div>
        )}
      </div>
      <div className={`p-2 rounded-lg ${iconBg} shrink-0`}>
        <Icon size={18} className={color} />
      </div>
    </motion.div>
  );
}
