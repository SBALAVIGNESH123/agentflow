"use client";

import { motion } from "framer-motion";
import { computeGrade } from "@/lib/types";

interface SecurityGaugeProps {
  score: number;
  size?: number;
  strokeWidth?: number;
  showLabel?: boolean;
}

export default function SecurityGauge({
  score,
  size = 180,
  strokeWidth = 10,
  showLabel = true,
}: SecurityGaugeProps) {
  const grade = computeGrade(score);
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  const center = size / 2;

  // Color for the arc
  const arcColor =
    score >= 80
      ? "#34d399"
      : score >= 60
      ? "#fbbf24"
      : score >= 40
      ? "#f97316"
      : "#ef4444";

  return (
    <div className="flex flex-col items-center gap-3">
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          {/* Background track */}
          <circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke="rgba(255,255,255,0.04)"
            strokeWidth={strokeWidth}
          />
          {/* Score arc */}
          <motion.circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke={arcColor}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference }}
            animate={{ strokeDashoffset: offset }}
            transition={{ duration: 1.2, ease: "easeInOut" }}
            style={{ filter: `drop-shadow(0 0 6px ${arcColor}40)` }}
          />
        </svg>
        {/* Center content */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <motion.span
            key={grade.letter}
            initial={{ scale: 1.5, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className={`text-4xl font-black ${grade.color}`}
          >
            {grade.letter}
          </motion.span>
          <span className="text-xs text-gray-500 font-mono tabular-nums mt-0.5">
            {score}/100
          </span>
        </div>
      </div>
      {showLabel && (
        <span className="text-xs text-gray-500 font-medium uppercase tracking-wider">
          Security Score
        </span>
      )}
    </div>
  );
}
