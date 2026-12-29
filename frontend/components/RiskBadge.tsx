"use client";

import type { Classification } from "@/types/api";
import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";

const STYLES: Record<Classification, { bg: string; text: string; border: string; bar: string; label: string }> = {
  SAFE: {
    bg: "bg-emerald-500/15",
    text: "text-emerald-300",
    border: "border-emerald-500/35",
    bar: "bg-emerald-400",
    label: "Likely Legitimate",
  },
  SUSPICIOUS: {
    bg: "bg-amber-500/15",
    text: "text-amber-300",
    border: "border-amber-500/35",
    bar: "bg-amber-400",
    label: "Suspicious",
  },
  PHISHING: {
    bg: "bg-rose-500/15",
    text: "text-rose-300",
    border: "border-rose-500/35",
    bar: "bg-rose-500",
    label: "Potential Phishing",
  },
};

export function RiskBadge({ classification, compact = false }: { classification: Classification; compact?: boolean }) {
  const s = STYLES[classification] ?? STYLES.SUSPICIOUS;
  const Icon = classification === "SAFE" ? ShieldCheck : classification === "PHISHING" ? ShieldAlert : AlertTriangle;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium ${s.bg} ${s.text} ${s.border} ${
        compact ? "px-2.5 py-0.5 text-xs" : "px-3.5 py-1 text-sm"
      }`}
    >
      <Icon className={compact ? "h-3.5 w-3.5" : "h-4 w-4"} />
      {s.label}
    </span>
  );
}

export function RiskScoreBar({ score, classification }: { score: number; classification: Classification }) {
  const s = STYLES[classification] ?? STYLES.SUSPICIOUS;
  return (
    <div className="w-full">
      <div className="mb-1 flex items-center justify-between text-xs text-slate-400">
        <span>Risk Score</span>
        <span className={`font-mono font-semibold ${s.text}`}>{score} / 100</span>
      </div>
      <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
        <div
          className={`h-full rounded-full transition-all duration-500 ${s.bar}`}
          style={{ width: `${Math.max(2, Math.min(100, score))}%` }}
        />
      </div>
    </div>
  );
}
