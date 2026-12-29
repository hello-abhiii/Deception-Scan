"use client";

import type { Classification } from "@/types/api";
import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";

const STYLES: Record<Classification, { bg: string; text: string; border: string; bar: string; label: string }> = {
  SAFE: {
    bg: "bg-[#f2f6db]",
    text: "text-[#5b6b08]",
    border: "border-[#d8e19d]",
    bar: "bg-[#8ca214]",
    label: "Likely Legitimate",
  },
  SUSPICIOUS: {
    bg: "bg-amber-50",
    text: "text-amber-700",
    border: "border-amber-200",
    bar: "bg-amber-500",
    label: "Suspicious",
  },
  PHISHING: {
    bg: "bg-rose-50",
    text: "text-rose-700",
    border: "border-rose-200",
    bar: "bg-[#2e3b4e]",
    label: "Potential Phishing",
  },
};

export function RiskBadge({ classification, compact = false }: { classification: Classification; compact?: boolean }) {
  const s = STYLES[classification] ?? STYLES.SUSPICIOUS;
  const Icon = classification === "SAFE" ? ShieldCheck : classification === "PHISHING" ? ShieldAlert : AlertTriangle;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium whitespace-nowrap ${s.bg} ${s.text} ${s.border} ${
        compact ? "px-2.5 py-0.5 text-[11px]" : "px-3 py-1 text-xs"
      }`}
    >
      <Icon className={compact ? "h-3 w-3" : "h-3.5 w-3.5"} />
      {s.label}
    </span>
  );
}

export function RiskScoreBar({ score, classification }: { score: number; classification: Classification }) {
  const barColor =
    classification === "SAFE"
      ? "bg-[#8ca214]"
      : classification === "SUSPICIOUS"
      ? "bg-amber-500"
      : "bg-rose-600";
  const textColor =
    classification === "SAFE"
      ? "text-[#5b6b08]"
      : classification === "SUSPICIOUS"
      ? "text-amber-700"
      : "text-rose-700";

  return (
    <div className="w-full">
      <div className="mb-1.5 flex items-center justify-between text-xs text-slate-500">
        <span className="font-medium">Composite Risk Score</span>
        <span className={`font-mono font-semibold ${textColor}`}>{score} / 100</span>
      </div>
      <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
        <div
          className={`h-full rounded-full transition-all duration-500 ${barColor}`}
          style={{ width: `${Math.max(2, Math.min(100, score))}%` }}
        />
      </div>
    </div>
  );
}
