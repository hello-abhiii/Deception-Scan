"use client";

import type { ScanResult } from "@/types/api";
import { RiskBadge, RiskScoreBar } from "@/components/RiskBadge";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Cpu,
  Globe,
  Info,
  Lock,
  ShieldAlert,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const TI_STYLE: Record<string, string> = {
  match: "bg-rose-500/15 text-rose-300 border-rose-500/35",
  clean: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
  unavailable: "bg-slate-700/40 text-slate-300 border-slate-600/50",
  error: "bg-amber-500/15 text-amber-300 border-amber-500/35",
};

export function ScanResultView({ result }: { result: ScanResult }) {
  const topContribs = result.features
    .slice(0, 10)
    .map((f) => ({
      name: f.name.replace(/_/g, " "),
      rawName: f.name,
      contribution: Number((f.contribution ?? 0).toFixed(4)),
      value: f.value,
    }))
    .reverse();

  return (
    <div className="space-y-6">
      {/* Primary Verdict Card */}
      <div className="glass-panel rounded-2xl p-6 shadow-xl">
        <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge classification={result.classification} />
              <span className="rounded-full border border-slate-700 bg-slate-800/80 px-3 py-1 font-mono text-xs text-slate-300">
                Scan #{result.id}
              </span>
              <span className="inline-flex items-center gap-1 text-xs text-slate-400">
                <Clock className="h-3.5 w-3.5" />
                {new Date(result.created_at).toLocaleString()}
              </span>
            </div>

            <div className="break-all font-mono text-base font-semibold text-white">
              {result.submitted_url}
            </div>
            {result.normalized_url !== result.submitted_url && (
              <p className="break-all text-xs text-slate-400">
                Normalized: <span className="font-mono text-slate-300">{result.normalized_url}</span>
              </p>
            )}
            <p className="text-sm text-slate-300">{result.explanation_summary}</p>
          </div>

          {/* Risk vs Confidence clearly separated */}
          <div className="grid grid-cols-2 gap-3 sm:min-w-[260px]">
            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-center">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Risk Score</p>
              <p className="mt-1 font-mono text-3xl font-bold text-white">{result.risk_score}</p>
              <p className="text-[11px] text-slate-500">0–100 scale</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-center">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Model Confidence</p>
              <p className="mt-1 font-mono text-3xl font-bold text-cyan-300">
                {(result.model_confidence * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-slate-500">separate metric</p>
            </div>
          </div>
        </div>

        <div className="mt-5">
          <RiskScoreBar score={result.risk_score} classification={result.classification} />
        </div>

        <div className="mt-4 flex flex-wrap gap-4 border-t border-slate-800/80 pt-4 text-xs text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <Cpu className="h-3.5 w-3.5 text-cyan-400" />
            Method: <strong className="text-slate-200">{result.detection_method}</strong>
          </span>
          <span>
            Model Version: <strong className="font-mono text-slate-200">{result.model_version}</strong>
          </span>
          <span>
            ML P(phishing): <strong className="font-mono text-slate-200">{(result.ml_probability * 100).toFixed(2)}%</strong>
          </span>
        </div>
      </div>

      {/* Reasons & Precautions */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="glass-panel rounded-2xl p-6">
          <h3 className="mb-4 flex items-center gap-2 text-base font-semibold text-white">
            <ShieldAlert className="h-5 w-5 text-cyan-400" />
            Contributing Signals &amp; Reasons
          </h3>
          <ul className="space-y-2.5 text-sm text-slate-300">
            {result.reasons.map((reason, idx) => (
              <li key={idx} className="flex items-start gap-2.5 rounded-lg bg-slate-900/60 p-3 border border-slate-800/80">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                <span>{reason}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="glass-panel rounded-2xl p-6">
          <h3 className="mb-4 flex items-center gap-2 text-base font-semibold text-white">
            <CheckCircle2 className="h-5 w-5 text-emerald-400" />
            Recommended Precautions
          </h3>
          <ul className="space-y-2.5 text-sm text-slate-300">
            {result.recommendations.map((rec, idx) => (
              <li key={idx} className="flex items-start gap-2.5 rounded-lg bg-slate-900/60 p-3 border border-slate-800/80">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Feature Contributions Chart */}
      <div className="glass-panel rounded-2xl p-6">
        <div className="mb-4 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <h3 className="text-base font-semibold text-white">Top Feature Contributions (Explainable AI)</h3>
          <span className="text-xs text-slate-400">Positive = pushes toward phishing risk · Negative = pushes toward legitimate</span>
        </div>
        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={topContribs} layout="vertical" margin={{ left: 24, right: 24, top: 8, bottom: 8 }}>
              <XAxis type="number" stroke="#94a3b8" fontSize={11} />
              <YAxis dataKey="name" type="category" width={165} stroke="#cbd5e1" fontSize={11} />
              <Tooltip
                contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "10px", fontSize: "12px" }}
                formatter={(value: number) => [value.toFixed(4), "Contribution"]}
              />
              <Bar dataKey="contribution" radius={[4, 4, 4, 4]}>
                {topContribs.map((entry, idx) => (
                  <Cell key={idx} fill={entry.contribution >= 0 ? "#f43f5e" : "#10b981"} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Domain Info & Threat Intel */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="glass-panel rounded-2xl p-6 space-y-4">
          <h3 className="flex items-center gap-2 text-base font-semibold text-white">
            <Globe className="h-5 w-5 text-cyan-400" />
            Passive Domain &amp; TLS Analysis
          </h3>
          <div className="grid grid-cols-2 gap-3 text-sm">
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-xs text-slate-400">Registered Domain</p>
              <p className="mt-0.5 break-all font-mono text-slate-200">{result.domain_info.registered_domain}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-xs text-slate-400">DNS Status</p>
              <p className="mt-0.5 font-medium capitalize text-slate-200">{result.domain_info.dns_status}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="flex items-center gap-1 text-xs text-slate-400">
                <Lock className="h-3 w-3" /> TLS Certificate
              </p>
              <p className="mt-0.5 font-medium capitalize text-slate-200">{result.domain_info.tls_status}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-xs text-slate-400">Issuer</p>
              <p className="mt-0.5 truncate text-slate-200">{result.domain_info.tls_issuer ?? "Unavailable"}</p>
            </div>
          </div>
          {result.domain_info.resolved_ips.length > 0 && (
            <div className="text-xs text-slate-400">
              Resolved IPs: <span className="font-mono text-slate-200">{result.domain_info.resolved_ips.join(", ")}</span>
            </div>
          )}
          {result.domain_info.notes.length > 0 && (
            <ul className="space-y-1 text-xs text-amber-200/90">
              {result.domain_info.notes.map((n, i) => (
                <li key={i}>• {n}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="glass-panel rounded-2xl p-6 space-y-4">
          <h3 className="text-base font-semibold text-white">Threat Intelligence Providers</h3>
          <div className="space-y-3">
            {result.threat_intel.map((ti, idx) => (
              <div key={idx} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium capitalize text-white">{ti.provider.replace(/_/g, " ")}</span>
                  <span className={`rounded-full border px-2.5 py-0.5 text-xs font-medium uppercase ${TI_STYLE[ti.match_status] ?? TI_STYLE.unavailable}`}>
                    {ti.match_status}
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-300">{ti.detail}</p>
                <p className="mt-1 text-[11px] text-slate-500">Checked: {new Date(ti.checked_at).toLocaleString()}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Full Feature Table */}
      <details className="glass-panel rounded-2xl p-6">
        <summary className="cursor-pointer text-sm font-semibold text-cyan-300 hover:text-cyan-200">
          Inspect all {result.features.length} extracted lexical features
        </summary>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2 pr-4">Feature</th>
                <th className="pb-2 pr-4">Value</th>
                <th className="pb-2 pr-4">Contribution</th>
                <th className="pb-2">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {result.features.map((f) => (
                <tr key={f.name}>
                  <td className="py-2 pr-4 font-mono text-slate-200">{f.name}</td>
                  <td className="py-2 pr-4 font-mono text-cyan-300">{f.value}</td>
                  <td
                    className={`py-2 pr-4 font-mono ${
                      (f.contribution ?? 0) > 0.005
                        ? "text-rose-300"
                        : (f.contribution ?? 0) < -0.005
                        ? "text-emerald-300"
                        : "text-slate-400"
                    }`}
                  >
                    {f.contribution !== null ? f.contribution.toFixed(4) : "—"}
                  </td>
                  <td className="py-2 text-slate-400">{f.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>

      {/* Security Disclaimer */}
      <div className="flex items-start gap-3 rounded-xl border border-amber-500/25 bg-amber-500/10 p-4 text-xs text-amber-100/90">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
        <p>{result.disclaimer}</p>
      </div>
    </div>
  );
}
