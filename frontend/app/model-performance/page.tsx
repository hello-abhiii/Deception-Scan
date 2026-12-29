"use client";

import { useEffect, useState } from "react";
import { BarChart3, Info } from "lucide-react";
import {
  Bar,
  BarChart,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, ApiError } from "@/lib/api";
import type { ModelPerformance } from "@/types/api";

export default function ModelPerformancePage() {
  const [perf, setPerf] = useState<ModelPerformance | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .modelPerformance()
      .then(setPerf)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Failed to load model evaluation."))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="glass-panel rounded-2xl p-10 text-center text-sm text-slate-400">Loading model evaluation report...</div>;
  }

  if (error || !perf) {
    return <div className="glass-panel rounded-2xl p-8 text-center text-sm text-rose-300">{error ?? "Unavailable."}</div>;
  }

  const selected = perf.models[perf.selected_model];
  const cm = selected?.confusion_matrix;

  const comparisonData = Object.entries(perf.models).map(([name, m]) => ({
    name: name.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()),
    Precision: Number((m.precision * 100).toFixed(2)),
    Recall: Number((m.recall * 100).toFixed(2)),
    F1: Number((m.f1_score * 100).toFixed(2)),
    "ROC-AUC": Number((m.roc_auc * 100).toFixed(2)),
  }));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
          <BarChart3 className="h-6 w-6 text-cyan-400" />
          Model Performance &amp; Evaluation
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Historical held-out test metrics on {perf.dataset?.name ?? "PhiUSIIL"} (strictly separated from live scan counts).
        </p>
      </div>

      {/* Selected Model Summary */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="glass-panel rounded-2xl p-5">
          <p className="text-xs text-slate-400">Selected Model</p>
          <p className="mt-1 text-lg font-bold capitalize text-cyan-300">{perf.selected_model.replace(/_/g, " ")}</p>
          <p className="text-xs text-slate-500 font-mono">v{perf.model_version}</p>
        </div>
        <div className="glass-panel rounded-2xl p-5">
          <p className="text-xs text-slate-400">F1-Score (Test Set)</p>
          <p className="mt-1 font-mono text-2xl font-bold text-white">{(selected.f1_score * 100).toFixed(2)}%</p>
          <p className="text-xs text-slate-500">Selection Score: {selected.selection_score.toFixed(4)}</p>
        </div>
        <div className="glass-panel rounded-2xl p-5">
          <p className="text-xs text-slate-400">Phishing Recall</p>
          <p className="mt-1 font-mono text-2xl font-bold text-emerald-300">{(selected.recall * 100).toFixed(2)}%</p>
          <p className="text-xs text-slate-500">FNR: {(selected.false_negative_rate * 100).toFixed(2)}%</p>
        </div>
        <div className="glass-panel rounded-2xl p-5">
          <p className="text-xs text-slate-400">Phishing Precision</p>
          <p className="mt-1 font-mono text-2xl font-bold text-sky-300">{(selected.precision * 100).toFixed(2)}%</p>
          <p className="text-xs text-slate-500">FPR: {(selected.false_positive_rate * 100).toFixed(2)}%</p>
        </div>
      </div>

      {/* Model Comparison Chart */}
      <div className="glass-panel rounded-2xl p-6">
        <h2 className="mb-1 text-base font-semibold text-white">Model Comparison (Held-Out Domain-Grouped Split)</h2>
        <p className="mb-4 text-xs text-slate-400">{perf.selection_criterion}</p>
        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={comparisonData}>
              <XAxis dataKey="name" stroke="#cbd5e1" fontSize={12} />
              <YAxis domain={[95, 100]} stroke="#94a3b8" fontSize={11} />
              <Tooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "10px" }} />
              <Legend />
              <Bar dataKey="Precision" fill="#38bdf8" radius={[4, 4, 0, 0]} />
              <Bar dataKey="Recall" fill="#10b981" radius={[4, 4, 0, 0]} />
              <Bar dataKey="F1" fill="#f59e0b" radius={[4, 4, 0, 0]} />
              <Bar dataKey="ROC-AUC" fill="#818cf8" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Full Metrics Table + Confusion Matrix */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="glass-panel rounded-2xl p-6 lg:col-span-2 overflow-x-auto">
          <h2 className="mb-4 text-base font-semibold text-white">All Evaluated Models</h2>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2 pr-3">Model</th>
                <th className="pb-2 pr-3">Acc</th>
                <th className="pb-2 pr-3">Prec</th>
                <th className="pb-2 pr-3">Recall</th>
                <th className="pb-2 pr-3">F1</th>
                <th className="pb-2 pr-3">ROC-AUC</th>
                <th className="pb-2 pr-3">PR-AUC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {Object.entries(perf.models).map(([name, m]) => (
                <tr key={name} className={name === perf.selected_model ? "bg-cyan-500/10" : ""}>
                  <td className="py-2.5 pr-3 font-sans font-medium text-white capitalize">
                    {name.replace(/_/g, " ")} {name === perf.selected_model ? "★" : ""}
                  </td>
                  <td className="py-2.5 pr-3 text-slate-200">{(m.accuracy * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-slate-200">{(m.precision * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-emerald-300">{(m.recall * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-amber-300">{(m.f1_score * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-slate-200">{(m.roc_auc * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-slate-200">{(m.pr_auc * 100).toFixed(2)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {cm && (
          <div className="glass-panel rounded-2xl p-6">
            <h2 className="mb-4 text-base font-semibold text-white">Confusion Matrix</h2>
            <div className="grid grid-cols-2 gap-3 text-center">
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4">
                <p className="text-[11px] text-emerald-200">True Negative (Legit)</p>
                <p className="mt-1 font-mono text-2xl font-bold text-white">{cm.tn.toLocaleString()}</p>
              </div>
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4">
                <p className="text-[11px] text-amber-200">False Positive</p>
                <p className="mt-1 font-mono text-2xl font-bold text-white">{cm.fp.toLocaleString()}</p>
              </div>
              <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4">
                <p className="text-[11px] text-rose-200">False Negative</p>
                <p className="mt-1 font-mono text-2xl font-bold text-white">{cm.fn.toLocaleString()}</p>
              </div>
              <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-4">
                <p className="text-[11px] text-cyan-200">True Positive (Phish)</p>
                <p className="mt-1 font-mono text-2xl font-bold text-white">{cm.tp.toLocaleString()}</p>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Rendered Evaluation Plots */}
      {perf.available_plots?.length > 0 && (
        <div className="grid gap-6 lg:grid-cols-2">
          {perf.available_plots.map((plotName) => (
            <div key={plotName} className="glass-panel rounded-2xl p-4 space-y-2">
              <h3 className="text-sm font-semibold capitalize text-white">
                {plotName.replace(".png", "").replace(/_/g, " ")}
              </h3>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src={api.plotUrl(plotName)}
                alt={plotName}
                className="w-full rounded-xl border border-slate-800"
              />
            </div>
          ))}
        </div>
      )}

      {/* Honest Dataset Caveat */}
      <div className="flex items-start gap-3 rounded-xl border border-cyan-500/25 bg-cyan-500/10 p-4 text-xs text-slate-200">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" />
        <p>
          <strong>Important ML Caveat:</strong> The high held-out scores (~99.7%) reflect the{" "}
          {perf.dataset?.name ?? "PhiUSIIL"} benchmark ({perf.dataset?.license ?? "CC BY 4.0"}, domain-grouped
          split with <strong>{perf.dataset?.domain_overlap_count ?? 0}</strong> domain overlap and{" "}
          <strong>{perf.dataset?.url_overlap_count ?? 0}</strong> URL overlap). Real-world phishing campaigns
          increasingly use HTTPS, compromised legitimate hosts, and shorteners, so real-world accuracy will be
          lower than benchmark performance. Always treat outputs as probabilistic risk assessments.
        </p>
      </div>
    </div>
  );
}
