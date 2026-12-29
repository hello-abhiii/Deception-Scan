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
    return <div className="saas-card rounded-2xl p-10 text-center text-sm text-slate-500">Loading model evaluation report...</div>;
  }

  if (error || !perf) {
    return <div className="saas-card rounded-2xl p-8 text-center text-sm text-rose-600">{error ?? "Unavailable."}</div>;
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
        <h1 className="flex items-center gap-2 text-2xl font-bold text-slate-900">
          <BarChart3 className="h-6 w-6 text-[#748a0d]" />
          Model Performance &amp; Evaluation
        </h1>
        <p className="mt-1 text-sm text-slate-500">
          Historical held-out test metrics on {perf.dataset?.name ?? "PhiUSIIL"} (strictly separated from live scan counts).
        </p>
      </div>

      {/* Selected Model Summary */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="saas-card rounded-2xl p-5 border-l-4 border-l-[#2e3b4e]">
          <p className="text-xs text-slate-500">Selected Model</p>
          <p className="mt-1 text-lg font-bold capitalize text-slate-900">{perf.selected_model.replace(/_/g, " ")}</p>
          <p className="text-xs text-slate-400 font-mono">v{perf.model_version}</p>
        </div>
        <div className="saas-card rounded-2xl p-5 border-l-4 border-l-[#9ab012]">
          <p className="text-xs text-slate-500">F1-Score (Test Set)</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-900">{(selected.f1_score * 100).toFixed(2)}%</p>
          <p className="text-xs text-slate-400">Selection Score: {selected.selection_score.toFixed(4)}</p>
        </div>
        <div className="saas-card rounded-2xl p-5 border-l-4 border-l-emerald-500">
          <p className="text-xs text-slate-500">Phishing Recall</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-900">{(selected.recall * 100).toFixed(2)}%</p>
          <p className="text-xs text-slate-400">FNR: {(selected.false_negative_rate * 100).toFixed(2)}%</p>
        </div>
        <div className="saas-card rounded-2xl p-5 border-l-4 border-l-amber-500">
          <p className="text-xs text-slate-500">Phishing Precision</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-900">{(selected.precision * 100).toFixed(2)}%</p>
          <p className="text-xs text-slate-400">FPR: {(selected.false_positive_rate * 100).toFixed(2)}%</p>
        </div>
      </div>

      {/* Model Comparison Chart */}
      <div className="saas-card rounded-2xl p-6">
        <h2 className="mb-1 text-base font-semibold text-slate-900">Model Comparison (Held-Out Domain-Grouped Split)</h2>
        <p className="mb-4 text-xs text-slate-500">{perf.selection_criterion}</p>
        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={comparisonData}>
              <XAxis dataKey="name" stroke="#475569" fontSize={12} />
              <YAxis domain={[95, 100]} stroke="#64748b" fontSize={11} />
              <Tooltip contentStyle={{ backgroundColor: "#ffffff", border: "1px solid #e2e8f0", borderRadius: "10px" }} />
              <Legend />
              <Bar dataKey="Precision" fill="#2e3b4e" radius={[4, 4, 0, 0]} />
              <Bar dataKey="Recall" fill="#9ab012" radius={[4, 4, 0, 0]} />
              <Bar dataKey="F1" fill="#eab308" radius={[4, 4, 0, 0]} />
              <Bar dataKey="ROC-AUC" fill="#64748b" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Full Metrics Table + Confusion Matrix */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="saas-card rounded-2xl p-6 lg:col-span-2 overflow-x-auto">
          <h2 className="mb-4 text-base font-semibold text-slate-900">All Evaluated Models</h2>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="pb-2 pr-3">Model</th>
                <th className="pb-2 pr-3">Acc</th>
                <th className="pb-2 pr-3">Prec</th>
                <th className="pb-2 pr-3">Recall</th>
                <th className="pb-2 pr-3">F1</th>
                <th className="pb-2 pr-3">ROC-AUC</th>
                <th className="pb-2 pr-3">PR-AUC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {Object.entries(perf.models).map(([name, m]) => (
                <tr key={name} className={name === perf.selected_model ? "bg-[#f4f7df]" : ""}>
                  <td className="py-2.5 pr-3 font-sans font-semibold text-slate-900 capitalize">
                    {name.replace(/_/g, " ")} {name === perf.selected_model ? "★" : ""}
                  </td>
                  <td className="py-2.5 pr-3 text-slate-700">{(m.accuracy * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-slate-700">{(m.precision * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-[#4b5906] font-semibold">{(m.recall * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-slate-900 font-semibold">{(m.f1_score * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-slate-700">{(m.roc_auc * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pr-3 text-slate-700">{(m.pr_auc * 100).toFixed(2)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {cm && (
          <div className="saas-card rounded-2xl p-6">
            <h2 className="mb-4 text-base font-semibold text-slate-900">Confusion Matrix</h2>
            <div className="grid grid-cols-2 gap-3 text-center">
              <div className="rounded-xl border border-[#d8e19d] bg-[#f4f7df] p-4">
                <p className="text-[11px] text-[#4b5906]">True Negative</p>
                <p className="mt-1 font-mono text-2xl font-bold text-slate-900">{cm.tn.toLocaleString()}</p>
              </div>
              <div className="rounded-xl border border-amber-200 bg-amber-50 p-4">
                <p className="text-[11px] text-amber-800">False Positive</p>
                <p className="mt-1 font-mono text-2xl font-bold text-slate-900">{cm.fp.toLocaleString()}</p>
              </div>
              <div className="rounded-xl border border-rose-200 bg-rose-50 p-4">
                <p className="text-[11px] text-rose-800">False Negative</p>
                <p className="mt-1 font-mono text-2xl font-bold text-slate-900">{cm.fn.toLocaleString()}</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-[#eef1f6] p-4">
                <p className="text-[11px] text-[#2e3b4e]">True Positive</p>
                <p className="mt-1 font-mono text-2xl font-bold text-slate-900">{cm.tp.toLocaleString()}</p>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Rendered Evaluation Plots */}
      {perf.available_plots?.length > 0 && (
        <div className="grid gap-6 lg:grid-cols-2">
          {perf.available_plots.map((plotName) => (
            <div key={plotName} className="saas-card rounded-2xl p-4 space-y-2">
              <h3 className="text-sm font-semibold capitalize text-slate-900">
                {plotName.replace(".png", "").replace(/_/g, " ")}
              </h3>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src={api.plotUrl(plotName)}
                alt={plotName}
                className="w-full rounded-xl border border-slate-200"
              />
            </div>
          ))}
        </div>
      )}

      {/* Honest Dataset Caveat */}
      <div className="flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
        <p>
          <strong>Important ML Caveat:</strong> The high held-out scores (~99.7%) reflect the{" "}
          {perf.dataset?.name ?? "PhiUSIIL"} benchmark (where legitimate entries had 0% path URLs). Deception
          Scan counters this in production by layering typosquatting detection, passive HTML content checks,
          ICANN RDAP domain age, and trusted TLS verification alongside the ML score.
        </p>
      </div>
    </div>
  );
}
