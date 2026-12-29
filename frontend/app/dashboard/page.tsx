"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  Cpu,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Search,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, ApiError } from "@/lib/api";
import type { DashboardStats, ModelInfo } from "@/types/api";
import { RiskBadge } from "@/components/RiskBadge";

const PIE_COLORS = ["#10b981", "#f59e0b", "#f43f5e"];

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [modelInfo, setModelInfo] = useState<ModelInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [s, m] = await Promise.all([api.dashboardStats(), api.modelInfo()]);
      setStats(s);
      setModelInfo(m);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load dashboard data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (loading) {
    return <div className="glass-panel rounded-2xl p-10 text-center text-sm text-slate-400">Loading live dashboard statistics...</div>;
  }

  if (error || !stats) {
    return (
      <div className="glass-panel rounded-2xl p-8 text-center space-y-3">
        <p className="text-sm text-rose-300">{error ?? "Dashboard data unavailable."}</p>
        <button onClick={() => void load()} className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950">
          Retry
        </button>
      </div>
    );
  }

  const pieData = [
    { name: "Likely Legitimate", value: stats.safe_count },
    { name: "Suspicious", value: stats.suspicious_count },
    { name: "Potential Phishing", value: stats.phishing_count },
  ].filter((d) => d.value > 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Dashboard</h1>
          <p className="text-sm text-slate-400">Live scan statistics pulled directly from the database.</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          <Link
            href="/scanner"
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            <Search className="h-3.5 w-3.5" /> New Scan
          </Link>
        </div>
      </div>

      {/* KPI Cards (Live DB Counts) */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="glass-panel rounded-2xl p-5">
          <p className="text-xs uppercase tracking-wider text-slate-400">Total URLs Scanned</p>
          <p className="mt-2 font-mono text-3xl font-bold text-white">{stats.total_scans}</p>
          <p className="mt-1 text-xs text-slate-500">Persisted in database</p>
        </div>
        <div className="glass-panel rounded-2xl p-5">
          <p className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-rose-300">
            <ShieldAlert className="h-3.5 w-3.5" /> Potential Phishing
          </p>
          <p className="mt-2 font-mono text-3xl font-bold text-rose-300">{stats.phishing_count}</p>
          <p className="mt-1 text-xs text-slate-500">{stats.phishing_rate_percent}% of live scans</p>
        </div>
        <div className="glass-panel rounded-2xl p-5">
          <p className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5" /> Suspicious
          </p>
          <p className="mt-2 font-mono text-3xl font-bold text-amber-300">{stats.suspicious_count}</p>
          <p className="mt-1 text-xs text-slate-500">{stats.suspicious_rate_percent}% of live scans</p>
        </div>
        <div className="glass-panel rounded-2xl p-5">
          <p className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" /> Likely Legitimate
          </p>
          <p className="mt-2 font-mono text-3xl font-bold text-emerald-300">{stats.safe_count}</p>
          <p className="mt-1 text-xs text-slate-500">{stats.safe_rate_percent}% of live scans</p>
        </div>
      </div>

      {/* Model Status Banner (clearly separated from live scan counts) */}
      <div className="glass-panel flex flex-col gap-3 rounded-2xl p-5 sm:flex-row sm:items-center sm:justify-between border-cyan-500/20">
        <div className="flex items-start gap-3">
          <Cpu className="mt-0.5 h-5 w-5 text-cyan-400" />
          <div>
            <p className="text-sm font-semibold text-white">
              Active Model: {modelInfo?.available ? `${modelInfo.model_display_name} (v${modelInfo.model_version})` : "Unavailable"}
            </p>
            <p className="text-xs text-slate-400">
              Historical held-out test set metrics (NOT live scan accuracy):{" "}
              {modelInfo?.available && modelInfo.metrics?.f1_score !== undefined
                ? `F1 ${(modelInfo.metrics.f1_score * 100).toFixed(2)}% · Recall ${(Number(modelInfo.metrics.recall) * 100).toFixed(2)}% · Precision ${(Number(modelInfo.metrics.precision) * 100).toFixed(2)}%`
                : "Unavailable"}
            </p>
          </div>
        </div>
        <Link href="/model-performance" className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200">
          Full Evaluation <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>

      {stats.total_scans === 0 ? (
        <div className="glass-panel rounded-2xl p-12 text-center space-y-4">
          <p className="text-base font-semibold text-white">No scans recorded yet</p>
          <p className="text-sm text-slate-400">Submit your first URL to populate live analytics, charts, and scan history.</p>
          <Link href="/scanner" className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950">
            Open URL Scanner <ArrowRight className="h-4 w-4" />
          </Link>
        </div>
      ) : (
        <>
          <div className="grid gap-6 lg:grid-cols-2">
            {/* Risk Distribution */}
            <div className="glass-panel rounded-2xl p-6">
              <h2 className="mb-4 text-base font-semibold text-white">Risk Distribution (Live Scans)</h2>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={3}>
                      {pieData.map((_, idx) => (
                        <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "10px" }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Daily Activity */}
            <div className="glass-panel rounded-2xl p-6">
              <h2 className="mb-4 text-base font-semibold text-white">Scan Activity Over Time</h2>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={stats.daily_activity}>
                    <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
                    <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "10px" }} />
                    <Bar dataKey="safe" stackId="a" fill="#10b981" name="Legitimate" />
                    <Bar dataKey="suspicious" stackId="a" fill="#f59e0b" name="Suspicious" />
                    <Bar dataKey="phishing" stackId="a" fill="#f43f5e" name="Phishing" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Recent Scans + Top Indicators */}
          <div className="grid gap-6 lg:grid-cols-3">
            <div className="glass-panel rounded-2xl p-6 lg:col-span-2">
              <div className="mb-4 flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Recent Scan Activity</h2>
                <Link href="/history" className="text-xs text-cyan-300 hover:underline">View all</Link>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="pb-2 pr-3">Domain / URL</th>
                      <th className="pb-2 pr-3">Result</th>
                      <th className="pb-2 pr-3">Risk</th>
                      <th className="pb-2">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {stats.recent_scans.map((scan) => (
                      <tr key={scan.id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 pr-3 max-w-[260px] truncate font-mono text-slate-200">
                          <Link href={`/scanner?scanId=${scan.id}`} className="hover:text-cyan-300">
                            {scan.normalized_url}
                          </Link>
                        </td>
                        <td className="py-2.5 pr-3"><RiskBadge classification={scan.classification} compact /></td>
                        <td className="py-2.5 pr-3 font-mono text-slate-200">{scan.risk_score}/100</td>
                        <td className="py-2.5 text-slate-400 whitespace-nowrap">{new Date(scan.created_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="glass-panel rounded-2xl p-6">
              <h2 className="mb-4 text-base font-semibold text-white">Frequent Risk Indicators</h2>
              {stats.top_indicators.length === 0 ? (
                <p className="text-xs text-slate-400">No elevated risk indicators logged across stored scans yet.</p>
              ) : (
                <ul className="space-y-2.5 text-xs">
                  {stats.top_indicators.map((ind) => (
                    <li key={ind.feature_name} className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-cyan-300">{ind.feature_name}</span>
                        <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-slate-200">{ind.count}</span>
                      </div>
                      <p className="mt-1 text-slate-400">{ind.description}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}

      <p className="text-xs text-slate-500">{stats.data_note}</p>
    </div>
  );
}
