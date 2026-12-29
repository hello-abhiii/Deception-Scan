"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  Info,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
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

const DONUT_COLORS = {
  safe: "#10b981",       // emerald
  suspicious: "#f59e0b", // amber
  phishing: "#0f172a",   // crisp dark navy-black (Pathio contrast)
};

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [modelInfo, setModelInfo] = useState<ModelInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [classFilter, setClassFilter] = useState<"ALL" | "SAFE" | "SUSPICIOUS" | "PHISHING">("ALL");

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
    return (
      <div className="pathio-surface rounded-3xl p-12 text-center text-sm text-slate-500">
        Loading live security dashboard...
      </div>
    );
  }

  if (error || !stats) {
    return (
      <div className="pathio-surface rounded-3xl p-10 text-center space-y-3">
        <p className="text-sm font-medium text-rose-600">{error ?? "Dashboard data unavailable."}</p>
        <button
          onClick={() => void load()}
          className="rounded-full bg-slate-950 px-5 py-2 text-xs font-semibold text-white hover:bg-slate-800"
        >
          Retry
        </button>
      </div>
    );
  }

  const donutData = [
    { name: "Likely Legitimate", value: stats.safe_count, color: DONUT_COLORS.safe },
    { name: "Suspicious", value: stats.suspicious_count, color: DONUT_COLORS.suspicious },
    { name: "Potential Phishing", value: stats.phishing_count, color: DONUT_COLORS.phishing },
  ].filter((d) => d.value > 0);

  const filteredScans =
    classFilter === "ALL"
      ? stats.recent_scans
      : stats.recent_scans.filter((s) => s.classification === classFilter);

  const threatScans = stats.recent_scans.filter((s) => s.classification !== "SAFE");
  const maxIndicator = Math.max(...stats.top_indicators.map((i) => i.count), 1);

  return (
    <div className="space-y-6">
      {/* Header & Pill Filters */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1.5">
          <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-200 bg-white px-3 py-0.5 text-[11px] font-medium text-sky-700 shadow-sm">
            Live Database Overview
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-slate-950">Security Dashboard</h1>
          <p className="text-xs text-slate-500">
            Active model: {modelInfo?.available ? `${modelInfo.model_display_name} v${modelInfo.model_version}` : "Unavailable"}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => void load()}
            className="pathio-pill inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          <Link
            href="/scanner"
            className="inline-flex items-center gap-1.5 rounded-full bg-slate-950 px-5 py-2 text-xs font-semibold text-white hover:bg-slate-800 shadow-sm"
          >
            <Search className="h-3.5 w-3.5" /> Scan URL
          </Link>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="inline-flex rounded-full border border-slate-200 bg-white p-1 shadow-sm">
          {(["ALL", "SAFE", "SUSPICIOUS", "PHISHING"] as const).map((key) => {
            const active = classFilter === key;
            return (
              <button
                key={key}
                onClick={() => setClassFilter(key)}
                className={`rounded-full px-4 py-1.5 text-xs font-medium transition ${
                  active ? "bg-slate-950 text-white shadow-sm" : "text-slate-600 hover:text-slate-950"
                }`}
              >
                {key === "ALL" ? "All Scans" : key === "SAFE" ? "Legitimate" : key === "SUSPICIOUS" ? "Suspicious" : "Phishing"}
              </button>
            );
          })}
        </div>
        <Link
          href="/model-performance"
          className="pathio-pill inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-medium text-slate-700 hover:bg-sky-50 hover:text-sky-700 transition"
        >
          <Info className="h-3.5 w-3.5 text-sky-500" />
          Held-out ML Evaluation
        </Link>
      </div>

      {/* Hero 3-Column Bento Card */}
      <section className="pathio-surface rounded-3xl p-6 sm:p-8">
        <div className="grid gap-8 lg:grid-cols-[210px_1fr_300px] items-center">
          {/* Left: Stacked Vertical-Bar KPIs */}
          <div className="space-y-6">
            <h2 className="text-sm font-semibold text-slate-900">Recorded Scans</h2>

            <div className="border-l-[3px] border-emerald-500 pl-4">
              <p className="text-xs font-medium text-slate-500">Clean / Legitimate</p>
              <p className="mt-1 font-mono text-3xl font-bold text-slate-950 tracking-tight">
                {stats.safe_count.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-400">{stats.safe_rate_percent}% of total</p>
            </div>

            <div className="border-l-[3px] border-amber-400 pl-4">
              <p className="text-xs font-medium text-slate-500">Suspicious URLs</p>
              <p className="mt-1 font-mono text-3xl font-bold text-slate-950 tracking-tight">
                {stats.suspicious_count.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-400">{stats.suspicious_rate_percent}% of total</p>
            </div>

            <div className="border-l-[3px] border-slate-900 pl-4">
              <p className="text-xs font-medium text-slate-500">Potential Phishing</p>
              <p className="mt-1 font-mono text-3xl font-bold text-slate-950 tracking-tight">
                {stats.phishing_count.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-400">{stats.phishing_rate_percent}% of total</p>
            </div>
          </div>

          {/* Center: Donut Ring Chart */}
          <div className="relative flex flex-col items-center justify-center h-[280px]">
            {stats.total_scans === 0 ? (
              <div className="text-center space-y-2">
                <div className="mx-auto flex h-44 w-44 items-center justify-center rounded-full border-[18px] border-sky-100">
                  <div>
                    <p className="text-xs text-slate-400">Total Scans</p>
                    <p className="font-mono text-3xl font-bold text-slate-950">0</p>
                  </div>
                </div>
                <p className="text-xs text-slate-400">Run your first scan to populate charts</p>
              </div>
            ) : (
              <>
                <ResponsiveContainer width="100%" height={280}>
                  <PieChart>
                    <Pie
                      data={donutData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={86}
                      outerRadius={116}
                      paddingAngle={2}
                      stroke="none"
                    >
                      {donutData.map((entry, idx) => (
                        <Cell key={idx} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#ffffff",
                        border: "1px solid #e2e8f0",
                        borderRadius: "12px",
                        fontSize: "12px",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-xs font-medium text-slate-500">Total Scans</span>
                  <span className="font-mono text-3xl font-bold text-slate-950">
                    {stats.total_scans.toLocaleString()}
                  </span>
                </div>
              </>
            )}
          </div>

          {/* Right: Top Risk Indicators */}
          <div className="space-y-3.5">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">Top Risk Indicators</h2>
              <span className="text-[11px] text-slate-400">Hits</span>
            </div>
            {stats.top_indicators.length === 0 ? (
              <p className="rounded-2xl bg-slate-50 p-4 text-xs text-slate-400">
                No elevated risk indicators logged yet.
              </p>
            ) : (
              <div className="space-y-3">
                {stats.top_indicators.slice(0, 7).map((ind) => {
                  const pct = Math.max(6, Math.round((ind.count / maxIndicator) * 100));
                  return (
                    <div key={ind.feature_name} className="space-y-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="truncate font-medium text-slate-700" title={ind.description}>
                          {ind.feature_name.replace(/_/g, " ")}
                        </span>
                        <span className="font-mono text-slate-600">{ind.count}</span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
                        <div className="h-full rounded-full bg-gradient-to-r from-sky-500 to-blue-600" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Bottom 3-Column Bento Grid */}
      <div className="grid gap-6 lg:grid-cols-[1.15fr_0.75fr_1.15fr]">
        {/* Flagged Threats */}
        <div className="pathio-surface rounded-3xl p-6 flex flex-col">
          <div className="flex items-center justify-between border-b border-slate-100 pb-4 mb-4">
            <span className="text-xs font-medium text-slate-500">Flagged Threats</span>
            <span className="font-mono text-2xl font-bold text-slate-950">
              {(stats.phishing_count + stats.suspicious_count).toLocaleString()}
            </span>
          </div>
          {threatScans.length === 0 ? (
            <div className="flex-1 flex items-center justify-center py-8 text-xs text-slate-400">
              No phishing or suspicious URLs in recent scans.
            </div>
          ) : (
            <ul className="space-y-3">
              {threatScans.slice(0, 5).map((scan) => (
                <li key={scan.id} className="flex items-center justify-between gap-3">
                  <Link href={`/scanner?scanId=${scan.id}`} className="flex items-center gap-2.5 min-w-0 group">
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-slate-50 border border-slate-100">
                      {scan.classification === "PHISHING" ? (
                        <ShieldAlert className="h-4 w-4 text-rose-500" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 text-amber-500" />
                      )}
                    </div>
                    <span className="truncate text-sm font-medium text-slate-800 group-hover:text-sky-600">
                      {scan.domain}
                    </span>
                  </Link>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="rounded-full bg-slate-100 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-slate-700">
                      {scan.risk_score}
                    </span>
                    <span className="text-[11px] text-slate-400 hidden sm:inline">
                      {new Date(scan.created_at).toLocaleDateString()}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Stacked Model Metrics */}
        <div className="flex flex-col gap-6">
          <div className="pathio-surface rounded-3xl p-5 flex-1 flex flex-col justify-between">
            <div className="flex items-start justify-between">
              <p className="text-xs font-medium text-slate-500">Model F1 (Test Set)</p>
              <Link href="/model-performance" title="Historical held-out test metric">
                <Info className="h-4 w-4 text-slate-400 hover:text-sky-600" />
              </Link>
            </div>
            <div className="mt-3">
              <p className="font-mono text-3xl font-bold text-slate-950">
                {modelInfo?.available && modelInfo.metrics?.f1_score !== undefined
                  ? `${(modelInfo.metrics.f1_score * 100).toFixed(2)}%`
                  : "—"}
              </p>
              <p className="mt-1 inline-flex items-center gap-1 text-xs font-medium text-sky-600">
                <TrendingUp className="h-3.5 w-3.5" />
                {modelInfo?.model_display_name ?? "Unavailable"}
              </p>
            </div>
          </div>

          <div className="pathio-surface rounded-3xl p-5 flex-1 flex flex-col justify-between">
            <div className="flex items-start justify-between">
              <p className="text-xs font-medium text-slate-500">Phishing Recall (Test)</p>
              <Link href="/model-performance" title="Fraction of phishing URLs caught in test split">
                <Info className="h-4 w-4 text-slate-400 hover:text-sky-600" />
              </Link>
            </div>
            <div className="mt-3">
              <p className="font-mono text-3xl font-bold text-slate-950">
                {modelInfo?.available && modelInfo.metrics?.recall !== undefined
                  ? `${(modelInfo.metrics.recall * 100).toFixed(2)}%`
                  : "—"}
              </p>
              <p className="mt-1 inline-flex items-center gap-1 text-xs font-medium text-emerald-600">
                <ShieldCheck className="h-3.5 w-3.5" />
                0 domain overlap split
              </p>
            </div>
          </div>
        </div>

        {/* Recent Activity Feed */}
        <div className="pathio-surface rounded-3xl p-6 flex flex-col">
          <div className="flex items-center justify-between border-b border-slate-100 pb-4 mb-4">
            <span className="text-xs font-medium text-slate-500">Recent Scan Activity</span>
            <Link href="/history" className="inline-flex items-center gap-1 text-xs font-medium text-sky-600 hover:underline">
              View all <ArrowRight className="h-3 w-3" />
            </Link>
          </div>
          {filteredScans.length === 0 ? (
            <div className="flex-1 flex items-center justify-center py-8 text-xs text-slate-400">
              No matching scans found.
            </div>
          ) : (
            <ul className="space-y-3">
              {filteredScans.slice(0, 5).map((scan) => (
                <li key={scan.id} className="flex items-center justify-between gap-2 text-xs">
                  <Link href={`/scanner?scanId=${scan.id}`} className="truncate font-mono text-slate-800 hover:text-sky-600 min-w-0 flex-1">
                    {scan.domain}
                  </Link>
                  <RiskBadge classification={scan.classification} compact />
                  <span className="font-mono text-slate-500 w-8 text-right shrink-0">{scan.risk_score}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Daily Scan Activity Bar Chart */}
      {stats.daily_activity.length > 0 && (
        <section className="pathio-surface rounded-3xl p-6">
          <h2 className="mb-4 text-sm font-semibold text-slate-900">Daily Scan Activity</h2>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats.daily_activity}>
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis allowDecimals={false} stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#ffffff",
                    border: "1px solid #e2e8f0",
                    borderRadius: "12px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="safe" stackId="a" fill="#10b981" name="Legitimate" />
                <Bar dataKey="suspicious" stackId="a" fill="#f59e0b" name="Suspicious" />
                <Bar dataKey="phishing" stackId="a" fill="#0f172a" name="Phishing" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}

      <p className="text-xs text-slate-400">{stats.data_note}</p>
    </div>
  );
}
