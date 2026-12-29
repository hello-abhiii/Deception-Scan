"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  Globe,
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
  safe: "#9ab012",      // Crisp olive-green (reference clean metric)
  suspicious: "#eab308", // Warm amber
  phishing: "#2e3b4e",   // Deep slate-navy (reference contrast metric)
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
      <div className="saas-card rounded-2xl p-12 text-center text-sm text-slate-500">
        Loading live security dashboard...
      </div>
    );
  }

  if (error || !stats) {
    return (
      <div className="saas-card rounded-2xl p-10 text-center space-y-3">
        <p className="text-sm font-medium text-rose-600">{error ?? "Dashboard data unavailable."}</p>
        <button
          onClick={() => void load()}
          className="rounded-xl bg-[#2e3b4e] px-4 py-2 text-xs font-semibold text-white hover:bg-[#232e3d]"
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
      {/* Subtle Top Context & Filter Bar (matching DataCops) */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm text-slate-600">
            <Globe className="h-4 w-4 text-slate-400" />
            <span className="font-medium text-slate-800">Live Database Overview</span>
            <span className="text-slate-300">·</span>
            <span className="text-xs text-slate-500">
              Model {modelInfo?.available ? `${modelInfo.model_display_name} v${modelInfo.model_version}` : "Unavailable"}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => void load()}
              className="saas-pill inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
            <Link
              href="/scanner"
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#748a0d] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#5e710a]"
            >
              <Search className="h-3.5 w-3.5" /> New Scan
            </Link>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-500 mr-1">Filter by</span>
          <div className="inline-flex rounded-xl border border-slate-200 bg-white p-0.5 shadow-sm">
            {(["ALL", "SAFE", "SUSPICIOUS", "PHISHING"] as const).map((key) => {
              const active = classFilter === key;
              return (
                <button
                  key={key}
                  onClick={() => setClassFilter(key)}
                  className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
                    active ? "bg-[#e8edf5] text-slate-900" : "text-slate-500 hover:text-slate-800"
                  }`}
                >
                  {key === "ALL" ? "All Scans" : key === "SAFE" ? "Legitimate" : key === "SUSPICIOUS" ? "Suspicious" : "Phishing"}
                </button>
              );
            })}
          </div>
          <Link
            href="/model-performance"
            className="saas-pill inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <Info className="h-3.5 w-3.5 text-slate-500" />
            Held-out ML Evaluation
          </Link>
        </div>
      </div>

      {/* Hero 3-Column Bento Card (exact DataCops structure) */}
      <section className="saas-card rounded-2xl p-6 sm:p-8">
        <div className="grid gap-8 lg:grid-cols-[220px_1fr_320px] items-center">
          {/* Left: Stacked Vertical-Bar KPIs */}
          <div className="space-y-6">
            <h2 className="text-sm font-semibold text-slate-800">All recorded scans</h2>

            <div className="border-l-[3px] border-[#9ab012] pl-4">
              <p className="text-xs font-medium text-slate-500">Clean / Legitimate</p>
              <p className="mt-1 font-mono text-3xl font-semibold text-slate-900 tracking-tight">
                {stats.safe_count.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-400">{stats.safe_rate_percent}% of total</p>
            </div>

            <div className="border-l-[3px] border-amber-400 pl-4">
              <p className="text-xs font-medium text-slate-500">Suspicious URLs</p>
              <p className="mt-1 font-mono text-3xl font-semibold text-slate-900 tracking-tight">
                {stats.suspicious_count.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-400">{stats.suspicious_rate_percent}% of total</p>
            </div>

            <div className="border-l-[3px] border-[#2e3b4e] pl-4">
              <p className="text-xs font-medium text-slate-500">Potential Phishing</p>
              <p className="mt-1 font-mono text-3xl font-semibold text-slate-900 tracking-tight">
                {stats.phishing_count.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-400">{stats.phishing_rate_percent}% of total</p>
            </div>
          </div>

          {/* Center: Donut Ring Chart with Centered Total */}
          <div className="relative flex flex-col items-center justify-center h-[280px]">
            {stats.total_scans === 0 ? (
              <div className="text-center space-y-2">
                <div className="mx-auto flex h-44 w-44 items-center justify-center rounded-full border-[18px] border-slate-100">
                  <div>
                    <p className="text-xs text-slate-400">Total Scans</p>
                    <p className="font-mono text-3xl font-bold text-slate-900">0</p>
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
                      paddingAngle={1}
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
                        borderRadius: "10px",
                        fontSize: "12px",
                        color: "#0f172a",
                        boxShadow: "0 4px 12px rgba(15,23,42,0.08)",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-xs font-medium text-slate-500">Total Scans</span>
                  <span className="font-mono text-3xl font-semibold text-slate-900">
                    {stats.total_scans.toLocaleString()}
                  </span>
                </div>
              </>
            )}
          </div>

          {/* Right: Top Risk Indicators Horizontal Progress Bars (matching Traffic Source) */}
          <div className="space-y-3.5">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-800">Top Risk Indicators</h2>
              <span className="text-[11px] text-slate-400">Hits</span>
            </div>
            {stats.top_indicators.length === 0 ? (
              <p className="rounded-xl bg-slate-50 p-4 text-xs text-slate-400">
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
                      <div className="h-[3px] w-full rounded-full bg-slate-100 overflow-hidden">
                        <div className="h-full rounded-full bg-[#9ab012]" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Bottom 3-Column Bento Grid (matching DataCops bottom row) */}
      <div className="grid gap-6 lg:grid-cols-[1.15fr_0.7fr_1.15fr]">
        {/* Left: Flagged / Threat Detections */}
        <div className="saas-card rounded-2xl p-6 flex flex-col">
          <div className="flex items-center justify-between border-b border-slate-100 pb-4 mb-4">
            <span className="text-xs font-medium text-slate-500">Flagged Threats (Suspicious &amp; Phishing)</span>
            <span className="font-mono text-2xl font-semibold text-slate-900">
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
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-700">
                      {scan.classification === "PHISHING" ? (
                        <ShieldAlert className="h-4 w-4 text-rose-600" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 text-amber-600" />
                      )}
                    </div>
                    <span className="truncate text-sm font-medium text-slate-800 group-hover:text-[#5e710a]">
                      {scan.domain}
                    </span>
                  </Link>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-600">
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

        {/* Middle: Stacked Model Metric Cards (clearly separated from live counts) */}
        <div className="flex flex-col gap-6">
          <div className="saas-card rounded-2xl p-5 flex-1 flex flex-col justify-between">
            <div className="flex items-start justify-between">
              <p className="text-xs font-medium text-slate-500">Model F1-Score (Test Set)</p>
              <Link href="/model-performance" title="Historical held-out test metric, not live accuracy">
                <Info className="h-4 w-4 text-slate-400 hover:text-slate-700" />
              </Link>
            </div>
            <div className="mt-3">
              <p className="font-mono text-3xl font-semibold text-slate-900">
                {modelInfo?.available && modelInfo.metrics?.f1_score !== undefined
                  ? `${(modelInfo.metrics.f1_score * 100).toFixed(2)}%`
                  : "—"}
              </p>
              <p className="mt-1 inline-flex items-center gap-1 text-xs font-medium text-[#5e710a]">
                <TrendingUp className="h-3.5 w-3.5" />
                {modelInfo?.model_display_name ?? "Model unavailable"}
              </p>
            </div>
          </div>

          <div className="saas-card rounded-2xl p-5 flex-1 flex flex-col justify-between">
            <div className="flex items-start justify-between">
              <p className="text-xs font-medium text-slate-500">Phishing Recall (Test Set)</p>
              <Link href="/model-performance" title="Fraction of phishing URLs caught in held-out split">
                <Info className="h-4 w-4 text-slate-400 hover:text-slate-700" />
              </Link>
            </div>
            <div className="mt-3">
              <p className="font-mono text-3xl font-semibold text-slate-900">
                {modelInfo?.available && modelInfo.metrics?.recall !== undefined
                  ? `${(modelInfo.metrics.recall * 100).toFixed(2)}%`
                  : "—"}
              </p>
              <p className="mt-1 inline-flex items-center gap-1 text-xs font-medium text-slate-500">
                <ShieldCheck className="h-3.5 w-3.5 text-[#8ca214]" />
                0 domain overlap split
              </p>
            </div>
          </div>
        </div>

        {/* Right: Recent Scan Activity Feed */}
        <div className="saas-card rounded-2xl p-6 flex flex-col">
          <div className="flex items-center justify-between border-b border-slate-100 pb-4 mb-4">
            <span className="text-xs font-medium text-slate-500">Recent Scan Activity</span>
            <Link href="/history" className="inline-flex items-center gap-1 text-xs font-medium text-[#5e710a] hover:underline">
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
                  <Link href={`/scanner?scanId=${scan.id}`} className="truncate font-mono text-slate-800 hover:text-[#5e710a] min-w-0 flex-1">
                    {scan.domain}
                  </Link>
                  <RiskBadge classification={scan.classification} compact />
                  <span className="font-mono text-slate-500 w-9 text-right shrink-0">{scan.risk_score}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Daily Scan Activity Bar Chart */}
      {stats.daily_activity.length > 0 && (
        <section className="saas-card rounded-2xl p-6">
          <h2 className="mb-4 text-sm font-semibold text-slate-800">Daily Scan Activity</h2>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats.daily_activity}>
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis allowDecimals={false} stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#ffffff",
                    border: "1px solid #e2e8f0",
                    borderRadius: "10px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="safe" stackId="a" fill="#9ab012" name="Legitimate" />
                <Bar dataKey="suspicious" stackId="a" fill="#eab308" name="Suspicious" />
                <Bar dataKey="phishing" stackId="a" fill="#2e3b4e" name="Phishing" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}

      <p className="text-xs text-slate-400">{stats.data_note}</p>
    </div>
  );
}
