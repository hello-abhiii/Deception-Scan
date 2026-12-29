"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Search, Trash2 } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { PaginatedScans } from "@/types/api";
import { RiskBadge } from "@/components/RiskBadge";

export default function HistoryPage() {
  const [data, setData] = useState<PaginatedScans | null>(null);
  const [search, setSearch] = useState("");
  const [classification, setClassification] = useState("ALL");
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getScans({ page, pageSize: 15, classification, search });
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load scan history.");
    } finally {
      setLoading(false);
    }
  }, [page, classification, search]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDelete = async (id: number) => {
    try {
      await api.deleteScan(id);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to delete scan.");
    }
  };

  const handleClearAll = async () => {
    if (!window.confirm("Clear ALL stored scan history from the database? This cannot be undone.")) return;
    try {
      await api.clearHistory();
      setPage(1);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to clear scan history.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Scan History</h1>
          <p className="text-sm text-slate-400">Browse, filter, inspect, or remove persisted URL assessments.</p>
        </div>
        {(data?.total ?? 0) > 0 && (
          <button
            onClick={() => void handleClearAll()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
          >
            <Trash2 className="h-3.5 w-3.5" /> Clear History
          </button>
        )}
      </div>

      <div className="glass-panel flex flex-col gap-3 rounded-2xl p-4 sm:flex-row">
        <div className="flex flex-1 items-center gap-2 rounded-xl border border-slate-700 bg-slate-950/70 px-3">
          <Search className="h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Filter by domain or URL..."
            className="w-full bg-transparent py-2.5 text-sm text-white placeholder-slate-500 outline-none"
          />
        </div>
        <select
          value={classification}
          onChange={(e) => {
            setPage(1);
            setClassification(e.target.value);
          }}
          className="rounded-xl border border-slate-700 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-200 outline-none"
        >
          <option value="ALL">All Classifications</option>
          <option value="PHISHING">Potential Phishing</option>
          <option value="SUSPICIOUS">Suspicious</option>
          <option value="SAFE">Likely Legitimate</option>
        </select>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">{error}</div>
      )}

      <div className="glass-panel rounded-2xl p-5">
        {loading ? (
          <p className="py-10 text-center text-sm text-slate-400">Loading history...</p>
        ) : !data || data.items.length === 0 ? (
          <div className="py-12 text-center space-y-2">
            <p className="text-sm font-medium text-white">No scan records found</p>
            <p className="text-xs text-slate-400">Try adjusting filters or submit a URL in the scanner.</p>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="pb-2 pr-3">ID</th>
                    <th className="pb-2 pr-3">URL</th>
                    <th className="pb-2 pr-3">Classification</th>
                    <th className="pb-2 pr-3">Risk</th>
                    <th className="pb-2 pr-3">Confidence</th>
                    <th className="pb-2 pr-3">Timestamp</th>
                    <th className="pb-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {data.items.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-800/30">
                      <td className="py-3 pr-3 font-mono text-slate-400">#{item.id}</td>
                      <td className="py-3 pr-3 max-w-[300px] truncate font-mono text-slate-200">
                        <Link href={`/scanner?scanId=${item.id}`} className="hover:text-cyan-300">
                          {item.normalized_url}
                        </Link>
                      </td>
                      <td className="py-3 pr-3"><RiskBadge classification={item.classification} compact /></td>
                      <td className="py-3 pr-3 font-mono text-slate-200">{item.risk_score}/100</td>
                      <td className="py-3 pr-3 font-mono text-cyan-300">{(item.model_confidence * 100).toFixed(1)}%</td>
                      <td className="py-3 pr-3 text-slate-400 whitespace-nowrap">{new Date(item.created_at).toLocaleString()}</td>
                      <td className="py-3 text-right">
                        <button
                          onClick={() => void handleDelete(item.id)}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-300"
                          title="Delete scan"
                          aria-label={`Delete scan ${item.id}`}
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
              <span>
                Page {data.page} of {data.total_pages} ({data.total} total)
              </span>
              <div className="flex gap-2">
                <button
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 disabled:opacity-40 hover:border-cyan-500/40"
                >
                  Previous
                </button>
                <button
                  disabled={page >= data.total_pages}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 disabled:opacity-40 hover:border-cyan-500/40"
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
