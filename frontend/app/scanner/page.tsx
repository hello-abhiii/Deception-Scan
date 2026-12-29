"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Loader2, Search, ShieldCheck } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { ScanResult } from "@/types/api";
import { ScanResultView } from "@/components/ScanResultView";

function ScannerContent() {
  const searchParams = useSearchParams();
  const [urlInput, setUrlInput] = useState("");
  const [includeNetwork, setIncludeNetwork] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  useEffect(() => {
    try {
      const saved = localStorage.getItem("ds_include_network_checks");
      if (saved === "false") setIncludeNetwork(false);
    } catch {
      // ignore storage errors
    }
  }, []);

  const runScan = useCallback(
    async (targetUrl: string) => {
      const cleaned = targetUrl.trim();
      if (!cleaned) {
        setError("Please enter a URL to scan.");
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await api.scanUrl(cleaned, includeNetwork);
        setResult(res);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Failed to scan URL.");
        setResult(null);
      } finally {
        setLoading(false);
      }
    },
    [includeNetwork]
  );

  // Support deep linking via /scanner?url=... or /scanner?scanId=...
  useEffect(() => {
    const paramUrl = searchParams.get("url");
    const scanId = searchParams.get("scanId");
    if (scanId) {
      setLoading(true);
      setError(null);
      api
        .getScanById(scanId)
        .then((res) => {
          setResult(res);
          setUrlInput(res.submitted_url);
        })
        .catch((err) => setError(err instanceof ApiError ? err.message : "Could not load scan."))
        .finally(() => setLoading(false));
    } else if (paramUrl) {
      setUrlInput(paramUrl);
      void runScan(paramUrl);
    }
  }, [searchParams, runScan]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">URL Security Scanner</h1>
        <p className="mt-1 text-sm text-slate-400">
          Submit any HTTP/HTTPS URL for lexical ML classification, SHAP feature explainability, and passive domain checks.
        </p>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runScan(urlInput);
        }}
        className="glass-panel rounded-2xl p-5 space-y-4"
      >
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="flex flex-1 items-center gap-3 rounded-xl border border-slate-700 bg-slate-950/70 px-4">
            <Search className="h-4 w-4 shrink-0 text-cyan-400" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Enter URL (e.g., https://www.example.com)"
              className="w-full bg-transparent py-3 text-sm font-mono text-white placeholder-slate-500 outline-none"
              aria-label="URL input"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-sky-500 px-6 py-3 text-sm font-semibold text-slate-950 hover:from-cyan-400 hover:to-sky-400 disabled:opacity-60"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            {loading ? "Analyzing..." : "Scan URL"}
          </button>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={includeNetwork}
            onChange={(e) => setIncludeNetwork(e.target.checked)}
            className="rounded border-slate-600 bg-slate-900 accent-cyan-400"
          />
          Include SSRF-protected passive DNS &amp; TLS certificate inspection (never fetches webpage content)
        </label>

        {error && (
          <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
            {error}
          </div>
        )}
      </form>

      {loading && (
        <div className="glass-panel rounded-2xl p-10 text-center space-y-3">
          <Loader2 className="mx-auto h-8 w-8 animate-spin text-cyan-400" />
          <p className="text-sm font-medium text-white">Extracting lexical signals &amp; running ML assessment...</p>
          <p className="text-xs text-slate-400">Checking SSRF guards and configured threat intelligence providers.</p>
        </div>
      )}

      {!loading && result && <ScanResultView result={result} />}

      {!loading && !result && !error && (
        <div className="glass-panel rounded-2xl p-10 text-center text-sm text-slate-400">
          Enter a URL above to generate an explainable security assessment report.
        </div>
      )}
    </div>
  );
}

export default function ScannerPage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm text-slate-400">Loading scanner...</div>}>
      <ScannerContent />
    </Suspense>
  );
}
