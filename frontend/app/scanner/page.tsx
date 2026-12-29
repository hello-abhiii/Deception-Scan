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
        <h1 className="text-2xl font-bold text-slate-900">URL &amp; Website Scanner</h1>
        <p className="mt-1 text-sm text-slate-500">
          Multi-pillar verification: URL/typosquatting forensics, ML/SHAP scoring, passive HTML content scan, ICANN RDAP age, and TLS check.
        </p>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runScan(urlInput);
        }}
        className="saas-card rounded-2xl p-5 space-y-4"
      >
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="flex flex-1 items-center gap-3 rounded-xl border border-slate-200 bg-[#f8fafc] px-4 focus-within:border-[#8ca214] focus-within:bg-white">
            <Search className="h-4 w-4 shrink-0 text-slate-400" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Enter URL (e.g., https://www.amazon.in)"
              className="w-full bg-transparent py-3 text-sm font-mono text-slate-900 placeholder-slate-400 outline-none"
              aria-label="URL input"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#2e3b4e] px-6 py-3 text-sm font-semibold text-white hover:bg-[#232e3d] disabled:opacity-60"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            {loading ? "Scanning..." : "Scan Website"}
          </button>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-600 cursor-pointer">
          <input
            type="checkbox"
            checked={includeNetwork}
            onChange={(e) => setIncludeNetwork(e.target.checked)}
            className="rounded border-slate-300 accent-[#748a0d]"
          />
          Include SSRF-protected DNS, TLS certificate, ICANN RDAP age &amp; static HTML content checks
        </label>

        {error && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-700">
            {error}
          </div>
        )}
      </form>

      {loading && (
        <div className="saas-card rounded-2xl p-12 text-center space-y-3">
          <Loader2 className="mx-auto h-8 w-8 animate-spin text-[#748a0d]" />
          <p className="text-sm font-semibold text-slate-900">Running multi-pillar security inspection...</p>
          <p className="text-xs text-slate-500">Checking typosquatting, ML/SHAP, TLS chain, ICANN RDAP age, and safe static HTML.</p>
        </div>
      )}

      {!loading && result && <ScanResultView result={result} />}

      {!loading && !result && !error && (
        <div className="saas-card rounded-2xl p-12 text-center text-sm text-slate-500">
          Enter a website URL above to generate an explainable multi-pillar security report.
        </div>
      )}
    </div>
  );
}

export default function ScannerPage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm text-slate-500">Loading scanner...</div>}>
      <ScannerContent />
    </Suspense>
  );
}
