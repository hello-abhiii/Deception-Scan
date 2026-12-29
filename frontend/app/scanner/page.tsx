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
    <div className="space-y-8">
      {/* Airy Centered Scanner Header */}
      <div className="text-center max-w-2xl mx-auto space-y-3 pt-2">
        <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-200 bg-white/90 px-3.5 py-1 text-xs font-medium text-sky-700 shadow-sm">
          <ShieldCheck className="h-3.5 w-3.5" />
          Multi-Pillar Website Scanner
        </div>
        <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-950">
          Inspect any website safely
        </h1>
        <p className="text-sm text-slate-600">
          URL &amp; typosquatting forensics, XGBoost + SHAP explainability, passive HTML content scan, ICANN RDAP age, and TLS verification.
        </p>
      </div>

      {/* Signature Pathio Black-Bordered Pill Scanner Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runScan(urlInput);
        }}
        className="mx-auto max-w-2xl space-y-3"
      >
        <div className="flex items-center rounded-full border-2 border-slate-950 bg-white p-1.5 shadow-lg shadow-sky-900/5 focus-within:ring-4 focus-within:ring-sky-200/70 transition">
          <Search className="ml-3 h-4 w-4 shrink-0 text-slate-400" />
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://www.amazon.in"
            className="flex-1 bg-transparent px-3 py-2 text-sm font-mono text-slate-950 placeholder-slate-400 outline-none"
            aria-label="URL input"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex shrink-0 items-center gap-2 rounded-full bg-slate-950 px-5 sm:px-6 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 transition"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : "Scan Website"}
          </button>
        </div>

        <div className="flex justify-center">
          <label className="inline-flex items-center gap-2 text-xs text-slate-600 cursor-pointer">
            <input
              type="checkbox"
              checked={includeNetwork}
              onChange={(e) => setIncludeNetwork(e.target.checked)}
              className="rounded border-slate-300 accent-sky-600"
            />
            Include SSRF-protected DNS, TLS, ICANN RDAP age &amp; static HTML content checks
          </label>
        </div>

        {error && (
          <div className="rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-center text-xs font-medium text-rose-700">
            {error}
          </div>
        )}
      </form>

      {loading && (
        <div className="pathio-surface mx-auto max-w-2xl rounded-3xl p-12 text-center space-y-3">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-sky-50 text-sky-600">
            <Loader2 className="h-6 w-6 animate-spin" />
          </div>
          <p className="text-sm font-semibold text-slate-900">Running multi-pillar security inspection...</p>
          <p className="text-xs text-slate-500">
            Checking typosquatting, ML/SHAP, TLS chain, ICANN RDAP domain age, and safe static HTML.
          </p>
        </div>
      )}

      {!loading && result && <ScanResultView result={result} />}

      {!loading && !result && !error && (
        <div className="pathio-surface mx-auto max-w-2xl rounded-3xl p-10 text-center space-y-4">
          <p className="text-sm font-medium text-slate-700">Try a quick example:</p>
          <div className="flex flex-wrap justify-center gap-2 text-xs">
            {[
              "https://www.amazon.in",
              "https://paypal.security-update.com",
              "https://amaz0n-verify.xyz/login",
            ].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => {
                  setUrlInput(sample);
                  void runScan(sample);
                }}
                className="pathio-pill rounded-full px-3.5 py-1.5 font-mono text-slate-700 hover:bg-sky-50 hover:text-sky-700 transition"
              >
                {sample}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function ScannerPage() {
  return (
    <Suspense fallback={<div className="p-8 text-center text-sm text-slate-500">Loading scanner...</div>}>
      <ScannerContent />
    </Suspense>
  );
}
