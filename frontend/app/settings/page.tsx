"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, RefreshCw } from "lucide-react";
import { api, API_BASE_URL, ApiError } from "@/lib/api";
import type { HealthResponse } from "@/types/api";

export default function SettingsPage() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [defaultNetworkChecks, setDefaultNetworkChecks] = useState(true);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    try {
      const saved = localStorage.getItem("ds_include_network_checks");
      if (saved === "false") setDefaultNetworkChecks(false);
    } catch {
      // ignore
    }
    void checkBackend();
  }, []);

  async function checkBackend() {
    setChecking(true);
    setError(null);
    try {
      const h = await api.health();
      setHealth(h);
    } catch (err) {
      setHealth(null);
      setError(err instanceof ApiError ? err.message : "Backend unreachable.");
    } finally {
      setChecking(false);
    }
  }

  function handleToggle(val: boolean) {
    setDefaultNetworkChecks(val);
    try {
      localStorage.setItem("ds_include_network_checks", String(val));
      setSavedMsg("Preference saved locally in your browser.");
      setTimeout(() => setSavedMsg(null), 2500);
    } catch {
      // ignore
    }
  }

  return (
    <div className="space-y-6 max-w-3xl mx-auto">
      <div className="space-y-1">
        <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-200 bg-white px-3 py-0.5 text-[11px] font-medium text-sky-700 shadow-sm">
          Diagnostics
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-slate-950">Settings</h1>
        <p className="text-sm text-slate-500">
          Inspect backend connectivity, model availability, and local scanner preferences.
        </p>
      </div>

      <div className="pathio-surface rounded-3xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-900">Backend Connection</h2>
          <button
            onClick={() => void checkBackend()}
            disabled={checking}
            className="pathio-pill inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${checking ? "animate-spin" : ""}`} /> Check Status
          </button>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-slate-50 px-4 py-3 font-mono text-xs text-slate-800">
          API Endpoint: {API_BASE_URL}
        </div>

        {error && (
          <div className="rounded-2xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-700">{error}</div>
        )}

        {health && (
          <div className="grid gap-3 sm:grid-cols-2 text-xs">
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3.5">
              <p className="text-slate-500">API Status</p>
              <p className="mt-1 flex items-center gap-1.5 font-semibold text-emerald-700">
                <CheckCircle2 className="h-4 w-4 text-emerald-500" /> {health.status.toUpperCase()} ({health.environment})
              </p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3.5">
              <p className="text-slate-500">Database</p>
              <p className="mt-1 font-semibold text-slate-900">
                {health.database_connected ? "Connected" : "Disconnected"}
              </p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3.5">
              <p className="text-slate-500">ML Model</p>
              <p className="mt-1 font-mono text-slate-900">
                {health.model_available ? `${health.model_name} (v${health.model_version})` : "Unavailable"}
              </p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3.5">
              <p className="text-slate-500">Threat Intel Providers</p>
              <p className="mt-1 text-slate-900">
                {health.configured_threat_intel_providers.length > 0
                  ? health.configured_threat_intel_providers.join(", ")
                  : "None configured (unavailable fallback active)"}
              </p>
            </div>
          </div>
        )}
      </div>

      <div className="pathio-surface rounded-3xl p-6 space-y-3">
        <h2 className="text-base font-semibold text-slate-900">Scanner Defaults</h2>
        <label className="flex items-start gap-3 cursor-pointer text-sm text-slate-700">
          <input
            type="checkbox"
            checked={defaultNetworkChecks}
            onChange={(e) => handleToggle(e.target.checked)}
            className="mt-1 rounded border-slate-300 accent-sky-600"
          />
          <span>
            Enable passive DNS, TLS, ICANN RDAP domain age &amp; static HTML content checks by default (SSRF-protected).
          </span>
        </label>
        {savedMsg && <p className="text-xs font-medium text-sky-600">{savedMsg}</p>}
      </div>
    </div>
  );
}
