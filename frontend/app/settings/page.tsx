"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, RefreshCw, Settings as SettingsIcon } from "lucide-react";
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
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
          <SettingsIcon className="h-6 w-6 text-cyan-400" />
          Settings &amp; Diagnostics
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Inspect backend connectivity, model availability, and local scanner preferences.
        </p>
      </div>

      <div className="glass-panel rounded-2xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-white">Backend Connection</h2>
          <button
            onClick={() => void checkBackend()}
            disabled={checking}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${checking ? "animate-spin" : ""}`} /> Check Status
          </button>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 font-mono text-xs text-cyan-300">
          API Endpoint: {API_BASE_URL}
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">{error}</div>
        )}

        {health && (
          <div className="grid gap-3 sm:grid-cols-2 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-slate-400">API Status</p>
              <p className="mt-1 flex items-center gap-1.5 font-semibold text-emerald-300">
                <CheckCircle2 className="h-4 w-4" /> {health.status.toUpperCase()} ({health.environment})
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-slate-400">Database</p>
              <p className="mt-1 font-semibold text-slate-200">
                {health.database_connected ? "Connected" : "Disconnected"}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-slate-400">ML Model</p>
              <p className="mt-1 font-mono text-slate-200">
                {health.model_available ? `${health.model_name} (v${health.model_version})` : "Unavailable"}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-slate-400">Threat Intel Providers</p>
              <p className="mt-1 text-slate-200">
                {health.configured_threat_intel_providers.length > 0
                  ? health.configured_threat_intel_providers.join(", ")
                  : "None configured (unavailable fallback active)"}
              </p>
            </div>
          </div>
        )}
      </div>

      <div className="glass-panel rounded-2xl p-6 space-y-3">
        <h2 className="text-base font-semibold text-white">Scanner Defaults</h2>
        <label className="flex items-start gap-3 cursor-pointer text-sm text-slate-300">
          <input
            type="checkbox"
            checked={defaultNetworkChecks}
            onChange={(e) => handleToggle(e.target.checked)}
            className="mt-1 rounded border-slate-600 accent-cyan-400"
          />
          <span>
            Enable passive DNS &amp; TLS certificate inspection by default (SSRF-protected; never fetches webpage HTML).
          </span>
        </label>
        {savedMsg && <p className="text-xs text-emerald-300">{savedMsg}</p>}
      </div>
    </div>
  );
}
