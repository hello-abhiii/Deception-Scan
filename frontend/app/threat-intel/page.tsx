"use client";

import { useEffect, useState } from "react";
import { Activity, AlertCircle, CheckCircle2, ShieldAlert } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { HealthResponse } from "@/types/api";

const PROVIDERS = [
  {
    key: "google_safe_browsing",
    name: "Google Safe Browsing API v4",
    envVar: "GOOGLE_SAFE_BROWSING_API_KEY",
    desc: "Checks submitted URLs against Google's threat lists (malware, social engineering, unwanted software).",
    docs: "Requires an API key configured strictly in backend .env. Free tier limits and terms of service apply.",
  },
  {
    key: "phishtank",
    name: "PhishTank Community API",
    envVar: "PHISHTANK_API_KEY",
    desc: "Queries verified community-reported phishing URL entries.",
    docs: "Requires an application key configured strictly in backend .env. Subject to rate limits and usage terms.",
  },
  {
    key: "virustotal",
    name: "VirusTotal URL API v3",
    envVar: "VIRUSTOTAL_API_KEY",
    desc: "Checks latest multi-vendor malicious & suspicious detection counts for the URL.",
    docs: "Requires a VirusTotal API key in backend .env. Free public keys are subject to per-minute rate limits.",
  },
];

export default function ThreatIntelPage() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .health()
      .then(setHealth)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not reach backend."));
  }, []);

  const configured = new Set(health?.configured_threat_intel_providers ?? []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Threat Intelligence</h1>
        <p className="mt-1 text-sm text-slate-400">
          Modular external reputation providers. API keys remain strictly on the backend and are never exposed to the browser.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs text-rose-200">{error}</div>
      )}

      <div className="grid gap-5 md:grid-cols-2">
        {PROVIDERS.map((p) => {
          const isOnline = configured.has(p.key);
          return (
            <div key={p.key} className="glass-panel rounded-2xl p-6 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <Activity className="h-5 w-5 text-cyan-400" />
                  <h2 className="text-base font-semibold text-white">{p.name}</h2>
                </div>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                    isOnline
                      ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
                      : "border-slate-600/60 bg-slate-800/70 text-slate-300"
                  }`}
                >
                  {isOnline ? <CheckCircle2 className="h-3.5 w-3.5" /> : <AlertCircle className="h-3.5 w-3.5" />}
                  {isOnline ? "Configured" : "Not Configured"}
                </span>
              </div>
              <p className="text-sm text-slate-300">{p.desc}</p>
              <p className="text-xs text-slate-400">{p.docs}</p>
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 font-mono text-xs text-cyan-300">
                {p.envVar}=...
              </div>
            </div>
          );
        })}
      </div>

      <div className="glass-panel rounded-2xl p-6 space-y-3 border-amber-500/20">
        <h3 className="flex items-center gap-2 text-base font-semibold text-white">
          <ShieldAlert className="h-5 w-5 text-amber-400" />
          Honest Failure Handling Policy
        </h3>
        <ul className="space-y-2 text-sm text-slate-300">
          <li>• <strong className="text-white">match</strong> — Provider explicitly reported the URL in a phishing or malware feed.</li>
          <li>• <strong className="text-white">clean</strong> — Lookup succeeded with no current listing (still not a guarantee of safety).</li>
          <li>• <strong className="text-white">unavailable</strong> — Provider key is not configured. Never treated as evidence that a URL is safe.</li>
          <li>• <strong className="text-white">error</strong> — Timeout, rate limit, or HTTP error occurred. Logged honestly and never treated as safe.</li>
        </ul>
      </div>
    </div>
  );
}
