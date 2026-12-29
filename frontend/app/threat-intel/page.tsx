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
        <h1 className="text-2xl font-bold text-slate-900">Threat Intelligence</h1>
        <p className="mt-1 text-sm text-slate-500">
          Modular external reputation providers. API keys remain strictly on the backend and are never exposed to the browser.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-xs text-rose-700">{error}</div>
      )}

      <div className="grid gap-5 md:grid-cols-3">
        {PROVIDERS.map((p) => {
          const isOnline = configured.has(p.key);
          return (
            <div key={p.key} className="saas-card rounded-2xl p-6 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <Activity className="h-5 w-5 text-[#2e3b4e]" />
                  <h2 className="text-sm font-semibold text-slate-900">{p.name}</h2>
                </div>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium shrink-0 ${
                    isOnline
                      ? "border-[#d8e19d] bg-[#f4f7df] text-[#4b5906]"
                      : "border-slate-200 bg-slate-100 text-slate-600"
                  }`}
                >
                  {isOnline ? <CheckCircle2 className="h-3 w-3" /> : <AlertCircle className="h-3 w-3" />}
                  {isOnline ? "Active" : "Not Set"}
                </span>
              </div>
              <p className="text-xs text-slate-600 leading-relaxed">{p.desc}</p>
              <p className="text-[11px] text-slate-500">{p.docs}</p>
              <div className="rounded-lg border border-slate-200 bg-[#f8fafc] px-3 py-2 font-mono text-[11px] text-slate-700">
                {p.envVar}=...
              </div>
            </div>
          );
        })}
      </div>

      <div className="saas-card rounded-2xl p-6 space-y-3 border-amber-200">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
          <ShieldAlert className="h-4 w-4 text-amber-600" />
          Honest Failure Handling Policy
        </h3>
        <ul className="space-y-2 text-xs text-slate-600">
          <li>• <strong className="text-slate-900">match</strong> — Provider explicitly reported the URL in a phishing or malware feed.</li>
          <li>• <strong className="text-slate-900">clean</strong> — Lookup succeeded with no current listing (still not a guarantee of safety).</li>
          <li>• <strong className="text-slate-900">unavailable</strong> — Provider key is not configured. Never treated as evidence that a URL is safe.</li>
          <li>• <strong className="text-slate-900">error</strong> — Timeout, rate limit, or HTTP error occurred. Logged honestly and never treated as safe.</li>
        </ul>
      </div>
    </div>
  );
}
