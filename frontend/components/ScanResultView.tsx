"use client";

import type { ScanResult } from "@/types/api";
import { RiskBadge, RiskScoreBar } from "@/components/RiskBadge";
import {
  AlertCircle,
  Calendar,
  CheckCircle2,
  Clock,
  Cpu,
  ExternalLink,
  FileSearch,
  Globe,
  Info,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const TI_STYLE: Record<string, string> = {
  match: "bg-rose-500/15 text-rose-300 border-rose-500/35",
  clean: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
  unavailable: "bg-slate-700/40 text-slate-300 border-slate-600/50",
  error: "bg-amber-500/15 text-amber-300 border-amber-500/35",
};

export function ScanResultView({ result }: { result: ScanResult }) {
  const topContribs = result.features
    .slice(0, 10)
    .map((f) => ({
      name: f.name.replace(/_/g, " "),
      rawName: f.name,
      contribution: Number((f.contribution ?? 0).toFixed(4)),
      value: f.value,
    }))
    .reverse();

  return (
    <div className="space-y-6">
      {/* Primary Verdict Card */}
      <div className="glass-panel rounded-2xl p-6 shadow-xl">
        <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge classification={result.classification} />
              <span className="rounded-full border border-slate-700 bg-slate-800/80 px-3 py-1 font-mono text-xs text-slate-300">
                Scan #{result.id}
              </span>
              <span className="inline-flex items-center gap-1 text-xs text-slate-400">
                <Clock className="h-3.5 w-3.5" />
                {new Date(result.created_at).toLocaleString()}
              </span>
            </div>

            <div className="break-all font-mono text-base font-semibold text-white">
              {result.submitted_url}
            </div>
            {result.normalized_url !== result.submitted_url && (
              <p className="break-all text-xs text-slate-400">
                Normalized: <span className="font-mono text-slate-300">{result.normalized_url}</span>
              </p>
            )}
            <p className="text-sm text-slate-300">{result.explanation_summary}</p>
          </div>

          {/* Risk vs Confidence clearly separated */}
          <div className="grid grid-cols-2 gap-3 sm:min-w-[260px]">
            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-center">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Risk Score</p>
              <p className="mt-1 font-mono text-3xl font-bold text-white">{result.risk_score}</p>
              <p className="text-[11px] text-slate-500">0–100 scale</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 text-center">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Model Confidence</p>
              <p className="mt-1 font-mono text-3xl font-bold text-cyan-300">
                {(result.model_confidence * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-slate-500">separate metric</p>
            </div>
          </div>
        </div>

        <div className="mt-5">
          <RiskScoreBar score={result.risk_score} classification={result.classification} />
        </div>

        <div className="mt-4 flex flex-wrap gap-4 border-t border-slate-800/80 pt-4 text-xs text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <Cpu className="h-3.5 w-3.5 text-cyan-400" />
            Method: <strong className="text-slate-200">{result.detection_method}</strong>
          </span>
          <span>
            Model Version: <strong className="font-mono text-slate-200">{result.model_version}</strong>
          </span>
          <span>
            ML P(phishing): <strong className="font-mono text-slate-200">{(result.ml_probability * 100).toFixed(2)}%</strong>
          </span>
        </div>
      </div>

      {/* Multi-Pillar Score Breakdown */}
      {result.pillar_scores && (
        <div className="glass-panel rounded-2xl p-6">
          <h3 className="mb-4 text-base font-semibold text-white">Multi-Pillar Risk Breakdown</h3>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-slate-400">URL / ML Score</p>
              <p className="mt-1 font-mono text-xl font-bold text-cyan-300">{result.pillar_scores.url_ml_score}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-slate-400">Typosquat / Brand</p>
              <p className={`mt-1 font-mono text-xl font-bold ${result.pillar_scores.typosquat_adjustment > 0 ? "text-rose-300" : "text-emerald-300"}`}>
                +{result.pillar_scores.typosquat_adjustment}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-slate-400">Content &amp; Behavior</p>
              <p className={`mt-1 font-mono text-xl font-bold ${result.pillar_scores.content_score > 0 ? "text-amber-300" : "text-emerald-300"}`}>
                +{result.pillar_scores.content_score}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-slate-400">Domain Age (RDAP)</p>
              <p
                className={`mt-1 font-mono text-xl font-bold ${
                  result.pillar_scores.domain_age_adjustment > 0
                    ? "text-rose-300"
                    : result.pillar_scores.domain_age_adjustment < 0
                    ? "text-emerald-300"
                    : "text-slate-300"
                }`}
              >
                {result.pillar_scores.domain_age_adjustment > 0
                  ? `+${result.pillar_scores.domain_age_adjustment}`
                  : result.pillar_scores.domain_age_adjustment}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-slate-400">TLS / DNS / @</p>
              <p className={`mt-1 font-mono text-xl font-bold ${result.pillar_scores.tls_dns_adjustment > 0 ? "text-rose-300" : "text-emerald-300"}`}>
                +{result.pillar_scores.tls_dns_adjustment}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Brand/Typosquat + Domain Age (RDAP) + Safe Content Analysis */}
      <div className="grid gap-6 lg:grid-cols-3">
        {result.brand_check && (
          <div className="glass-panel rounded-2xl p-6 space-y-3">
            <h3 className="flex items-center gap-2 text-base font-semibold text-white">
              <ShieldCheck className={`h-5 w-5 ${result.brand_check.impersonated_brand ? "text-rose-400" : "text-emerald-400"}`} />
              URL &amp; Brand Forensics
            </h3>
            {result.brand_check.is_official_brand_domain ? (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                Official registered domain matched for <strong>{result.brand_check.matched_official_brand}</strong>.
              </div>
            ) : result.brand_check.impersonated_brand ? (
              <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
                Possible <strong>{result.brand_check.attack_type?.replace(/_/g, " ")}</strong> targeting{" "}
                <strong>{result.brand_check.impersonated_brand}</strong>.
              </div>
            ) : (
              <p className="text-xs text-slate-400">No typosquatting or brand-impersonation patterns detected against our tracked brand list.</p>
            )}
            {result.brand_check.findings.length > 0 && (
              <ul className="space-y-1 text-xs text-slate-300">
                {result.brand_check.findings.map((f, i) => (
                  <li key={i}>• {f}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {result.whois_info && (
          <div className="glass-panel rounded-2xl p-6 space-y-3">
            <h3 className="flex items-center gap-2 text-base font-semibold text-white">
              <Calendar className="h-5 w-5 text-cyan-400" />
              Domain Age (ICANN RDAP)
            </h3>
            {result.whois_info.status === "available" ? (
              <div className="space-y-2 text-xs">
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
                  <p className="text-slate-400">Estimated Age</p>
                  <p className="mt-0.5 font-mono text-lg font-bold text-white">
                    {result.whois_info.domain_age_days !== null
                      ? result.whois_info.domain_age_days >= 365
                        ? `${(result.whois_info.domain_age_days / 365).toFixed(1)} years (${result.whois_info.domain_age_days.toLocaleString()} days)`
                        : `${result.whois_info.domain_age_days} days`
                      : "Unknown"}
                  </p>
                </div>
                {result.whois_info.created_date && (
                  <p className="text-slate-400">
                    Registered: <span className="text-slate-200">{new Date(result.whois_info.created_date).toLocaleDateString()}</span>
                  </p>
                )}
                {result.whois_info.registrar && (
                  <p className="text-slate-400">
                    Registrar: <span className="text-slate-200">{result.whois_info.registrar}</span>
                  </p>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                {result.whois_info.notes[0] ?? "RDAP domain age unavailable for this extension."}
              </p>
            )}
          </div>
        )}

        {result.content_analysis && (
          <div className="glass-panel rounded-2xl p-6 space-y-3">
            <h3 className="flex items-center gap-2 text-base font-semibold text-white">
              <FileSearch className="h-5 w-5 text-cyan-400" />
              Content &amp; Behavior Scan
            </h3>
            <div className="flex flex-wrap gap-2 text-[11px]">
              <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 uppercase text-slate-200">
                {result.content_analysis.status}
              </span>
              {result.content_analysis.http_status && (
                <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 font-mono text-slate-300">
                  HTTP {result.content_analysis.http_status}
                </span>
              )}
              {result.content_analysis.total_links > 0 && (
                <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 font-mono text-slate-300">
                  Dead links: {result.content_analysis.dead_links}/{result.content_analysis.total_links}
                </span>
              )}
            </div>
            {result.content_analysis.page_title && (
              <p className="truncate text-xs text-slate-300">
                Title: <span className="text-white">{result.content_analysis.page_title}</span>
              </p>
            )}
            {result.content_analysis.findings.length > 0 ? (
              <ul className="space-y-1 text-xs text-amber-200/90">
                {result.content_analysis.findings.map((f, i) => (
                  <li key={i}>• {f}</li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-400">
                {result.content_analysis.status === "analyzed"
                  ? "No urgency, sensitive credential, suspicious payment, or dead-link red flags detected in static HTML."
                  : result.content_analysis.notes[0] ?? "Static HTML scan unavailable."}
              </p>
            )}
          </div>
        )}
      </div>

      {/* Manual Independent Verification Tools */}
      {result.verification_links && (
        <div className="glass-panel rounded-2xl p-6 space-y-3">
          <h3 className="text-base font-semibold text-white">Independent Verification Tools</h3>
          <p className="text-xs text-slate-400">
            Cross-check this domain safely on third-party reputation and registry tools (links open the verification service, never the submitted site):
          </p>
          <div className="flex flex-wrap gap-2.5 text-xs">
            {[
              { label: "ICANN Domain Lookup", href: result.verification_links.icann_lookup },
              { label: "Google Safe Browsing Report", href: result.verification_links.google_safe_browsing_report },
              { label: "VirusTotal Report", href: result.verification_links.virustotal_search },
              { label: "Search Official Site", href: result.verification_links.search_engine_verify },
            ].map((link) => (
              <a
                key={link.label}
                href={link.href}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-3.5 py-2 font-medium text-cyan-200 hover:border-cyan-500/50 hover:text-white"
              >
                {link.label} <ExternalLink className="h-3.5 w-3.5" />
              </a>
            ))}
          </div>
        </div>
      )}

      {/* Reasons & Precautions */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="glass-panel rounded-2xl p-6">
          <h3 className="mb-4 flex items-center gap-2 text-base font-semibold text-white">
            <ShieldAlert className="h-5 w-5 text-cyan-400" />
            Contributing Signals &amp; Reasons
          </h3>
          <ul className="space-y-2.5 text-sm text-slate-300">
            {result.reasons.map((reason, idx) => (
              <li key={idx} className="flex items-start gap-2.5 rounded-lg bg-slate-900/60 p-3 border border-slate-800/80">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                <span>{reason}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="glass-panel rounded-2xl p-6">
          <h3 className="mb-4 flex items-center gap-2 text-base font-semibold text-white">
            <CheckCircle2 className="h-5 w-5 text-emerald-400" />
            Recommended Precautions
          </h3>
          <ul className="space-y-2.5 text-sm text-slate-300">
            {result.recommendations.map((rec, idx) => (
              <li key={idx} className="flex items-start gap-2.5 rounded-lg bg-slate-900/60 p-3 border border-slate-800/80">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Feature Contributions Chart */}
      <div className="glass-panel rounded-2xl p-6">
        <div className="mb-4 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <h3 className="text-base font-semibold text-white">Top Feature Contributions (Explainable AI)</h3>
          <span className="text-xs text-slate-400">Positive = pushes toward phishing risk · Negative = pushes toward legitimate</span>
        </div>
        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={topContribs} layout="vertical" margin={{ left: 24, right: 24, top: 8, bottom: 8 }}>
              <XAxis type="number" stroke="#94a3b8" fontSize={11} />
              <YAxis dataKey="name" type="category" width={165} stroke="#cbd5e1" fontSize={11} />
              <Tooltip
                contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "10px", fontSize: "12px" }}
                formatter={(value: number) => [value.toFixed(4), "Contribution"]}
              />
              <Bar dataKey="contribution" radius={[4, 4, 4, 4]}>
                {topContribs.map((entry, idx) => (
                  <Cell key={idx} fill={entry.contribution >= 0 ? "#f43f5e" : "#10b981"} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Domain Info & Threat Intel */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="glass-panel rounded-2xl p-6 space-y-4">
          <h3 className="flex items-center gap-2 text-base font-semibold text-white">
            <Globe className="h-5 w-5 text-cyan-400" />
            Passive Domain &amp; TLS Analysis
          </h3>
          <div className="grid grid-cols-2 gap-3 text-sm">
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-xs text-slate-400">Registered Domain</p>
              <p className="mt-0.5 break-all font-mono text-slate-200">{result.domain_info.registered_domain}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-xs text-slate-400">DNS Status</p>
              <p className="mt-0.5 font-medium capitalize text-slate-200">{result.domain_info.dns_status}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="flex items-center gap-1 text-xs text-slate-400">
                <Lock className="h-3 w-3" /> TLS Certificate
              </p>
              <p className="mt-0.5 font-medium capitalize text-slate-200">{result.domain_info.tls_status}</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
              <p className="text-xs text-slate-400">Issuer</p>
              <p className="mt-0.5 truncate text-slate-200">{result.domain_info.tls_issuer ?? "Unavailable"}</p>
            </div>
          </div>
          {result.domain_info.resolved_ips.length > 0 && (
            <div className="text-xs text-slate-400">
              Resolved IPs: <span className="font-mono text-slate-200">{result.domain_info.resolved_ips.join(", ")}</span>
            </div>
          )}
          {result.domain_info.notes.length > 0 && (
            <ul className="space-y-1 text-xs text-amber-200/90">
              {result.domain_info.notes.map((n, i) => (
                <li key={i}>• {n}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="glass-panel rounded-2xl p-6 space-y-4">
          <h3 className="text-base font-semibold text-white">Threat Intelligence Providers</h3>
          <div className="space-y-3">
            {result.threat_intel.map((ti, idx) => (
              <div key={idx} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium capitalize text-white">{ti.provider.replace(/_/g, " ")}</span>
                  <span className={`rounded-full border px-2.5 py-0.5 text-xs font-medium uppercase ${TI_STYLE[ti.match_status] ?? TI_STYLE.unavailable}`}>
                    {ti.match_status}
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-300">{ti.detail}</p>
                <p className="mt-1 text-[11px] text-slate-500">Checked: {new Date(ti.checked_at).toLocaleString()}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Full Feature Table */}
      <details className="glass-panel rounded-2xl p-6">
        <summary className="cursor-pointer text-sm font-semibold text-cyan-300 hover:text-cyan-200">
          Inspect all {result.features.length} extracted lexical features
        </summary>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="pb-2 pr-4">Feature</th>
                <th className="pb-2 pr-4">Value</th>
                <th className="pb-2 pr-4">Contribution</th>
                <th className="pb-2">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {result.features.map((f) => (
                <tr key={f.name}>
                  <td className="py-2 pr-4 font-mono text-slate-200">{f.name}</td>
                  <td className="py-2 pr-4 font-mono text-cyan-300">{f.value}</td>
                  <td
                    className={`py-2 pr-4 font-mono ${
                      (f.contribution ?? 0) > 0.005
                        ? "text-rose-300"
                        : (f.contribution ?? 0) < -0.005
                        ? "text-emerald-300"
                        : "text-slate-400"
                    }`}
                  >
                    {f.contribution !== null ? f.contribution.toFixed(4) : "—"}
                  </td>
                  <td className="py-2 text-slate-400">{f.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>

      {/* Security Disclaimer */}
      <div className="flex items-start gap-3 rounded-xl border border-amber-500/25 bg-amber-500/10 p-4 text-xs text-amber-100/90">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
        <p>{result.disclaimer}</p>
      </div>
    </div>
  );
}
