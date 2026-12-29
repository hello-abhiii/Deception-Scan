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
  match: "bg-rose-50 text-rose-700 border-rose-200",
  clean: "bg-emerald-50 text-emerald-700 border-emerald-200",
  unavailable: "bg-slate-100 text-slate-600 border-slate-200",
  error: "bg-amber-50 text-amber-700 border-amber-200",
};

export function ScanResultView({ result }: { result: ScanResult }) {
  const topContribs = result.features
    .slice(0, 10)
    .map((f) => ({
      name: f.name.replace(/_/g, " "),
      contribution: Number((f.contribution ?? 0).toFixed(4)),
    }))
    .reverse();

  return (
    <div className="space-y-6">
      {/* Primary Verdict Card */}
      <div className="pathio-surface rounded-3xl p-6 sm:p-7">
        <div className="flex flex-col gap-5 md:flex-row md:items-start md:justify-between">
          <div className="min-w-0 flex-1 space-y-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <RiskBadge classification={result.classification} />
              <span className="rounded-full border border-slate-200 bg-slate-50 px-3 py-1 font-mono text-xs text-slate-600">
                Scan #{result.id}
              </span>
              <span className="inline-flex items-center gap-1 text-xs text-slate-500">
                <Clock className="h-3.5 w-3.5" />
                {new Date(result.created_at).toLocaleString()}
              </span>
            </div>

            <div className="break-all font-mono text-base sm:text-lg font-bold text-slate-950">
              {result.submitted_url}
            </div>
            {result.normalized_url !== result.submitted_url && (
              <p className="break-all text-xs text-slate-500">
                Normalized: <span className="font-mono text-slate-700">{result.normalized_url}</span>
              </p>
            )}
            <p className="text-sm text-slate-600 leading-relaxed">{result.explanation_summary}</p>
          </div>

          {/* Risk vs Confidence clearly separated */}
          <div className="grid grid-cols-2 gap-3 sm:min-w-[270px]">
            <div className="rounded-2xl border border-slate-100 bg-gradient-to-b from-sky-50/70 to-white p-4 text-center">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">Risk Score</p>
              <p className="mt-1 font-mono text-3xl font-bold text-slate-950">{result.risk_score}</p>
              <p className="text-[11px] text-slate-400">0–100 scale</p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-gradient-to-b from-sky-50/70 to-white p-4 text-center">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">Confidence</p>
              <p className="mt-1 font-mono text-3xl font-bold text-sky-600">
                {(result.model_confidence * 100).toFixed(1)}%
              </p>
              <p className="text-[11px] text-slate-400">ML certainty</p>
            </div>
          </div>
        </div>

        <div className="mt-5">
          <RiskScoreBar score={result.risk_score} classification={result.classification} />
        </div>

        <div className="mt-4 flex flex-wrap gap-4 border-t border-slate-100 pt-4 text-xs text-slate-500">
          <span className="inline-flex items-center gap-1.5">
            <Cpu className="h-3.5 w-3.5 text-sky-600" />
            Method: <strong className="text-slate-800">{result.detection_method}</strong>
          </span>
          <span>
            Model Version: <strong className="font-mono text-slate-800">{result.model_version}</strong>
          </span>
          <span>
            Raw ML P(phishing): <strong className="font-mono text-slate-800">{(result.ml_probability * 100).toFixed(2)}%</strong>
          </span>
        </div>
      </div>

      {/* Multi-Pillar Score Breakdown */}
      {result.pillar_scores && (
        <div className="pathio-surface rounded-3xl p-6">
          <h3 className="mb-4 text-sm font-semibold text-slate-900">Multi-Pillar Risk Breakdown</h3>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5 text-xs">
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-4">
              <p className="text-slate-500">URL / ML Score</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-950">{result.pillar_scores.url_ml_score}</p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-4">
              <p className="text-slate-500">Typosquat / Brand</p>
              <p className={`mt-1 font-mono text-2xl font-bold ${result.pillar_scores.typosquat_adjustment > 0 ? "text-rose-600" : "text-emerald-600"}`}>
                +{result.pillar_scores.typosquat_adjustment}
              </p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-4">
              <p className="text-slate-500">Content &amp; Behavior</p>
              <p className={`mt-1 font-mono text-2xl font-bold ${result.pillar_scores.content_score > 0 ? "text-amber-600" : "text-emerald-600"}`}>
                +{result.pillar_scores.content_score}
              </p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-4">
              <p className="text-slate-500">Domain Age (RDAP)</p>
              <p
                className={`mt-1 font-mono text-2xl font-bold ${
                  result.pillar_scores.domain_age_adjustment > 0
                    ? "text-rose-600"
                    : result.pillar_scores.domain_age_adjustment < 0
                    ? "text-emerald-600"
                    : "text-slate-700"
                }`}
              >
                {result.pillar_scores.domain_age_adjustment > 0
                  ? `+${result.pillar_scores.domain_age_adjustment}`
                  : result.pillar_scores.domain_age_adjustment}
              </p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-4">
              <p className="text-slate-500">TLS / DNS / @</p>
              <p className={`mt-1 font-mono text-2xl font-bold ${result.pillar_scores.tls_dns_adjustment > 0 ? "text-rose-600" : "text-emerald-600"}`}>
                +{result.pillar_scores.tls_dns_adjustment}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Brand/Typosquat + Domain Age + Content Analysis */}
      <div className="grid gap-6 lg:grid-cols-3">
        {result.brand_check && (
          <div className="pathio-surface rounded-3xl p-6 space-y-3">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <div className={`flex h-8 w-8 items-center justify-center rounded-xl ${result.brand_check.impersonated_brand ? "bg-rose-50 text-rose-600" : "bg-sky-50 text-sky-600"}`}>
                <ShieldCheck className="h-4 w-4" />
              </div>
              URL &amp; Brand Forensics
            </h3>
            {result.brand_check.is_official_brand_domain ? (
              <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
                Official registered domain matched for <strong>{result.brand_check.matched_official_brand}</strong>.
              </div>
            ) : result.brand_check.impersonated_brand ? (
              <div className="rounded-2xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-700">
                Possible <strong>{result.brand_check.attack_type?.replace(/_/g, " ")}</strong> targeting{" "}
                <strong>{result.brand_check.impersonated_brand}</strong>.
              </div>
            ) : (
              <p className="text-xs text-slate-500">No typosquatting or brand-impersonation patterns detected against tracked brands.</p>
            )}
            {result.brand_check.findings.length > 0 && (
              <ul className="space-y-1 text-xs text-slate-600">
                {result.brand_check.findings.map((f, i) => (
                  <li key={i}>• {f}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {result.whois_info && (
          <div className="pathio-surface rounded-3xl p-6 space-y-3">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-sky-50 text-sky-600">
                <Calendar className="h-4 w-4" />
              </div>
              Domain Age (ICANN RDAP)
            </h3>
            {result.whois_info.status === "available" ? (
              <div className="space-y-2 text-xs">
                <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
                  <p className="text-slate-500">Estimated Age</p>
                  <p className="mt-0.5 font-mono text-lg font-bold text-slate-900">
                    {result.whois_info.domain_age_days !== null
                      ? result.whois_info.domain_age_days >= 365
                        ? `${(result.whois_info.domain_age_days / 365).toFixed(1)} years (${result.whois_info.domain_age_days.toLocaleString()} days)`
                        : `${result.whois_info.domain_age_days} days`
                      : "Unknown"}
                  </p>
                </div>
                {result.whois_info.created_date && (
                  <p className="text-slate-500">
                    Registered: <span className="font-medium text-slate-800">{new Date(result.whois_info.created_date).toLocaleDateString()}</span>
                  </p>
                )}
                {result.whois_info.registrar && (
                  <p className="text-slate-500">
                    Registrar: <span className="font-medium text-slate-800">{result.whois_info.registrar}</span>
                  </p>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                {result.whois_info.notes[0] ?? "RDAP domain age unavailable for this extension."}
              </p>
            )}
          </div>
        )}

        {result.content_analysis && (
          <div className="pathio-surface rounded-3xl p-6 space-y-3">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-sky-50 text-sky-600">
                <FileSearch className="h-4 w-4" />
              </div>
              Content &amp; Behavior Scan
            </h3>
            <div className="flex flex-wrap gap-1.5 text-[11px]">
              <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 uppercase font-medium text-slate-700">
                {result.content_analysis.status}
              </span>
              {result.content_analysis.http_status && (
                <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 font-mono text-slate-600">
                  HTTP {result.content_analysis.http_status}
                </span>
              )}
              {result.content_analysis.total_links > 0 && (
                <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 font-mono text-slate-600">
                  Dead links: {result.content_analysis.dead_links}/{result.content_analysis.total_links}
                </span>
              )}
            </div>
            {result.content_analysis.page_title && (
              <p className="truncate text-xs text-slate-500">
                Title: <span className="font-medium text-slate-900">{result.content_analysis.page_title}</span>
              </p>
            )}
            {result.content_analysis.findings.length > 0 ? (
              <ul className="space-y-1 text-xs text-amber-800">
                {result.content_analysis.findings.map((f, i) => (
                  <li key={i}>• {f}</li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500">
                {result.content_analysis.status === "analyzed"
                  ? "No urgency, sensitive credential, suspicious payment, or dead-link red flags detected in static HTML."
                  : result.content_analysis.notes[0] ?? "Static HTML scan unavailable."}
              </p>
            )}
          </div>
        )}
      </div>

      {/* Independent Verification Links */}
      {result.verification_links && (
        <div className="pathio-surface rounded-3xl p-6 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900">Independent Verification Tools</h3>
          <p className="text-xs text-slate-500">
            Cross-check safely on third-party tools (these links open the verification service, never the submitted site):
          </p>
          <div className="flex flex-wrap gap-2 text-xs">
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
                className="pathio-pill inline-flex items-center gap-1.5 rounded-full px-4 py-2 font-medium text-slate-700 hover:bg-sky-50 hover:text-sky-700 transition"
              >
                {link.label} <ExternalLink className="h-3.5 w-3.5 text-slate-400" />
              </a>
            ))}
          </div>
        </div>
      )}

      {/* Reasons & Precautions */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="pathio-surface rounded-3xl p-6">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-900">
            <ShieldAlert className="h-4 w-4 text-amber-500" />
            Contributing Signals &amp; Reasons
          </h3>
          <ul className="space-y-2 text-xs text-slate-700">
            {result.reasons.map((reason, idx) => (
              <li key={idx} className="flex items-start gap-2.5 rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
                <span>{reason}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="pathio-surface rounded-3xl p-6">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-900">
            <CheckCircle2 className="h-4 w-4 text-emerald-500" />
            Recommended Precautions
          </h3>
          <ul className="space-y-2 text-xs text-slate-700">
            {result.recommendations.map((rec, idx) => (
              <li key={idx} className="flex items-start gap-2.5 rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Feature Contributions Chart */}
      <div className="pathio-surface rounded-3xl p-6">
        <div className="mb-4 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <h3 className="text-sm font-semibold text-slate-900">Top Feature Contributions (SHAP Explainability)</h3>
          <span className="text-xs text-slate-500">Rose = pushes toward phishing · Sky = pushes toward legitimate</span>
        </div>
        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={topContribs} layout="vertical" margin={{ left: 24, right: 24, top: 8, bottom: 8 }}>
              <XAxis type="number" stroke="#64748b" fontSize={11} />
              <YAxis dataKey="name" type="category" width={165} stroke="#334155" fontSize={11} />
              <Tooltip
                contentStyle={{ backgroundColor: "#ffffff", border: "1px solid #e2e8f0", borderRadius: "12px", fontSize: "12px" }}
                formatter={(value: number) => [value.toFixed(4), "Contribution"]}
              />
              <Bar dataKey="contribution" radius={[6, 6, 6, 6]}>
                {topContribs.map((entry, idx) => (
                  <Cell key={idx} fill={entry.contribution >= 0 ? "#f43f5e" : "#0ea5e9"} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Domain Info & Threat Intel */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="pathio-surface rounded-3xl p-6 space-y-4">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Globe className="h-4 w-4 text-sky-600" />
            Passive Domain &amp; TLS Analysis
          </h3>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
              <p className="text-slate-500">Registered Domain</p>
              <p className="mt-0.5 break-all font-mono font-medium text-slate-900">{result.domain_info.registered_domain}</p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
              <p className="text-slate-500">DNS Status</p>
              <p className="mt-0.5 font-medium capitalize text-slate-900">{result.domain_info.dns_status}</p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
              <p className="flex items-center gap-1 text-slate-500">
                <Lock className="h-3 w-3" /> TLS Certificate
              </p>
              <p className="mt-0.5 font-medium capitalize text-slate-900">{result.domain_info.tls_status}</p>
            </div>
            <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
              <p className="text-slate-500">Issuer</p>
              <p className="mt-0.5 truncate font-medium text-slate-900">{result.domain_info.tls_issuer ?? "Unavailable"}</p>
            </div>
          </div>
          {result.domain_info.resolved_ips.length > 0 && (
            <p className="text-xs text-slate-500">
              Resolved IPs: <span className="font-mono text-slate-800">{result.domain_info.resolved_ips.join(", ")}</span>
            </p>
          )}
          {result.domain_info.notes.length > 0 && (
            <ul className="space-y-1 text-xs text-amber-700">
              {result.domain_info.notes.map((n, i) => (
                <li key={i}>• {n}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="pathio-surface rounded-3xl p-6 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900">Threat Intelligence Providers</h3>
          {result.threat_intel.map((ti, idx) => (
            <div key={idx} className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold capitalize text-slate-900">{ti.provider.replace(/_/g, " ")}</span>
                <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold uppercase ${TI_STYLE[ti.match_status] ?? TI_STYLE.unavailable}`}>
                  {ti.match_status}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-600">{ti.detail}</p>
              <p className="mt-1 text-[11px] text-slate-400">Checked: {new Date(ti.checked_at).toLocaleString()}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Full Feature Table */}
      <details className="pathio-surface rounded-3xl p-6">
        <summary className="cursor-pointer text-xs font-semibold text-sky-700 hover:underline">
          Inspect all {result.features.length} extracted lexical features
        </summary>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="pb-2 pr-4">Feature</th>
                <th className="pb-2 pr-4">Value</th>
                <th className="pb-2 pr-4">Contribution</th>
                <th className="pb-2">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {result.features.map((f) => (
                <tr key={f.name}>
                  <td className="py-2 pr-4 font-mono text-slate-800">{f.name}</td>
                  <td className="py-2 pr-4 font-mono font-semibold text-slate-950">{f.value}</td>
                  <td
                    className={`py-2 pr-4 font-mono ${
                      (f.contribution ?? 0) > 0.005
                        ? "text-rose-600"
                        : (f.contribution ?? 0) < -0.005
                        ? "text-sky-600"
                        : "text-slate-400"
                    }`}
                  >
                    {f.contribution !== null ? f.contribution.toFixed(4) : "—"}
                  </td>
                  <td className="py-2 text-slate-500">{f.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>

      {/* Disclaimer */}
      <div className="flex items-start gap-3 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
        <p>{result.disclaimer}</p>
      </div>
    </div>
  );
}
