import { Cpu, Lock, ShieldAlert } from "lucide-react";

export default function AboutPage() {
  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      <div className="space-y-1">
        <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-200 bg-white px-3 py-0.5 text-[11px] font-medium text-sky-700 shadow-sm">
          Architecture &amp; Safety
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-slate-950">Security &amp; Documentation</h1>
        <p className="text-sm text-slate-500">
          How Deception Scan analyzes websites across three verification pillars, SSRF safeguards, and limitations.
        </p>
      </div>

      <section className="pathio-surface rounded-3xl p-6 sm:p-7 space-y-3">
        <h2 className="flex items-center gap-2.5 text-base font-semibold text-slate-900">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-sky-50 text-sky-600">
            <Cpu className="h-4 w-4" />
          </div>
          Three-Pillar Detection Architecture
        </h2>
        <p className="text-sm text-slate-600 leading-relaxed">
          <strong>1. URL &amp; Brand Forensics:</strong> Checks registered domain (eTLD+1) against tracked official brands,
          detects homoglyphs (e.g., <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">amaz0n.com</code>,{" "}
          <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">rnicrosoft.com</code>), edit-distance typosquatting,
          subdomain impersonation, risky TLDs, and runs 32 lexical features through XGBoost + SHAP.
        </p>
        <p className="text-sm text-slate-600 leading-relaxed">
          <strong>2. Passive Content &amp; Behavior:</strong> Safely inspects static HTML (no JS execution, 512 KB cap)
          for urgency tactics, OTP/PIN/password/card requests, external form action targets, irreversible payment mentions,
          dead links, and page-title vs. domain mismatches.
        </p>
        <p className="text-sm text-slate-600 leading-relaxed">
          <strong>3. Technical Footprint:</strong> Queries free ICANN RDAP for domain age, verifies TLS certificates via{" "}
          <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">certifi</code>, checks DNS records, and integrates optional
          Google Safe Browsing, PhishTank, and VirusTotal APIs.
        </p>
      </section>

      <section className="pathio-surface rounded-3xl p-6 sm:p-7 space-y-3">
        <h2 className="flex items-center gap-2.5 text-base font-semibold text-slate-900">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-emerald-50 text-emerald-600">
            <Lock className="h-4 w-4" />
          </div>
          Security &amp; SSRF Safeguards
        </h2>
        <ul className="space-y-2 text-sm text-slate-600">
          <li>• Never executes JavaScript, renders pages in a browser, or submits credentials/cookies.</li>
          <li>• Blocks localhost, loopback, private, link-local, multicast, and reserved IP ranges on every lookup and redirect hop.</li>
          <li>• API keys live strictly in backend environment variables and are never sent to the frontend.</li>
          <li>• SQLAlchemy ORM parameterized queries and per-client rate limiting protect all endpoints.</li>
        </ul>
      </section>

      <section className="pathio-surface rounded-3xl p-6 sm:p-7 space-y-3 border-amber-200">
        <h2 className="flex items-center gap-2.5 text-base font-semibold text-slate-900">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-amber-50 text-amber-600">
            <ShieldAlert className="h-4 w-4" />
          </div>
          Limitations &amp; Responsible Use
        </h2>
        <ul className="space-y-2 text-sm text-slate-600">
          <li>• HTTPS / padlock only indicates encrypted transport — scammers also use HTTPS.</li>
          <li>• Sites with strict bot protection may block passive HTML checks; blocked fetches are marked unavailable, never safe.</li>
          <li>• Automated detection can produce false positives and false negatives — always verify sensitive links independently.</li>
        </ul>
      </section>
    </div>
  );
}
