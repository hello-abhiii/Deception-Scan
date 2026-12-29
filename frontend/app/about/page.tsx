import { BookOpen, Cpu, Lock, ShieldAlert } from "lucide-react";

export default function AboutPage() {
  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
          <BookOpen className="h-6 w-6 text-cyan-400" />
          About &amp; Documentation
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          How Deception Scan analyzes URLs, its machine learning pipeline, security safeguards, and known limitations.
        </p>
      </div>

      <section className="glass-panel rounded-2xl p-6 space-y-3">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <Cpu className="h-5 w-5 text-cyan-400" />
          Machine Learning Pipeline
        </h2>
        <p className="text-sm text-slate-300 leading-relaxed">
          Deception Scan trains and compares Logistic Regression, Random Forest, HistGradientBoosting, and XGBoost on
          the public <strong>PhiUSIIL Phishing URL Dataset</strong> (UCI Machine Learning Repository ID 967, CC BY 4.0).
          Only the raw URL and normalized label (1 = phishing, 0 = legitimate) are used.
        </p>
        <p className="text-sm text-slate-300 leading-relaxed">
          Exact normalized duplicates are removed and train/test splitting uses <strong>StratifiedGroupKFold</strong> grouped
          by registered domain (eTLD+1), preventing the same domain from appearing in both sets. The exact same 32-feature
          extractor module runs during both offline training and live API inference.
        </p>
      </section>

      <section className="glass-panel rounded-2xl p-6 space-y-3">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <Lock className="h-5 w-5 text-emerald-400" />
          Security &amp; SSRF Safeguards
        </h2>
        <ul className="space-y-2 text-sm text-slate-300">
          <li>• Submitted URLs are never opened, rendered, or executed server-side.</li>
          <li>• Passive DNS and TLS certificate inspections block localhost, loopback, private, link-local, multicast, and reserved IP ranges.</li>
          <li>• API keys for optional threat intelligence providers live strictly in backend environment variables.</li>
          <li>• Database queries use parameterized SQLAlchemy ORM operations to prevent SQL injection.</li>
          <li>• Per-client rate limiting and strict Pydantic input validation protect the scanning API.</li>
        </ul>
      </section>

      <section className="glass-panel rounded-2xl p-6 space-y-3 border-amber-500/25">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <ShieldAlert className="h-5 w-5 text-amber-400" />
          Limitations &amp; Responsible Use
        </h2>
        <ul className="space-y-2 text-sm text-slate-300">
          <li>• Lexical URL analysis alone cannot inspect webpage content, JavaScript behavior, or visual brand impersonation.</li>
          <li>• Compromised legitimate domains and newly registered phishing sites can evade URL-only models (false negatives).</li>
          <li>• Long legitimate links (e.g., cloud storage, tracking URLs, SSO callbacks) may trigger risk indicators (false positives).</li>
          <li>• Never rely on this tool as your sole security control or as an absolute guarantee that a website is safe.</li>
        </ul>
      </section>
    </div>
  );
}
