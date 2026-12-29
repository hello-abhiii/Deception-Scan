"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { motion } from "framer-motion";
import {
  Activity,
  ArrowRight,
  Cpu,
  Globe,
  Loader2,
  Lock,
  Search,
  ShieldCheck,
} from "lucide-react";
import { api } from "@/lib/api";
import type { HealthResponse } from "@/types/api";

export default function HomePage() {
  const router = useRouter();
  const [urlInput, setUrlInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);

  useEffect(() => {
    api
      .health()
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError("Please enter a website URL to scan.");
      return;
    }
    if (trimmed.length > 2048) {
      setError("URL exceeds maximum length (2048 characters).");
      return;
    }
    setSubmitting(true);
    router.push(`/scanner?url=${encodeURIComponent(trimmed)}`);
  }

  return (
    <div className="space-y-10 py-2">
      {/* Hero Section */}
      <motion.section
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.35 }}
        className="saas-card cyber-grid mx-auto rounded-3xl px-6 py-12 sm:px-12 text-center space-y-6"
      >
        <div className="inline-flex items-center gap-2 rounded-full border border-[#d8e19d] bg-[#f4f7df] px-4 py-1.5 text-xs font-medium text-[#526206]">
          <span
            className={`h-2 w-2 rounded-full ${
              health?.model_available ? "bg-[#748a0d]" : "bg-amber-500"
            }`}
          />
          {health?.model_available
            ? `Engine Online · ${health.model_name?.replace(/_/g, " ").toUpperCase()} v${health.model_version}`
            : health
            ? "Backend Online · ML Model Unavailable"
            : "Checking Engine Status..."}
        </div>

        <h1 className="mx-auto max-w-3xl text-3xl sm:text-5xl font-bold tracking-tight text-slate-900 leading-tight">
          Don&apos;t Trust Every Link.
          <span className="block text-[#6b7f0a]">Verify Before You Visit.</span>
        </h1>

        <p className="mx-auto max-w-2xl text-sm sm:text-base text-slate-600">
          Deception Scan performs multi-pillar phishing verification: URL &amp; typosquatting forensics,
          explainable ML scoring, safe passive HTML content checks, ICANN RDAP domain age, TLS validation,
          and modular threat intelligence.
        </p>

        {/* Central URL Scanner Input */}
        <form onSubmit={handleSubmit} className="mx-auto max-w-2xl pt-2">
          <div className="flex flex-col gap-2 rounded-2xl border border-slate-200 bg-white p-2 shadow-sm sm:flex-row sm:items-center focus-within:border-[#8ca214] focus-within:ring-2 focus-within:ring-[#8ca214]/20">
            <div className="flex flex-1 items-center gap-3 px-3">
              <Search className="h-5 w-5 shrink-0 text-slate-400" />
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://www.example.com"
                className="w-full bg-transparent py-2.5 text-sm sm:text-base text-slate-900 placeholder-slate-400 outline-none font-mono"
                aria-label="Website URL to scan"
              />
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#2e3b4e] px-6 py-3 text-sm font-semibold text-white transition hover:bg-[#232e3d] disabled:opacity-60"
            >
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Scan Website
            </button>
          </div>
          {error && <p className="mt-2 text-left text-xs font-medium text-rose-600">{error}</p>}
          <p className="mt-3 text-xs text-slate-500">
            Passive inspection only — URLs are never executed or rendered. All scores are risk assessments, not guarantees.
          </p>
        </form>

        <div className="flex flex-wrap justify-center gap-3 pt-1">
          <Link
            href="/dashboard"
            className="saas-pill inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            View Live Dashboard <ArrowRight className="h-3.5 w-3.5" />
          </Link>
          <Link
            href="/model-performance"
            className="saas-pill inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Inspect ML Evaluation <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </motion.section>

      {/* Feature Overview */}
      <section className="grid gap-5 md:grid-cols-3">
        {[
          {
            icon: Cpu,
            title: "URL & Typosquatting Forensics",
            desc: "Detects homoglyphs (amaz0n, rnicrosoft), edit-distance lookalikes, subdomain impersonation, risky TLDs, and runs XGBoost + SHAP.",
          },
          {
            icon: Lock,
            title: "Safe Content & Behavior Scan",
            desc: "SSRF-protected static HTML checks flag urgency tactics, OTP/password/card requests, external form actions, suspicious payments, and dead links.",
          },
          {
            icon: Activity,
            title: "Domain Age & Threat Intel",
            desc: "Checks ICANN RDAP domain registration age, certifi-verified TLS certificates, and optional Google Safe Browsing, PhishTank & VirusTotal APIs.",
          },
        ].map(({ icon: Icon, title, desc }) => (
          <div key={title} className="saas-card rounded-2xl p-6 space-y-3">
            <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-[#eef1f6] text-[#2e3b4e]">
              <Icon className="h-5 w-5" />
            </div>
            <h2 className="text-base font-semibold text-slate-900">{title}</h2>
            <p className="text-sm text-slate-600 leading-relaxed">{desc}</p>
          </div>
        ))}
      </section>

      {/* How It Works */}
      <section className="saas-card rounded-2xl p-6 sm:p-8 space-y-5">
        <div className="flex items-center gap-2">
          <Globe className="h-5 w-5 text-[#748a0d]" />
          <h2 className="text-base font-semibold text-slate-900">How Deception Scan Works</h2>
        </div>
        <div className="grid gap-4 sm:grid-cols-4">
          {[
            { step: "01", title: "Normalize & Validate", body: "Sanitizes scheme, host, port, and strips bare root slashes before parsing." },
            { step: "02", title: "Brand & ML Scoring", body: "Runs typosquatting checks plus 32 lexical features through XGBoost + SHAP." },
            { step: "03", title: "Content & Footprint", body: "Inspects static HTML, RDAP domain age, TLS chain, and optional threat feeds." },
            { step: "04", title: "Explain & Persist", body: "Produces a transparent multi-pillar breakdown saved to scan history." },
          ].map((item) => (
            <div key={item.step} className="rounded-xl border border-slate-100 bg-[#f8fafc] p-4 space-y-1.5">
              <span className="font-mono text-xs font-bold text-[#748a0d]">STEP {item.step}</span>
              <h3 className="text-sm font-semibold text-slate-900">{item.title}</h3>
              <p className="text-xs text-slate-600 leading-relaxed">{item.body}</p>
            </div>
          ))}
        </div>
      </section>

      <footer className="border-t border-slate-200 pt-5 text-center text-xs text-slate-500">
        Deception Scan never guarantees that any URL is safe. HTTPS alone does not prove legitimacy — always verify sensitive websites independently.
      </footer>
    </div>
  );
}
