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
    <div className="space-y-12 py-4 cyber-grid rounded-3xl">
      {/* Hero Section */}
      <motion.section
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4 }}
        className="mx-auto max-w-4xl pt-6 pb-4 text-center space-y-6"
      >
        <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-4 py-1.5 text-xs font-medium text-cyan-200">
          <span
            className={`h-2 w-2 rounded-full ${
              health?.model_available ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
            }`}
          />
          {health?.model_available
            ? `Engine Online · ${health.model_name?.replace(/_/g, " ").toUpperCase()} v${health.model_version}`
            : health
            ? "Backend Online · ML Model Unavailable"
            : "Checking Engine Status..."}
        </div>

        <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-white leading-tight">
          Don&apos;t Trust Every Link.
          <span className="block bg-gradient-to-r from-cyan-300 via-sky-400 to-indigo-400 bg-clip-text text-transparent">
            Verify Before You Visit.
          </span>
        </h1>

        <p className="mx-auto max-w-2xl text-base text-slate-300">
          Deception Scan evaluates suspicious URLs using a trained machine learning classifier, 32 lexical
          and structural signals, SHAP feature explanations, SSRF-safe passive DNS/TLS checks, and optional
          threat intelligence feeds.
        </p>

        {/* Central URL Scanner Form */}
        <form onSubmit={handleSubmit} className="mx-auto max-w-2xl pt-2">
          <div className="glass-panel flex flex-col gap-2 rounded-2xl p-2 sm:flex-row sm:items-center shadow-2xl border-cyan-500/25">
            <div className="flex flex-1 items-center gap-3 px-3">
              <Search className="h-5 w-5 shrink-0 text-cyan-400" />
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com/verify-account"
                className="w-full bg-transparent py-3 text-sm sm:text-base text-white placeholder-slate-500 outline-none font-mono"
                aria-label="Website URL to scan"
              />
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-sky-500 px-6 py-3 text-sm font-semibold text-slate-950 transition hover:from-cyan-400 hover:to-sky-400 disabled:opacity-60"
            >
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Scan Website
            </button>
          </div>
          {error && <p className="mt-2 text-left text-xs text-rose-400">{error}</p>}
          <p className="mt-3 text-xs text-slate-500">
            Passive assessment only — submitted URLs are never opened or executed. Results are risk estimates, not security guarantees.
          </p>
        </form>

        <div className="flex flex-wrap justify-center gap-3 pt-2">
          <Link
            href="/dashboard"
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-4 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
          >
            View Live Dashboard <ArrowRight className="h-3.5 w-3.5" />
          </Link>
          <Link
            href="/model-performance"
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-4 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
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
            title: "Explainable ML Pipeline",
            desc: "Trained on 235K+ deduplicated URLs (domain-grouped split with zero leakage). Every score lists the exact features driving the prediction.",
          },
          {
            icon: Lock,
            title: "SSRF-Protected Passive Checks",
            desc: "Inspects DNS records and TLS certificates safely while blocking localhost, private, link-local, and reserved IP ranges.",
          },
          {
            icon: Activity,
            title: "Modular Threat Intelligence",
            desc: "Supports optional Google Safe Browsing and PhishTank integrations with honest 'unavailable' states when keys are absent.",
          },
        ].map(({ icon: Icon, title, desc }) => (
          <div key={title} className="glass-panel rounded-2xl p-6 space-y-3">
            <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/15 border border-cyan-500/25 text-cyan-300">
              <Icon className="h-5 w-5" />
            </div>
            <h2 className="text-base font-semibold text-white">{title}</h2>
            <p className="text-sm text-slate-400 leading-relaxed">{desc}</p>
          </div>
        ))}
      </section>

      {/* How It Works */}
      <section className="glass-panel rounded-2xl p-6 sm:p-8 space-y-6">
        <div className="flex items-center gap-2">
          <Globe className="h-5 w-5 text-cyan-400" />
          <h2 className="text-lg font-semibold text-white">How Deception Scan Works</h2>
        </div>
        <div className="grid gap-4 sm:grid-cols-4">
          {[
            { step: "01", title: "Normalize & Validate", body: "Sanitizes scheme, host, port, and rejects malformed or oversized inputs." },
            { step: "02", title: "Extract 32 Signals", body: "Computes lexical entropy, subdomains, IP literals, punycode, shorteners, and keywords." },
            { step: "03", title: "ML + SHAP Scoring", body: "Runs the persisted model and attributes each feature's risk contribution." },
            { step: "04", title: "Report & Persist", body: "Combines passive DNS/TLS + optional threat intel and saves to scan history." },
          ].map((item) => (
            <div key={item.step} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1.5">
              <span className="font-mono text-xs font-bold text-cyan-400">STEP {item.step}</span>
              <h3 className="text-sm font-semibold text-white">{item.title}</h3>
              <p className="text-xs text-slate-400 leading-relaxed">{item.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Footer Disclaimer */}
      <footer className="border-t border-slate-800/80 pt-6 text-center text-xs text-slate-500">
        Deception Scan never guarantees that any URL is safe. Automated detections can produce false positives
        and false negatives — always verify sensitive websites independently.
      </footer>
    </div>
  );
}
