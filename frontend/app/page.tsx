"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { motion } from "framer-motion";
import {
  AlertTriangle,
  ArrowRight,
  Calendar,
  CheckCircle2,
  ChevronRight,
  Cpu,
  FileSearch,
  Loader2,
  Lock,
  Search,
  ShieldAlert,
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
    <div className="overflow-x-clip">
      {/* Pathio-Inspired Airy Sky-Blue Hero Canvas */}
      <section className="relative pt-14 pb-20 sm:pt-20 sm:pb-28 px-4 sm:px-6">
        {/* Soft luminous sky-blue gradient backdrop */}
        <div
          className="pointer-events-none absolute inset-0 -z-10"
          style={{
            background:
              "radial-gradient(ellipse 90% 65% at 50% 100%, rgba(125, 196, 255, 0.58) 0%, rgba(191, 226, 255, 0.42) 38%, rgba(255, 255, 255, 1) 76%)",
          }}
        />
        {/* Subtle concentric rings */}
        <div className="pointer-events-none absolute left-1/2 bottom-0 -translate-x-1/2 translate-y-1/3 h-[560px] w-[560px] rounded-full border border-sky-400/20 -z-10" />
        <div className="pointer-events-none absolute left-1/2 bottom-0 -translate-x-1/2 translate-y-1/3 h-[800px] w-[800px] rounded-full border border-sky-400/15 -z-10" />

        <div className="mx-auto max-w-4xl text-center">
          {/* Status Pill */}
          <motion.div
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3 }}
            className="inline-flex items-center gap-2 rounded-full border border-slate-200 bg-white/90 px-4 py-1.5 text-xs font-medium text-slate-600 shadow-sm backdrop-blur"
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                health?.model_available ? "bg-emerald-500" : "bg-amber-500"
              }`}
            />
            {health?.model_available
              ? `Live Engine · ${health.model_name?.replace(/_/g, " ").toUpperCase()} v${health.model_version}`
              : "AI-Powered Phishing & Website Verification"}
          </motion.div>

          {/* Bold Tight-Tracked Headline */}
          <motion.h1
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, delay: 0.05 }}
            className="mt-6 text-4xl sm:text-6xl font-bold tracking-[-0.035em] text-slate-950 leading-[1.06]"
          >
            Don&apos;t trust every link.
            <span className="block">Verify before you visit.</span>
          </motion.h1>

          <motion.p
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, delay: 0.1 }}
            className="mx-auto mt-5 max-w-xl text-base text-slate-600 leading-relaxed"
          >
            The passive-first website scanner that respects your safety. Paste any URL and let
            explainable AI, typosquatting forensics, and content checks handle the rest.
          </motion.p>

          {/* Signature Black-Bordered Pill Scanner Bar */}
          <motion.form
            onSubmit={handleSubmit}
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, delay: 0.15 }}
            className="mx-auto mt-8 max-w-lg"
          >
            <div className="flex items-center rounded-full border-2 border-slate-900 bg-white p-1.5 shadow-lg shadow-sky-900/5 focus-within:ring-4 focus-within:ring-sky-200/70 transition">
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="Paste a website URL to scan..."
                className="flex-1 bg-transparent px-4 py-2 text-sm text-slate-900 placeholder-slate-400 outline-none font-mono"
                aria-label="Website URL to scan"
              />
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-full bg-slate-950 px-5 py-2.5 text-sm font-medium text-white hover:bg-slate-800 transition disabled:opacity-60"
              >
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : "Scan Website"}
              </button>
            </div>
            {error && <p className="mt-2 text-xs font-medium text-rose-600">{error}</p>}
            <div className="mt-4 flex items-center justify-center gap-2 text-xs text-slate-600">
              <ShieldCheck className="h-4 w-4 text-sky-600" />
              <span>3-pillar analysis · Zero JS execution · SSRF-protected</span>
            </div>
          </motion.form>
        </div>

        {/* Centered Preview Frame + Floating Tilted Signal Cards */}
        <div className="relative mx-auto mt-14 max-w-4xl">
          {/* Floating Left Top Card */}
          <motion.div
            initial={{ opacity: 0, x: -20, rotate: -6 }}
            animate={{ opacity: 1, x: 0, rotate: -5 }}
            transition={{ duration: 0.5, delay: 0.25 }}
            className="hidden md:block absolute -left-4 top-6 w-56 rounded-2xl border border-white/80 bg-white/95 p-4 shadow-xl shadow-sky-900/10 backdrop-blur"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-full bg-amber-100 text-amber-600 mb-2.5">
              <AlertTriangle className="h-4 w-4" />
            </div>
            <p className="text-sm font-semibold text-slate-900">Typosquatting Alert</p>
            <p className="mt-0.5 text-xs text-slate-500">
              Catches homoglyphs like amaz0n &amp; rnicrosoft
            </p>
          </motion.div>

          {/* Floating Left Bottom Card */}
          <motion.div
            initial={{ opacity: 0, x: -16, rotate: 6 }}
            animate={{ opacity: 1, x: 0, rotate: 5 }}
            transition={{ duration: 0.5, delay: 0.35 }}
            className="hidden md:block absolute left-10 -bottom-6 w-52 rounded-2xl border border-white/80 bg-white/95 p-3.5 shadow-xl shadow-sky-900/10 backdrop-blur"
          >
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-slate-900">Domain Age</p>
                <p className="text-[11px] text-slate-500">ICANN RDAP Lookup</p>
              </div>
              <Calendar className="h-4 w-4 text-sky-600" />
            </div>
          </motion.div>

          {/* Floating Right Top Card */}
          <motion.div
            initial={{ opacity: 0, x: 20, rotate: 6 }}
            animate={{ opacity: 1, x: 0, rotate: 5 }}
            transition={{ duration: 0.5, delay: 0.3 }}
            className="hidden md:block absolute -right-4 top-8 w-56 rounded-2xl border border-white/80 bg-white/95 p-4 shadow-xl shadow-sky-900/10 backdrop-blur"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-full bg-emerald-100 text-emerald-600 mb-2.5">
              <CheckCircle2 className="h-4 w-4" />
            </div>
            <p className="text-sm font-semibold text-slate-900">Verified TLS Chain</p>
            <p className="mt-0.5 text-xs text-slate-500">
              Validates CA trust &amp; flags expired certs
            </p>
          </motion.div>

          {/* Floating Right Bottom Card */}
          <motion.div
            initial={{ opacity: 0, x: 16, rotate: -5 }}
            animate={{ opacity: 1, x: 0, rotate: -4 }}
            transition={{ duration: 0.5, delay: 0.4 }}
            className="hidden md:block absolute right-10 -bottom-5 w-52 rounded-2xl border border-white/80 bg-white/95 p-3.5 shadow-xl shadow-sky-900/10 backdrop-blur"
          >
            <div className="flex items-center justify-between gap-2">
              <div>
                <p className="text-xs font-semibold text-slate-900">Passive Safe Mode</p>
                <p className="text-[11px] text-slate-500">SSRF &amp; redirect guarded</p>
              </div>
              <Lock className="h-4 w-4 text-sky-600 shrink-0" />
            </div>
          </motion.div>

          {/* Center Product Preview Frame */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5, delay: 0.2 }}
            className="mx-auto max-w-sm rounded-[2rem] border-[6px] border-slate-900 bg-gradient-to-b from-sky-50 to-white p-5 shadow-2xl shadow-sky-950/20"
          >
            <div className="flex items-center justify-between mb-5">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-full bg-slate-900 text-white">
                  <ShieldCheck className="h-4 w-4" />
                </div>
                <div className="text-left">
                  <p className="text-[10px] uppercase tracking-wider text-slate-400">Scanner Preview</p>
                  <p className="text-xs font-bold text-slate-900">Deception Scan v2</p>
                </div>
              </div>
              <Link
                href="/scanner"
                className="flex h-8 w-8 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                aria-label="Open Scanner"
              >
                <Search className="h-3.5 w-3.5" />
              </Link>
            </div>

            <div className="rounded-2xl bg-gradient-to-br from-sky-500 to-blue-600 p-3.5 text-white shadow-lg shadow-sky-500/25 space-y-2.5">
              <Link
                href="/scanner?url=https%3A%2F%2Fwww.amazon.in"
                className="flex items-center justify-between rounded-xl bg-white/15 px-3 py-2.5 backdrop-blur hover:bg-white/25 transition"
              >
                <div className="flex items-center gap-2.5 text-left">
                  <div className="flex h-8 w-8 items-center justify-center rounded-full bg-white text-emerald-600">
                    <CheckCircle2 className="h-4 w-4" />
                  </div>
                  <div>
                    <p className="text-xs font-semibold">amazon.in</p>
                    <p className="text-[10px] text-sky-100">Official domain · Low risk</p>
                  </div>
                </div>
                <ChevronRight className="h-4 w-4 text-white/80" />
              </Link>

              <Link
                href="/scanner?url=https%3A%2F%2Fpaypal.security-update.com"
                className="flex items-center justify-between rounded-xl bg-white/15 px-3 py-2.5 backdrop-blur hover:bg-white/25 transition"
              >
                <div className="flex items-center gap-2.5 text-left">
                  <div className="flex h-8 w-8 items-center justify-center rounded-full bg-white text-rose-600">
                    <ShieldAlert className="h-4 w-4" />
                  </div>
                  <div>
                    <p className="text-xs font-semibold">paypal.security-update.com</p>
                    <p className="text-[10px] text-sky-100">Impersonation · High risk</p>
                  </div>
                </div>
                <ChevronRight className="h-4 w-4 text-white/80" />
              </Link>
            </div>
          </motion.div>
        </div>
      </section>

      {/* Features Section */}
      <section id="features" className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
        <div className="text-center max-w-2xl mx-auto mb-12">
          <p className="text-xs font-semibold uppercase tracking-widest text-sky-600">Three Verification Pillars</p>
          <h2 className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight text-slate-900">
            Beyond simple URL string matching
          </h2>
          <p className="mt-2 text-sm text-slate-500">
            Every scan combines machine learning with real domain, content, and threat-intelligence checks.
          </p>
        </div>

        <div className="grid gap-6 md:grid-cols-3">
          {[
            {
              icon: Cpu,
              title: "URL & Typosquatting Forensics",
              desc: "Recognizes official brands vs. homoglyphs (amaz0n, rnicrosoft), edit-distance lookalikes, subdomain impersonation, risky TLDs, and XGBoost + SHAP.",
            },
            {
              icon: FileSearch,
              title: "Passive Content & Behavior",
              desc: "Inspects static HTML safely (no JS execution) for urgency pressure tactics, OTP/password/card prompts, external form actions, suspicious payments, and dead links.",
            },
            {
              icon: Lock,
              title: "RDAP Age, TLS & Threat Intel",
              desc: "Checks ICANN RDAP domain registration age, certifi-verified TLS certificates, and optional Google Safe Browsing, PhishTank & VirusTotal APIs.",
            },
          ].map(({ icon: Icon, title, desc }) => (
            <div key={title} className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm hover:shadow-md transition">
              <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-sky-50 text-sky-600 mb-4">
                <Icon className="h-5 w-5" />
              </div>
              <h3 className="text-base font-semibold text-slate-900">{title}</h3>
              <p className="mt-2 text-sm text-slate-600 leading-relaxed">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="bg-[#f4f6fa] border-y border-slate-200/80 py-20 px-4 sm:px-6">
        <div className="mx-auto max-w-6xl">
          <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 mb-10">
            <div>
              <p className="text-xs font-semibold uppercase tracking-widest text-sky-600">How it Works</p>
              <h2 className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight text-slate-900">
                Transparent, explainable verification
              </h2>
            </div>
            <Link
              href="/dashboard"
              className="inline-flex items-center gap-1.5 rounded-full bg-slate-900 px-5 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 transition w-fit"
            >
              Open Dashboard <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              { step: "01", title: "Normalize & Guard", body: "Strips bare trailing slashes, validates scheme, and blocks private/loopback IPs." },
              { step: "02", title: "Brand & ML Scoring", body: "Runs typosquatting checks plus 32 lexical features through XGBoost + SHAP." },
              { step: "03", title: "Content & Footprint", body: "Inspects static HTML, ICANN RDAP age, TLS chain, and optional reputation feeds." },
              { step: "04", title: "Explain & Persist", body: "Outputs risk score, confidence, verification links, and stores scan history." },
            ].map((item) => (
              <div key={item.step} className="rounded-2xl border border-slate-200 bg-white p-5 space-y-2 shadow-sm">
                <span className="font-mono text-xs font-bold text-sky-600">STEP {item.step}</span>
                <h3 className="text-sm font-semibold text-slate-900">{item.title}</h3>
                <p className="text-xs text-slate-600 leading-relaxed">{item.body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Clean Footer */}
      <footer className="bg-white py-10 px-4 sm:px-6 text-center text-xs text-slate-500">
        Deception Scan provides probabilistic risk assessments, never absolute security guarantees. HTTPS alone does not prove a website is legitimate.
      </footer>
    </div>
  );
}
