"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import {
  Activity,
  BarChart3,
  BookOpen,
  ChevronDown,
  History,
  LayoutDashboard,
  Menu,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react";

const PRIMARY_NAV = [
  { href: "/", label: "Overview", icon: Shield },
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/scanner", label: "URL Scanner", icon: Search },
  { href: "/history", label: "Scan History", icon: History },
];

const ENGINE_NAV = [
  { href: "/threat-intel", label: "Threat Intel", icon: Activity },
  { href: "/model-performance", label: "Model Metrics", icon: BarChart3 },
];

const SYSTEM_NAV = [
  { href: "/about", label: "About / Docs", icon: BookOpen },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [engineOpen, setEngineOpen] = useState(true);

  const isActive = (href: string) => (href === "/" ? pathname === "/" : pathname.startsWith(href));

  // Full-bleed Pathio-style marketing navbar on the landing page ("/")
  if (pathname === "/") {
    return (
      <div className="min-h-screen bg-white text-slate-900">
        <header className="sticky top-0 z-40 border-b border-slate-100/80 bg-white/85 backdrop-blur-md">
          <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
            <Link href="/" className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-sky-500 to-blue-600 text-white shadow-sm">
                <ShieldCheck className="h-4.5 w-4.5" />
              </div>
              <span className="text-base font-bold tracking-tight text-slate-900">DeceptionScan</span>
            </Link>

            <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600">
              <a href="#features" className="hover:text-slate-900 transition">Features</a>
              <a href="#how-it-works" className="hover:text-slate-900 transition">How it Works</a>
              <Link href="/model-performance" className="hover:text-slate-900 transition">ML Metrics</Link>
              <Link href="/about" className="hover:text-slate-900 transition">Security</Link>
            </nav>

            <div className="flex items-center gap-3">
              <Link
                href="/dashboard"
                className="hidden sm:inline-flex text-sm font-medium text-slate-700 hover:text-slate-900 transition"
              >
                Dashboard
              </Link>
              <Link
                href="/scanner"
                className="inline-flex items-center rounded-full bg-slate-900 px-5 py-2 text-sm font-medium text-white hover:bg-slate-800 transition shadow-sm"
              >
                Scan URL
              </Link>
            </div>
          </div>
        </header>
        <main>{children}</main>
      </div>
    );
  }

  const renderLink = (item: { href: string; label: string; icon: React.ComponentType<{ className?: string }> }, nested = false) => {
    const Icon = item.icon;
    const active = isActive(item.href);
    return (
      <Link
        key={item.href}
        href={item.href}
        onClick={() => setMobileOpen(false)}
        className={`flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm transition-colors ${
          nested ? "ml-3" : ""
        } ${
          active
            ? "bg-[#e8edf5] font-semibold text-slate-900"
            : "font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900"
        }`}
      >
        <Icon className={`h-[18px] w-[18px] shrink-0 ${active ? "text-slate-900" : "text-slate-500"}`} />
        {item.label}
      </Link>
    );
  };

  return (
    <div className="min-h-screen bg-[#f4f6fa] text-slate-900">
      {/* Crisp Top Header Bar (matching DataCops layout) */}
      <header className="sticky top-0 z-40 flex h-16 items-center justify-between border-b border-[#e6eaf2] bg-white px-4 sm:px-6">
        <div className="flex items-center gap-3">
          <button
            onClick={() => setMobileOpen((v) => !v)}
            className="rounded-lg border border-slate-200 p-2 text-slate-700 hover:bg-slate-50 lg:hidden"
            aria-label="Toggle navigation menu"
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
          <Link href="/" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[#748a0d] text-white shadow-sm">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <span className="text-lg font-bold tracking-tight text-[#5a6c06]">
              Deception<span className="text-slate-900">Scan</span>
            </span>
          </Link>
        </div>

        <div className="flex items-center gap-2.5">
          <Link
            href="/dashboard"
            className="hidden sm:inline-flex items-center gap-2 rounded-xl bg-[#eef1f6] px-4 py-2 text-sm font-medium text-slate-800 hover:bg-[#e2e7ef] transition"
          >
            <LayoutDashboard className="h-4 w-4 text-slate-700" />
            Dashboard
          </Link>
          <Link
            href="/scanner"
            className="inline-flex items-center gap-2 rounded-xl bg-[#2e3b4e] px-4 py-2 text-sm font-medium text-white hover:bg-[#232e3d] transition"
          >
            <Search className="h-4 w-4" />
            <span className="hidden sm:inline">Scan URL</span>
            <span className="sm:hidden">Scan</span>
          </Link>
        </div>
      </header>

      <div className="flex">
        {/* Desktop Sidebar */}
        <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:top-16 lg:bottom-0 lg:left-0 border-r border-[#e6eaf2] bg-white z-30">
          <nav className="flex-1 space-y-1 px-3 py-5 overflow-y-auto">
            {PRIMARY_NAV.map((item) => renderLink(item))}

            <div className="pt-3">
              <button
                onClick={() => setEngineOpen((v) => !v)}
                className="flex w-full items-center justify-between rounded-xl px-3.5 py-2.5 text-sm font-semibold text-slate-800 hover:bg-slate-100 transition"
              >
                <span className="flex items-center gap-3">
                  <Activity className="h-[18px] w-[18px] text-slate-700" />
                  Detection Engine
                </span>
                <ChevronDown
                  className={`h-4 w-4 text-slate-500 transition-transform ${engineOpen ? "rotate-180" : ""}`}
                />
              </button>
              {engineOpen && (
                <div className="mt-1 space-y-1 border-l border-slate-200 ml-5 pl-1">
                  {ENGINE_NAV.map((item) => renderLink(item, false))}
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-slate-100 mt-3 space-y-1">
              {SYSTEM_NAV.map((item) => renderLink(item))}
            </div>
          </nav>

          <div className="m-3 rounded-xl border border-slate-200 bg-[#f8fafc] p-3.5 text-xs text-slate-500 leading-relaxed">
            <p className="font-semibold text-slate-800 mb-1">Risk Assessment Only</p>
            Automated checks provide probabilistic signals, never absolute security guarantees.
          </div>
        </aside>

        {/* Mobile Drawer */}
        {mobileOpen && (
          <div className="lg:hidden fixed inset-x-0 top-16 z-40 border-b border-slate-200 bg-white px-4 py-4 shadow-lg">
            <nav className="grid grid-cols-2 gap-1.5">
              {[...PRIMARY_NAV, ...ENGINE_NAV, ...SYSTEM_NAV].map((item) => renderLink(item))}
            </nav>
          </div>
        )}

        {/* Main Workspace */}
        <main className="flex-1 lg:pl-64 min-w-0">
          <div className="mx-auto max-w-[1380px] px-4 py-6 sm:px-6 lg:px-8">{children}</div>
        </main>
      </div>
    </div>
  );
}
