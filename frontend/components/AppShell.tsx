"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import {
  Activity,
  BarChart3,
  BookOpen,
  History,
  LayoutDashboard,
  Menu,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react";

const NAV_ITEMS = [
  { href: "/", label: "Home", icon: Shield },
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/scanner", label: "URL Scanner", icon: Search },
  { href: "/history", label: "Scan History", icon: History },
  { href: "/threat-intel", label: "Threat Intel", icon: Activity },
  { href: "/model-performance", label: "Model Metrics", icon: BarChart3 },
  { href: "/about", label: "About / Docs", icon: BookOpen },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-800/80 bg-[#070d1d]/95 backdrop-blur-xl z-30">
        <div className="flex items-center gap-3 px-5 py-6 border-b border-slate-800/80">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/20 to-indigo-500/20 border border-cyan-400/30">
            <ShieldCheck className="h-5 w-5 text-cyan-300" />
          </div>
          <div>
            <p className="text-sm font-bold tracking-wider text-white">DECEPTION SCAN</p>
            <p className="text-[11px] text-cyan-300/80">AI Phishing Detection</p>
          </div>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4 overflow-y-auto">
          {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
            return (
              <Link
                key={href}
                href={href}
                className={`flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-colors ${
                  active
                    ? "bg-cyan-500/15 text-cyan-200 border border-cyan-500/30"
                    : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {label}
              </Link>
            );
          })}
        </nav>

        <div className="m-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 text-xs text-slate-400">
          <p className="font-semibold text-slate-200 mb-1">Assessment Notice</p>
          Automated URL analysis provides probabilistic risk signals, not absolute security guarantees.
        </div>
      </aside>

      {/* Mobile Header */}
      <header className="lg:hidden sticky top-0 z-40 flex items-center justify-between border-b border-slate-800 bg-[#070d1d]/95 px-4 py-3 backdrop-blur-xl">
        <Link href="/" className="flex items-center gap-2.5">
          <ShieldCheck className="h-6 w-6 text-cyan-300" />
          <span className="text-sm font-bold tracking-wider text-white">DECEPTION SCAN</span>
        </Link>
        <button
          onClick={() => setMobileOpen((v) => !v)}
          className="rounded-lg border border-slate-700 p-2 text-slate-200"
          aria-label="Toggle navigation menu"
        >
          {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </header>

      {mobileOpen && (
        <div className="lg:hidden fixed inset-x-0 top-[57px] z-30 border-b border-slate-800 bg-[#070d1d] px-4 py-3 shadow-2xl">
          <nav className="grid grid-cols-2 gap-2">
            {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
              const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
              return (
                <Link
                  key={href}
                  href={href}
                  onClick={() => setMobileOpen(false)}
                  className={`flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium ${
                    active ? "bg-cyan-500/15 text-cyan-200 border border-cyan-500/30" : "text-slate-300 hover:bg-slate-800"
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  {label}
                </Link>
              );
            })}
          </nav>
        </div>
      )}

      {/* Main Content */}
      <main className="flex-1 lg:pl-64">
        <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">{children}</div>
      </main>
    </div>
  );
}
