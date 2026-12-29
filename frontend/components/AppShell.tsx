"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { Menu, Search, Settings, ShieldCheck, X } from "lucide-react";

const NAV_LINKS = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/history", label: "History" },
  { href: "/threat-intel", label: "Threat Intel" },
  { href: "/model-performance", label: "ML Metrics" },
  { href: "/about", label: "Security" },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const isHome = pathname === "/";

  const isActive = (href: string) =>
    href === "/" ? pathname === "/" : pathname.startsWith(href);

  return (
    <div className={`min-h-screen text-slate-900 ${isHome ? "bg-white" : "bg-[#f8fbff] pathio-hero-tint"}`}>
      {/* Unified Pathio-style Top Navbar across ALL pages */}
      <header className="sticky top-0 z-40 border-b border-slate-200/60 bg-white/85 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          {/* Brand */}
          <Link href="/" className="flex items-center gap-2.5 shrink-0">
            <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-sky-500 to-blue-600 text-white shadow-sm shadow-sky-500/25">
              <ShieldCheck className="h-[18px] w-[18px]" />
            </div>
            <span className="text-base font-bold tracking-tight text-slate-950">DeceptionScan</span>
          </Link>

          {/* Centered Clean Navigation */}
          <nav className="hidden md:flex items-center gap-1 rounded-full border border-slate-200/70 bg-white/80 p-1 shadow-sm">
            {NAV_LINKS.map((item) => {
              const active = isActive(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`rounded-full px-3.5 py-1.5 text-sm font-medium transition ${
                    active
                      ? "bg-slate-950 text-white shadow-sm"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-950"
                  }`}
                >
                  {item.label}
                </Link>
              );
            })}
          </nav>

          {/* Right Actions */}
          <div className="flex items-center gap-2.5">
            <Link
              href="/settings"
              aria-label="Settings"
              title="Settings & Diagnostics"
              className={`hidden sm:inline-flex h-9 w-9 items-center justify-center rounded-full border transition ${
                isActive("/settings")
                  ? "border-slate-900 bg-slate-900 text-white"
                  : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50 hover:text-slate-950"
              }`}
            >
              <Settings className="h-4 w-4" />
            </Link>

            <Link
              href="/scanner"
              className="inline-flex items-center gap-1.5 rounded-full bg-slate-950 px-4 sm:px-5 py-2 text-sm font-medium text-white shadow-sm hover:bg-slate-800 transition"
            >
              <Search className="h-3.5 w-3.5" />
              <span>Scan URL</span>
            </Link>

            <button
              onClick={() => setMobileOpen((v) => !v)}
              className="md:hidden inline-flex h-9 w-9 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-700"
              aria-label="Toggle menu"
            >
              {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile Menu */}
        {mobileOpen && (
          <div className="md:hidden border-t border-slate-200/70 bg-white px-4 py-3 shadow-lg">
            <nav className="grid grid-cols-2 gap-1.5">
              {[...NAV_LINKS, { href: "/settings", label: "Settings" }].map((item) => {
                const active = isActive(item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setMobileOpen(false)}
                    className={`rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                      active ? "bg-slate-950 text-white" : "text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          </div>
        )}
      </header>

      {/* Main Content */}
      <main>
        {isHome ? (
          children
        ) : (
          <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 sm:py-10">{children}</div>
        )}
      </main>

      {/* Consistent Minimal Footer on Inner Pages */}
      {!isHome && (
        <footer className="mt-10 border-t border-slate-200/70 bg-white/60 py-6 px-4 text-center text-xs text-slate-500">
          Deception Scan provides probabilistic risk assessments, never absolute security guarantees. HTTPS alone does not prove legitimacy.
        </footer>
      )}
    </div>
  );
}
