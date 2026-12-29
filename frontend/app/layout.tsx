import type { Metadata } from "next";
import { AppShell } from "@/components/AppShell";
import "./globals.css";

export const metadata: Metadata = {
  title: "Deception Scan — AI-Powered Phishing Detection",
  description:
    "Analyze suspicious URLs with explainable machine learning, passive domain checks, content forensics, and modular threat intelligence.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="light">
      <body className="font-sans antialiased bg-[#f4f6fa] text-slate-900">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
