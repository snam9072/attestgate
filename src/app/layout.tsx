import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "AttestGate — Pre-Signature Vendor Liability & SBOM Truth Firewall",
  description:
    "Deterministic 7-stage FSM that blocks CVE, contradiction and prompt-injection traps in vendor security questionnaires before signature.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
