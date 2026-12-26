import AuditWorkspace from "@/components/AuditWorkspace";

export default function Home() {
  return (
    <main className="shell">
      <header className="hero">
        <p className="eyebrow">Pre-Signature Vendor Liability &amp; SBOM Truth Firewall</p>
        <h1>
          AttestGate <span>blocks the traps a single-prompt RAG signs off.</span>
        </h1>
        <p className="tagline mono">
          Deterministic 7-Stage FSM · Live OSV.dev SBOM · Gemini ↔ EXAONE Cross-Model Audit · SHA-256 Ledger
        </p>
      </header>
      <AuditWorkspace />
    </main>
  );
}
