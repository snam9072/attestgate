"use client";

import { useEffect, useRef, useState } from "react";
import type { AuditRunResult, LedgerEvent, LedgerVerification } from "@/core/types";
import type { CiteFocus } from "./AuditWorkspace";
import { CveBadge } from "./SplitDiffView";

type VerifyState =
  | { mode: "genuine" | "tampered"; v: LedgerVerification; mutatedIndex: number | null }
  | { error: string }
  | null;

const lineId = (doc: string, line: number) => `pl-${doc}-${line}`;

export default function EvidenceLedgerPanel({
  run,
  focus,
  onFocus,
}: {
  run: AuditRunResult;
  focus: CiteFocus;
  onFocus: (f: CiteFocus) => void;
}) {
  const [verify, setVerify] = useState<VerifyState>(null);
  const [busy, setBusy] = useState(false);
  const inFlightRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const focused = focus ? run.policyLines.find((l) => l.doc === focus.doc && l.line === focus.line) : undefined;

  useEffect(() => {
    if (focus) document.getElementById(lineId(focus.doc, focus.line))?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [focus]);

  useEffect(() => () => { abortRef.current?.abort(); }, []);

  async function check(tamper: boolean) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setBusy(true);
    setVerify(null);
    const idx = tamper ? Math.floor(run.ledger.length / 2) : null;
    const ledger: LedgerEvent[] = run.ledger.map((e, i) => (i === idx ? { ...e, summary: `${e.summary} [edited after seal]` } : e));
    const rows = run.rows.map((r) => ({ id: r.id, verdict: r.verdict, reasonCode: r.reasonCode }));
    try {
      const res = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ runId: run.runId, ledger, rows }),
        signal: ctrl.signal,
      });
      const j = (await res.json().catch(() => null)) as { verification?: LedgerVerification; message?: string } | null;
      if (!res.ok || !j?.verification) throw new Error(j?.message ?? `Verify failed (HTTP ${res.status})`);
      setVerify({ mode: tamper ? "tampered" : "genuine", v: j.verification, mutatedIndex: idx });
    } catch (err) {
      if (!(err instanceof Error && err.name === "AbortError")) {
        setVerify({ error: err instanceof Error ? err.message : "Verify failed." });
      }
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null;
      inFlightRef.current = false;
      setBusy(false);
    }
  }

  const tamperedRow = verify && "v" in verify && !verify.v.valid ? verify.v.tamperedIndex : null;

  return (
    <section className="panel" aria-label="Evidence and ledger">
      <h2>5 · Evidence you can check yourself</h2>
      <div className="grid-2">
        <div>
          <h3>Policy line inspector</h3>
          {run.policyLines.length === 0 ? (
            <div className="empty">No policy text was indexed for this source, so every answer needs human sign-off.</div>
          ) : (
            <div className="scroll">
              {run.policyLines.map((l) => {
                const hit = focus?.doc === l.doc && focus.line === l.line;
                return (
                  <button
                    key={`${l.doc}:${l.line}`}
                    id={lineId(l.doc, l.line)}
                    type="button"
                    className={`pline${hit ? " hit" : ""}`}
                    aria-pressed={hit}
                    onClick={() => onFocus({ doc: l.doc, line: l.line })}
                  >
                    <span className="mono">{l.line}</span>
                    <span>{l.text}</span>
                  </button>
                );
              })}
            </div>
          )}
          {focus && (
            <div className="hashbox">
              {focused ? (
                <>[{focused.doc}:{focused.line}] sha256 {focused.sha256}</>
              ) : (
                <>[{focus.doc}:{focus.line}] is not in the indexed policy — that citation could not be verified.</>
              )}
            </div>
          )}
        </div>

        <div>
          <h3>
            Live OSV.dev SBOM scan
            {run.manifestFormat && run.manifestFormat !== "none" && (
              <> <span className="tag exact">{run.manifestFormat}</span></>
            )}
          </h3>
          {run.sbomScanIncompleteReason && (
            <div className="banner error" role="alert" style={{ marginTop: 0, marginBottom: 8, fontSize: "0.82rem" }}>
              Incomplete SBOM/OSV scan: {run.sbomScanIncompleteReason}. Supply-chain attestations routed to HUMAN_SIGN_OFF.
            </div>
          )}
          {(run.packagesScanned ?? []).length === 0 ? (
            <div className="empty">No dependencies found — upload a CycloneDX/SPDX SBOM, package-lock.json, or package.json.</div>
          ) : (
            <div className="tbl-wrap">
              <table>
                <thead>
                  <tr><th>Package</th><th>Declared</th><th>Scanned as</th><th>Advisories</th></tr>
                </thead>
                <tbody>
                  {(run.packagesScanned ?? []).map((p) => {
                    const eco = p.ecosystem ?? "npm";
                    const hits = (run.osvFindings ?? []).filter(
                      (f) => (f.ecosystem ?? "npm") === eco && f.packageName === p.name && f.version === p.version,
                    );
                    return (
                      <tr key={`${eco}:${p.name}@${p.version}`}>
                        <td className="mono">{p.name}</td>
                        <td className="mono">{p.rawSpec}</td>
                        <td>
                          <span className="mono">{p.version}</span>{" "}
                          <span className={`tag ${p.versionBasis === "exact" ? "exact" : "floor"}`}>{p.versionBasis}</span>
                        </td>
                        <td>
                          {hits.length === 0 ? (
                            run.sbomScanIncompleteReason ? (
                              <span className="pill v-HUMAN_SIGN_OFF">unverified (incomplete scan)</span>
                            ) : (
                              <span className="pill ok-pill">none known</span>
                            )
                          ) : (
                            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                              {hits.map((f) => <CveBadge key={`${eco}:${f.packageName}@${f.version}:${f.advisoryId}`} f={f} />)}
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <h3>Tamper-evident SHA-256 ledger · {run.ledger.length} events</h3>
      <p className="muted" style={{ margin: "0 0 8px", fontSize: "0.8rem" }}>
        Stateless <span className="mono">{run.summary.storageMode}</span> verification checks both event hashes and S6 verdict rows; set <span className="mono">ATTESTGATE_SUPABASE_URL</span> + <span className="mono">ATTESTGATE_SUPABASE_ANON_KEY</span> for Postgres persistence. Unsigned SHA-256 detects partial edits but is not server HMAC-signed against full-chain forgery.
      </p>
      <div className="row" style={{ marginBottom: 10 }}>
        <button type="button" className="btn" disabled={busy || run.ledger.length === 0} onClick={() => check(false)}>
          Verify Chain (POST /api/verify)
        </button>
        <button type="button" className="btn" disabled={busy || run.ledger.length === 0} onClick={() => check(true)}>
          Simulate Tamper &amp; Verify
        </button>
        {busy && <span className="muted">Checking…</span>}
      </div>
      {verify && "error" in verify && <div className="banner error" role="alert">Couldn’t verify: {verify.error}</div>}
      {verify && "v" in verify && (
        verify.v.valid ? (
          <div className="banner ok">
            VALID — all {verify.v.checkedCount} hashes chain cleanly{verify.mode === "tampered" ? " (unexpected: the edit was not caught)" : ""}.
          </div>
        ) : (
          <div className="banner error" role="alert">
            TAMPER DETECTED at index {verify.v.tamperedIndex}
            {verify.mutatedIndex !== null && <span className="muted"> (we edited index {verify.mutatedIndex}’s summary)</span>}
            <div className="mono" style={{ fontWeight: 400, fontSize: "0.8rem", marginTop: 6 }}>
              expected {verify.v.expectedHash ?? "—"}
              <br />
              actual&nbsp;&nbsp; {verify.v.actualHash ?? "—"}
            </div>
          </div>
        )
      )}
      <div className="tbl-wrap scroll" style={{ marginTop: 10 }}>
        <table>
          <thead>
            <tr><th>#</th><th>Stage</th><th>Actor</th><th>Summary</th><th>Hash</th><th>Prev</th></tr>
          </thead>
          <tbody>
            {run.ledger.map((e) => (
              <tr key={e.index} className={e.index === tamperedRow ? "tampered" : undefined}>
                <td className="mono">{e.index}</td>
                <td className="mono">{e.state}</td>
                <td>{e.actor}</td>
                <td>{e.summary}</td>
                <td className="hash" title={e.hash}>{e.hash.slice(0, 16)}…</td>
                <td className="hash" title={e.prevHash}>{e.prevHash.slice(0, 16)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
