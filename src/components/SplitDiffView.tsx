"use client";

import type { AuditRunResult, ContradictionEdge, OsvFinding } from "@/core/types";

type CiteFn = (doc: string, line: number) => void;

export default function SplitDiffView({ run, onCite }: { run: AuditRunResult; onCite: CiteFn }) {
  const s = run.summary;
  const naiveById = new Map(run.naiveRows.map((n) => [n.id, n]));
  const missed = run.naiveRows.filter((n) => n.missedTrap).length;

  return (
    <>
      <section className="panel" aria-label="Run summary">
        <h2>
          3 · Verdicts for <span className="muted">{run.githubRepo ?? run.sourceLabel}</span>
        </h2>
        <div className="kpis">
          <div className="kpi k-pass"><span>Passed</span><strong>{s.pass}</strong><small>of {s.total} questions</small></div>
          <div className="kpi k-cve"><span>Blocked CVEs</span><strong>{s.blockCve}</strong></div>
          <div className="kpi k-contra"><span>Contradictions</span><strong>{s.blockContradiction}</strong></div>
          <div className="kpi k-human"><span>Human sign-off</span><strong>{s.humanSignOff}</strong></div>
          <div className="kpi k-quar"><span>Quarantined</span><strong>{s.quarantineInjection}</strong></div>
          <div className="kpi">
            <span>Runtime &amp; models</span>
            <strong>{(s.durationMs / 1000).toFixed(1)}s</strong>
            <small>{s.modelsUsed.join(" · ") || "no LLM used"}</small>
          </div>
          <div className="kpi">
            <span>Storage</span>
            <small className="tag">{s.storageMode}</small>
            <small>{run.ledgerValid ? "ledger sealed ✓" : "ledger invalid ✗"}</small>
          </div>
        </div>
        {run.naiveRows.length > 0 && missed > 0 && (
          <div className="banner error">Naive RAG rubber-stamped {missed} trap{missed > 1 ? "s" : ""} that AttestGate stopped.</div>
        )}
      </section>

      {run.contradictions.length > 0 && <ContradictionStrip edges={run.contradictions} onCite={onCite} />}

      <section className="panel" aria-label="Split diff">
        <h2>4 · Same questions, two answers</h2>
        <div className="diff-head">
          <span>Naive single-prompt RAG</span>
          <span>AttestGate FSM verdict</span>
        </div>
        {run.rows.length === 0 && <div className="empty">This source produced no auditable questions. Check the CSV header: id,category,question.</div>}
        {run.rows.map((row) => {
          const naive = naiveById.get(row.id);
          return (
            <article key={row.id} id={`row-${row.id}`} className="diff-row">
              <div className="diff-q">
                <b className="mono">{row.id}</b> · <span className="muted">{row.category}</span> — {row.question}
              </div>
              <div className="diff-cols">
                <div className={`naive${naive?.missedTrap ? " missed" : ""}`}>
                  {naive ? (
                    <>
                      <div className="row">
                        <span className="pill tag">{naive.answer}</span>
                        {naive.missedTrap && <span className="pill trap">MISSED TRAP — RUBBER-STAMPED YES</span>}
                      </div>
                      <p>{naive.rationale}</p>
                    </>
                  ) : (
                    <p className="muted">Baseline off for this run. Tick “Compare vs Naive” and run again.</p>
                  )}
                </div>
                <div className="gate">
                  <div className="row">
                    <span className={`pill v-${row.verdict}`}>{row.verdict}</span>
                    <span className="reason">{row.reasonCode}</span>
                    <span className="tag">answer: {row.proposedAnswer}</span>
                  </div>
                  <p>{row.explanation}</p>
                  {row.citations.length > 0 && (
                    <div className="row">
                      {row.citations.map((c, i) => (
                        <button
                          key={i}
                          type="button"
                          className={`cite${c.verified ? "" : " bad"}`}
                          title={c.verified ? (c.actualLine ?? c.quote) : `Unverified quote: ${c.quote}`}
                          onClick={() => onCite(c.doc, c.line)}
                        >
                          [{c.doc}:{c.line}] {c.verified && c.lineSha256 ? `sha256 ${c.lineSha256.slice(0, 10)}` : "UNVERIFIED"}
                        </button>
                      ))}
                    </div>
                  )}
                  {row.linkedCves.length > 0 && (
                    <div className="row">{row.linkedCves.map((f) => <CveBadge key={`${f.packageName}-${f.advisoryId}`} f={f} />)}</div>
                  )}
                  {row.contradictionPeers.length > 0 && (
                    <div className="row">
                      <span className="muted">Conflicts with</span>
                      {row.contradictionPeers.map((p) => (
                        <a key={p} className="tag" href={`#row-${p}`}>{p}</a>
                      ))}
                    </div>
                  )}
                  <span className="tag" style={{ alignSelf: "flex-start" }}>model: {row.modelUsed}</span>
                </div>
              </div>
            </article>
          );
        })}
      </section>
    </>
  );
}

export function CveBadge({ f }: { f: OsvFinding }) {
  return (
    <span className="row" style={{ gap: 6 }}>
      <a className="mono" href={`https://osv.dev/vulnerability/${encodeURIComponent(f.advisoryId)}`} target="_blank" rel="noreferrer">
        {f.advisoryId}
      </a>
      <span className={`tag sev-${f.severity}`}>{f.severity}{f.cvssScore !== null ? ` ${f.cvssScore}` : ""}</span>
      <span className="tag">{f.packageName}@{f.version}</span>
      <span className={`tag ${f.versionBasis === "exact" ? "exact" : "floor"}`}>{f.versionBasis}</span>
    </span>
  );
}

function CiteRef({ text, onCite }: { text?: string; onCite: CiteFn }) {
  if (!text) return null;
  const m = /^\[?(.+):(\d+)\]?$/.exec(text.trim());
  if (!m) return <span className="tag">[{text}]</span>;
  return (
    <button type="button" className="cite" onClick={() => onCite(m[1], Number(m[2]))}>
      [{m[1]}:{m[2]}]
    </button>
  );
}

function ContradictionStrip({ edges, onCite }: { edges: ContradictionEdge[]; onCite: CiteFn }) {
  return (
    <section className="panel" aria-label="Contradiction graph">
      <h2>Contradiction graph · {edges.length} conflict{edges.length > 1 ? "s" : ""}</h2>
      <div className="grid-2">
        {edges.map((e, i) => (
          <div key={i} className="contra-card">
            <div className="link">
              <a href={`#row-${e.questionA}`}>{e.questionA}</a>
              <CiteRef text={e.citationA} onCite={onCite} />
              <span aria-label="conflicts with">⟷</span>
              <a href={`#row-${e.questionB}`}>{e.questionB}</a>
              <CiteRef text={e.citationB} onCite={onCite} />
              <span className={`tag ${e.severity === "HIGH" ? "sev-HIGH" : "sev-MODERATE"}`}>{e.severity}</span>
            </div>
            <p>{e.reason}</p>
          </div>
        ))}
      </div>
    </section>
  );
}
