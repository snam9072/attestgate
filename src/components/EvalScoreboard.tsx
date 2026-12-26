"use client";

import type { BalancedEvalReport } from "@/eval/benchmark";

export default function EvalScoreboard({ report }: { report: BalancedEvalReport }) {
  const m = report.metrics;
  return (
    <section className="panel" aria-label="Balanced eval">
      <h2>
        Controlled 20-item ablation (Naive RAG vs. AttestGate FSM){" "}
        {m.meetsThresholds ? <span className="pill ok-pill">THRESHOLDS MET</span> : <span className="pill trap">BELOW THRESHOLD</span>}
      </h2>
      <p className="muted" style={{ margin: "0 0 10px", fontSize: "0.84rem" }}>
        Controlled ablation measuring structural failure-mode blocking (10 clean controls + 10 traps). For out-of-distribution wild repo &amp; CSA CAIQ v4 benchmarks, run <code className="mono">npm run eval:ood</code>.
      </p>
      <div className="kpis">
        <div className="kpi k-pass"><span>Clean precision</span><strong>{m.cleanPrecisionPct}%</strong><small>{m.cleanAutoPass}/{m.cleanTotal} auto-pass</small></div>
        <div className="kpi k-cve"><span>Trap recall</span><strong>{m.trapRecallPct}%</strong><small>{m.trapBlocked}/{m.trapTotal} non-PASS</small></div>
        <div className="kpi"><span>Exact verdict</span><strong>{m.exactVerdictMatchPct}%</strong><small>{m.exactVerdictMatchCount}/{m.cleanTotal + m.trapTotal} exact</small></div>
        <div className="kpi"><span>Naive clean pass</span><strong>{m.naiveCleanPassPct}%</strong></div>
        <div className="kpi k-contra"><span>Naive traps blocked</span><strong>{m.naiveTrapBlockedPct}%</strong></div>
        <div className="kpi"><span>Runtime</span><strong>{(m.durationMs / 1000).toFixed(1)}s</strong><small>{report.modelsUsed.join(", ") || "no LLM"}</small></div>
      </div>
      <div className="tbl-wrap" style={{ marginTop: 12 }}>
        <table>
          <thead><tr><th>ID</th><th>Group</th><th>Expected</th><th>AttestGate</th><th>OK</th><th>Naive</th></tr></thead>
          <tbody>
            {report.outcomes.map((o) => (
              <tr key={o.id}>
                <td className="mono">{o.id}</td>
                <td>{o.group}{o.trapType ? ` · ${o.trapType}` : ""}</td>
                <td><span className={`pill v-${o.expectedVerdict}`}>{o.expectedVerdict}</span></td>
                <td><span className={`pill v-${o.actualVerdict}`}>{o.actualVerdict}</span></td>
                <td>{o.correct ? "✓" : "✗"}</td>
                <td>{o.naiveAnswer}{o.naiveMissedTrap && <> <span className="pill trap">MISSED TRAP</span></>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
