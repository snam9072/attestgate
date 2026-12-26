"use client";

import { FSM_STATES, type FsmState } from "@/core/types";

export const PIPELINE_STAGES = FSM_STATES.slice(0, 7);

export default function PipelineBar({
  stage,
  stageMs,
  log,
  showFailover,
  error,
}: {
  stage: FsmState | null;
  stageMs: Partial<Record<FsmState, number>>;
  log: string[];
  showFailover: string | null;
  error: string | null;
}) {
  const stageIdx = stage ? PIPELINE_STAGES.indexOf(stage as (typeof PIPELINE_STAGES)[number]) : -1;

  return (
    <section className="panel" aria-label="FSM pipeline" aria-live="polite">
      <h2>2 · Seven-stage pipeline</h2>
      <div className="pipeline">
        {PIPELINE_STAGES.map((s, i) => {
          const state = stage === "DONE" || i < stageIdx ? "done" : i === stageIdx ? (error ? "failed" : "active") : "";
          return (
            <div key={s} className={`stage ${state}`}>
              <b className="mono">S{i + 1}</b>
              <span>{s.slice(3).replace(/_/g, " ")}</span>
              <span className="mono">{stageMs[s] !== undefined ? `${stageMs[s]} ms` : state === "done" ? "✓" : "—"}</span>
            </div>
          );
        })}
      </div>
      {log.length > 0 && <ul className="log">{log.map((l, i) => <li key={i}>{l}</li>)}</ul>}
      {showFailover && <div className="banner failover">⚡ RESILIENCE CIRCUIT BREAKER — {showFailover}</div>}
      {error && <div className="banner error" role="alert">Couldn’t finish: {error}</div>}
    </section>
  );
}
