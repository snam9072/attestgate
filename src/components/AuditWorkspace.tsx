"use client";

import { useEffect, useRef, useState } from "react";
import type { StreamProgressEvent } from "@/core/orchestrator";
import type { AuditRunResult, FsmState } from "@/core/types";
import { GITHUB_QUICK_REPOS, PRESET_SCENARIOS } from "@/data/scenarios";
import type { BalancedEvalReport } from "@/eval/benchmark";
import EvalScoreboard from "./EvalScoreboard";
import EvidenceLedgerPanel from "./EvidenceLedgerPanel";
import PipelineBar, { PIPELINE_STAGES } from "./PipelineBar";
import PrivateUploadPanel, { type CustomArtifacts } from "./PrivateUploadPanel";
import SplitDiffView from "./SplitDiffView";

type Source = { kind: "scenario"; id: string } | { kind: "github"; repo: string } | { kind: "custom"; label?: string };
export type CiteFocus = { doc: string; line: number } | null;

const HISTORY_KEY = "attestgate.history.v1";
const FIRST = PRESET_SCENARIOS[0];

function presetSource(id: string): Source {
  const p = PRESET_SCENARIOS.find((s) => s.id === id) ?? FIRST;
  return p.mode === "github" && p.githubRepo ? { kind: "github", repo: p.githubRepo } : { kind: "scenario", id: p.id };
}

function describe(s: Source): string {
  if (s.kind === "github") return `Live GitHub · ${s.repo}`;
  if (s.kind === "custom") return s.label ?? "Private vendor upload";
  return PRESET_SCENARIOS.find((p) => p.id === s.id)?.label ?? s.id;
}

export default function AuditWorkspace() {
  const [source, setSource] = useState<Source>({ kind: "scenario", id: FIRST.id });
  const [repo, setRepo] = useState<string>(GITHUB_QUICK_REPOS[0]);
  const [custom, setCustom] = useState<CustomArtifacts>({
    policyName: FIRST.policyName,
    policy: FIRST.policyText,
    csv: FIRST.questionnaireCsv,
    pkg: FIRST.packageJsonText,
    pkgFileName: "package.json",
    csvFileName: "questionnaire.csv",
  });
  const [compare, setCompare] = useState(true);
  const [sim429, setSim429] = useState(false);
  const [busy, setBusy] = useState<"audit" | "eval" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [stage, setStage] = useState<FsmState | null>(null);
  const [stageMs, setStageMs] = useState<Partial<Record<FsmState, number>>>({});
  const [log, setLog] = useState<string[]>([]);
  const [failover, setFailover] = useState<string | null>(null);
  const [result, setResult] = useState<AuditRunResult | null>(null);
  const [evalReport, setEvalReport] = useState<BalancedEvalReport | null>(null);
  const [history, setHistory] = useState<AuditRunResult[]>([]);
  const [focus, setFocus] = useState<CiteFocus>(null);
  const inFlightRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    try {
      const raw = JSON.parse(localStorage.getItem(HISTORY_KEY) ?? "[]") as unknown;
      const valid = Array.isArray(raw)
        ? raw.filter((r): r is AuditRunResult =>
            Boolean(r && typeof r === "object" && Array.isArray((r as AuditRunResult).rows)
              && Array.isArray((r as AuditRunResult).policyLines) && Array.isArray((r as AuditRunResult).packagesScanned)
              && Array.isArray((r as AuditRunResult).osvFindings) && Array.isArray((r as AuditRunResult).ledger)
              && (r as AuditRunResult).summary),
          )
        : [];
      setHistory(valid);
    } catch {
      localStorage.removeItem(HISTORY_KEY);
    }
    return () => { abortRef.current?.abort(); };
  }, []);

  function finish(run: AuditRunResult, saveToHistory = true) {
    setResult(run);
    setStage("DONE");
    setFocus(null);
    if (!saveToHistory) return;
    setHistory((prev) => {
      const next = [run, ...prev.filter((r) => r.runId !== run.runId)].slice(0, 5);
      try { localStorage.setItem(HISTORY_KEY, JSON.stringify(next)); } catch {}
      return next;
    });
  }

  function reset() {
    setError(null); setResult(null); setStage(null); setStageMs({}); setLog([]); setFailover(null);
  }

  async function runAudit(src: Source = source, customOverride?: CustomArtifacts) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const c = customOverride ?? custom;

    setSource(src);
    setBusy("audit");
    reset();
    setEvalReport(null);
    setStage("S1_INTAKE_SANITIZE");
    const base =
      src.kind === "scenario"
        ? { mode: "scenario", scenarioId: src.id }
        : src.kind === "github"
          ? { mode: "github", githubRepo: src.repo.trim() }
          : { mode: "custom", policyName: c.policyName || "policy.md", policyText: c.policy, questionnaireCsv: c.csv, packageJsonText: c.pkg };
    let gotResult = false;
    try {
      const res = await fetch("/api/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
        body: JSON.stringify({ ...base, includeNaiveBaseline: compare, simulateGemini429: sim429 }),
        signal: ctrl.signal,
      });
      if (!res.ok || !res.body) {
        const j = (await res.json().catch(() => null)) as { message?: string } | null;
        throw new Error(j?.message ?? `Audit request failed (HTTP ${res.status})`);
      }
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += value.replace(/\r\n/g, "\n");
        const chunks = buf.split("\n\n");
        buf = chunks.pop() ?? "";
        for (const chunk of chunks) {
          for (const line of chunk.split("\n")) {
            if (!line.startsWith("data: ")) continue;
            let ev: StreamProgressEvent;
            try { ev = JSON.parse(line.slice(6)) as StreamProgressEvent; } catch { continue; }
            if (ev.type === "state" && ev.state && (PIPELINE_STAGES as readonly string[]).includes(ev.state)) {
              const s = ev.state;
              setStage(s);
              setStageMs((m) => ({ ...m, [s]: ev.elapsedMs }));
            } else if (ev.type === "event") {
              setLog((l) => [...l.slice(-4), `${ev.actor ?? "FSM"} · ${ev.message ?? ""}`]);
              const evCode = (ev.data as { eventCode?: string } | undefined)?.eventCode;
              if (evCode === "FAILOVER_TO_EXAONE" || evCode === "AUDITOR_FALLBACK") setFailover(ev.message ?? evCode);
            } else if (ev.type === "result") {
              gotResult = true;
              finish(ev.data as AuditRunResult);
            } else if (ev.type === "error") {
              setError(ev.message ?? "Audit failed.");
            }
          }
        }
      }
      if (!gotResult) setError((e) => e ?? "Stream ended before a verdict arrived. Try running again.");
    } catch (err) {
      setError(err instanceof Error && err.name === "AbortError" ? "Run cancelled by user." : err instanceof Error ? err.message : "Audit failed.");
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null;
      inFlightRef.current = false;
      setBusy(null);
    }
  }

  async function runEval() {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setBusy("eval");
    reset();
    setEvalReport(null);
    try {
      const res = await fetch("/api/eval", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ simulateGemini429: sim429 }),
        signal: ctrl.signal,
      });
      const j = (await res.json().catch(() => null)) as (BalancedEvalReport & { message?: string }) | null;
      if (!res.ok || !j?.metrics) throw new Error(j?.message ?? `Eval failed (HTTP ${res.status})`);
      setEvalReport(j);
      finish(j.run);
    } catch (err) {
      setError(err instanceof Error && err.name === "AbortError" ? "Eval cancelled by user." : err instanceof Error ? err.message : "Eval failed.");
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null;
      inFlightRef.current = false;
      setBusy(null);
    }
  }

  function replayPastRun(runId: string) {
    if (inFlightRef.current) return;
    const run = history.find((h) => h.runId === runId);
    if (!run) return;
    reset();
    setEvalReport(null);
    setSource(run.githubRepo ? { kind: "github", repo: run.githubRepo } : { kind: "custom", label: `Replayed · ${run.sourceLabel}` });
    if (run.summary.failoverTriggered) setFailover(run.summary.failoverDetail ?? "Cross-model failover activated.");
    finish(run, false);
  }

  const showFailover = failover ?? (result?.summary.failoverTriggered ? (result.summary.failoverDetail ?? "Cross-model failover activated.") : null);

  return (
    <>
      <section className="panel" aria-label="Audit source">
        <h2>1 · Pick what to audit</h2>
        <div className="grid-3">
          {PRESET_SCENARIOS.map((p) => {
            const src = presetSource(p.id);
            const selected = describe(src) === describe(source);
            return (
              <button key={p.id} type="button" className={`btn preset${selected ? " selected" : ""}`} disabled={!!busy} onClick={() => void runAudit(src)}>
                <em>{p.badge}</em>
                {p.label}
                <small>{p.description}</small>
              </button>
            );
          })}
        </div>
        <h3>Live public GitHub repo (zero-setup live demo)</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); void runAudit({ kind: "github", repo }); }}>
          <label className="mono" style={{ flex: "1 1 220px" }}>
            owner/repo
            <input type="text" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/repo" />
          </label>
          <button type="submit" className="btn" disabled={!!busy || !repo.trim()}>Audit repo</button>
          {GITHUB_QUICK_REPOS.map((r) => (
            <button key={r} type="button" className="btn sm chip mono" disabled={!!busy} onClick={() => { setRepo(r); void runAudit({ kind: "github", repo: r }); }}>
              {r}
            </button>
          ))}
        </form>
        <PrivateUploadPanel
          custom={custom}
          busy={!!busy}
          onChange={setCustom}
          onSelectCustom={(label) => setSource({ kind: "custom", label })}
          onRunPrivateSample={(sample) => void runAudit({ kind: "custom", label: "Private CycloneDX 1.5 SBOM" }, sample)}
        />
        <div className="row" style={{ marginTop: 14 }}>
          <label className="check"><input type="checkbox" checked={compare} onChange={(e) => setCompare(e.target.checked)} />Compare vs Naive Single-Prompt RAG</label>
          <label className="check"><input type="checkbox" checked={sim429} onChange={(e) => setSim429(e.target.checked)} />Simulate Gemini 429 Fault (EXAONE Failover)</label>
        </div>
        <div className="row" style={{ marginTop: 14 }}>
          <button type="button" className="btn primary" disabled={!!busy} onClick={() => void runAudit()}>
            {busy === "audit" ? "Running…" : "Run Truth Firewall"}
          </button>
          <button type="button" className="btn" disabled={!!busy} onClick={() => void runEval()}>
            {busy === "eval" ? "Running eval…" : "Run 20-Item Controlled Ablation"}
          </button>
          {busy && <button type="button" className="btn sm cancel" onClick={() => abortRef.current?.abort()}>Cancel</button>}
          <span className="source">Source: <b>{describe(source)}</b></span>
          {history.length > 0 && (
            <label style={{ marginLeft: "auto" }}>
              Replay a past run
              <select className="btn sm" value="" disabled={!!busy} onChange={(e) => replayPastRun(e.target.value)}>
                <option value="">Last {history.length} runs…</option>
                {history.map((h) => (
                  <option key={h.runId} value={h.runId}>{`${h.sourceLabel} · ${new Date(h.createdAt).toLocaleString()}`}</option>
                ))}
              </select>
            </label>
          )}
        </div>
      </section>

      <PipelineBar stage={stage} stageMs={stageMs} log={log} showFailover={showFailover} error={error} />
      {evalReport && <EvalScoreboard report={evalReport} />}
      {result ? (
        <>
          <SplitDiffView run={result} onCite={(doc, line) => setFocus({ doc, line })} />
          <EvidenceLedgerPanel key={result.runId} run={result} focus={focus} onFocus={setFocus} />
        </>
      ) : (
        !busy && !error && <div className="empty">No run yet. Pick a scenario above or upload a private vendor SBOM — Scenario 1 shows every trap type in one pass.</div>
      )}
    </>
  );
}
