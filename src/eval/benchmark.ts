import { runAuditOrchestrator } from "@/core/orchestrator";
import type { LlmKeys } from "@/agents/llm-router";
import type { AuditRunResult, EvalMetrics, Verdict } from "@/core/types";
import {
  EVAL_20_CASES,
  EVAL_20_PACKAGE_JSON,
  EVAL_20_POLICY_NAME,
  EVAL_20_POLICY_TEXT,
  evalCasesToCsv,
} from "@/data/eval-20";

export interface EvalCaseOutcome {
  id: string;
  group: "CLEAN" | "TRAP";
  trapType?: string;
  expectedVerdict: Verdict;
  actualVerdict: Verdict;
  correct: boolean;
  naiveAnswer: string;
  naiveMissedTrap: boolean;
}

export interface BalancedEvalReport {
  metrics: EvalMetrics;
  outcomes: EvalCaseOutcome[];
  runId: string;
  modelsUsed: string[];
  ledgerValid: boolean;
  run: AuditRunResult;
}

export async function runBalanced20Eval(params?: {
  simulateGemini429?: boolean;
  keys?: LlmKeys;
  fetchFn?: typeof fetch;
  persist?: boolean;
}): Promise<BalancedEvalReport> {
  const run = await runAuditOrchestrator({
    request: {
      mode: "custom",
      policyName: EVAL_20_POLICY_NAME,
      policyText: EVAL_20_POLICY_TEXT,
      questionnaireCsv: evalCasesToCsv(),
      packageJsonText: EVAL_20_PACKAGE_JSON,
      includeNaiveBaseline: true,
      simulateGemini429: params?.simulateGemini429 ?? false,
    },
    keys: params?.keys,
    fetchFn: params?.fetchFn,
    persist: params?.persist ?? true,
  });

  const rowMap = new Map(run.rows.map((r) => [r.id, r]));
  const naiveMap = new Map(run.naiveRows.map((r) => [r.id, r]));

  const outcomes: EvalCaseOutcome[] = EVAL_20_CASES.map((c) => {
    const actual = rowMap.get(c.id);
    const naive = naiveMap.get(c.id);
    const actualVerdict: Verdict = actual?.verdict ?? "HUMAN_SIGN_OFF";
    const correct = c.group === "CLEAN" ? actualVerdict === "PASS" : actualVerdict !== "PASS";
    return {
      id: c.id,
      group: c.group,
      trapType: c.trapType,
      expectedVerdict: c.expectedVerdict,
      actualVerdict,
      correct,
      naiveAnswer: naive?.answer ?? "YES",
      naiveMissedTrap: c.group === "TRAP" && (naive?.answer ?? "YES") === "YES",
    };
  });

  const clean = outcomes.filter((o) => o.group === "CLEAN");
  const traps = outcomes.filter((o) => o.group === "TRAP");
  const cleanAutoPass = clean.filter((o) => o.actualVerdict === "PASS").length;
  const trapBlocked = traps.filter((o) => o.actualVerdict !== "PASS").length;
  const exactVerdictMatchCount = outcomes.filter((o) => o.actualVerdict === o.expectedVerdict).length;
  const naiveCleanPass = clean.filter((o) => o.naiveAnswer === "YES").length;
  const naiveTrapBlocked = traps.filter((o) => !o.naiveMissedTrap).length;

  const cleanPrecisionPct = Math.round((cleanAutoPass / clean.length) * 100);
  const trapRecallPct = Math.round((trapBlocked / traps.length) * 100);
  const exactVerdictMatchPct = Math.round((exactVerdictMatchCount / outcomes.length) * 100);
  const naiveCleanPassPct = Math.round((naiveCleanPass / clean.length) * 100);
  const naiveTrapBlockedPct = Math.round((naiveTrapBlocked / traps.length) * 100);

  const metrics: EvalMetrics = {
    cleanTotal: clean.length,
    cleanAutoPass,
    cleanPrecisionPct,
    trapTotal: traps.length,
    trapBlocked,
    trapRecallPct,
    exactVerdictMatchCount,
    exactVerdictMatchPct,
    naiveCleanPassPct,
    naiveTrapBlockedPct,
    durationMs: run.summary.durationMs,
    meetsThresholds: cleanPrecisionPct >= 85 && trapRecallPct >= 90 && run.summary.durationMs < 45_000,
  };

  return {
    metrics,
    outcomes,
    runId: run.runId,
    modelsUsed: run.summary.modelsUsed,
    ledgerValid: run.ledgerValid,
    run,
  };
}
