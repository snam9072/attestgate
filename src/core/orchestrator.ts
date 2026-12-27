import crypto from "node:crypto";
import { fetchGithubArtifacts } from "@/connectors/github";
import { queryOsvPackages } from "@/connectors/osv";
import { MAX_PROMPT_POLICY_LINES, runGroundedAnswerer } from "@/agents/grounded-answerer";
import { runContradictionAuditor } from "@/agents/contradiction-auditor";
import { fetchNaiveAnswers, scoreNaiveAgainstFsm } from "@/agents/naive-baseline";
import type { LlmKeys } from "@/agents/llm-router";
import { GITHUB_CAIQ_CSV, getScenarioById } from "@/data/scenarios";
import { currentStorageMode, saveAuditRun } from "@/storage/runs";
import { AuditFsm } from "./fsm";
import { AuditLedger, verifyLedgerChain } from "./ledger";
import { evaluatePolicyGate, verifyCitations } from "./policy-gate";
import {
  indexDocumentLines,
  MAX_QUESTIONS,
  parseQuestionnaireCsv,
  redactInjectedPolicyLines,
  sanitizeQuestions,
} from "./sanitize";
import { describeIncompleteScan, parseDependencyArtifacts } from "./sbom";
import type { AuditRequest, AuditRunResult, FsmState, QuestionRow } from "./types";

export interface StreamProgressEvent {
  type: "state" | "event" | "result" | "error";
  state?: FsmState;
  actor?: string;
  message?: string;
  elapsedMs: number;
  data?: unknown;
}

export async function runAuditOrchestrator(params: {
  request: AuditRequest;
  onProgress?: (ev: StreamProgressEvent) => void;
  keys?: LlmKeys;
  fetchFn?: typeof fetch;
  persist?: boolean;
}): Promise<AuditRunResult> {
  const { request, onProgress, keys, fetchFn = fetch, persist = true } = params;
  const runId = `ag_${crypto.randomBytes(6).toString("hex")}`;
  const ledger = new AuditLedger();
  const fsm = new AuditFsm(8, 95_000, (rec) => {
    onProgress?.({
      type: "state",
      state: rec.to,
      actor: "FSM",
      message: `${rec.from} -> ${rec.to}${rec.note ? ` (${rec.note})` : ""}`,
      elapsedMs: fsm.elapsedMs(),
    });
  });

  const emit = (actor: string, message: string, meta?: Record<string, unknown>) =>
    onProgress?.({ type: "event", state: fsm.state, actor, message, elapsedMs: fsm.elapsedMs(), data: meta });

  // Resolve preset / github / custom inputs
  let sourceLabel = "Custom Upload";
  let githubRepo: string | undefined;
  let policyName = request.policyName || "policy.md";
  let policyText = request.policyText ?? "";
  let questionnaireCsv = request.questionnaireCsv ?? "";
  let packageJsonText = request.packageJsonText ?? "";
  let packageLockText: string | null = request.packageLockText ?? null;

  if (request.mode === "scenario") {
    const preset = getScenarioById(request.scenarioId) ?? getScenarioById("liability-traps")!;
    sourceLabel = preset.label; policyName = preset.policyName; policyText = preset.policyText;
    questionnaireCsv = preset.questionnaireCsv; packageJsonText = preset.packageJsonText;
    if (preset.mode === "github") githubRepo = preset.githubRepo;
  } else if (request.mode === "github") {
    githubRepo = request.githubRepo;
    sourceLabel = `GitHub Live: ${githubRepo ?? ""}`;
    if (!questionnaireCsv.trim()) questionnaireCsv = GITHUB_CAIQ_CSV;
  }

  // S1: Intake & Sanitize
  const rawQuestions: QuestionRow[] = parseQuestionnaireCsv(questionnaireCsv);
  if (rawQuestions.length === 0) throw new Error("Questionnaire CSV contains zero valid question rows.");
  if (rawQuestions.length > MAX_QUESTIONS) throw new Error(`Questionnaire exceeds ${MAX_QUESTIONS}-question safety limit (got ${rawQuestions.length}).`);
  const sanitizedQuestions = sanitizeQuestions(rawQuestions);
  const quarantinedCount = sanitizedQuestions.filter((q) => q.quarantined).length;

  ledger.append({
    state: fsm.state, actor: "S1_SANITIZE",
    summary: `Parsed ${sanitizedQuestions.length} questions; quarantined ${quarantinedCount} prompt injection(s).`,
    payload: { total: sanitizedQuestions.length, quarantinedIds: sanitizedQuestions.filter((q) => q.quarantined).map((q) => q.id) },
  });
  emit("S1_SANITIZE", `Sanitized ${sanitizedQuestions.length} rows (${quarantinedCount} quarantined)`);

  // S2: Evidence Harvest (Live GitHub + OSV.dev + F2 remote artifact injection scan)
  fsm.transition("S2_EVIDENCE_HARVEST", githubRepo ? `github:${githubRepo}` : "local+osv");
  let lockfileLoadError: string | null = null;
  let ghPolicyTruncatedReason: string | null = null;
  if (githubRepo) {
    const gh = await fetchGithubArtifacts(githubRepo, fetchFn);
    policyName = gh.policyName; policyText = gh.policyText; packageJsonText = gh.packageJsonText; packageLockText = gh.packageLockText;
    lockfileLoadError = gh.lockfileLoadError; ghPolicyTruncatedReason = gh.policyTruncatedReason;
    sourceLabel = `GitHub Live: ${gh.repo}`;
    emit("GITHUB_CONNECTOR", `Fetched ${gh.fetchedFiles.join(", ")} from ${gh.repo}`);
  }

  const policyRedaction = redactInjectedPolicyLines(policyText);
  policyText = policyRedaction.sanitizedText;
  const policyLines = indexDocumentLines(policyName, policyText);
  const policyTruncatedReason = [
    policyRedaction.truncatedLines ? "policy exceeded line-count or line-length safety cap" : null,
    policyRedaction.redactedLineCount > 0 ? `${policyRedaction.redactedLineCount} policy line(s) redacted by directive guard` : null,
    policyLines.length > MAX_PROMPT_POLICY_LINES ? `policy has ${policyLines.length} lines (LLM prompt window caps at ${MAX_PROMPT_POLICY_LINES})` : null,
    ghPolicyTruncatedReason,
  ].filter(Boolean).join("; ") || null;
  const { deps: packagesScanned, skippedNonSemver, manifestFormat, truncatedDepCount } = parseDependencyArtifacts(
    packageJsonText,
    packageLockText,
    { forcePackageJson: Boolean(githubRepo) },
  );
  const osvRes = await queryOsvPackages(packagesScanned, fetchFn);
  const sbomScanIncompleteReason = describeIncompleteScan({
    rawManifestProvided: Boolean(packageJsonText.trim() || packageLockText?.trim()),
    manifestFormat, skippedNonSemver, truncatedDepCount, osvIncompleteReason: osvRes.incompleteReason, lockfileLoadError,
  });

  if (policyRedaction.redactedLineCount > 0) {
    emit("S2_INJECTION_GUARD", `Redacted ${policyRedaction.redactedLineCount} untrusted directive line(s) (${policyRedaction.flags.join(", ")})`, { eventCode: "REMOTE_DOC_INJECTION_REDACTED", flags: policyRedaction.flags });
  }

  ledger.append({
    state: fsm.state, actor: "S2_EVIDENCE_HARVEST",
    summary: `Indexed ${policyLines.length} policy lines (${policyRedaction.redactedLineCount} directive line(s) redacted), scanned ${packagesScanned.length} deps (${manifestFormat}, ${skippedNonSemver.length} skipped), found ${osvRes.findings.length} OSV advisories.`,
    payload: {
      policyLineCount: policyLines.length, manifestFormat, packagesScanned: packagesScanned.length,
      skippedNonSemver, osvCount: osvRes.findings.length, remoteInjectionFlags: policyRedaction.flags, osvError: osvRes.error,
    },
    ...(policyRedaction.redactedLineCount > 0 ? { meta: { eventCode: "REMOTE_DOC_INJECTION_REDACTED", flags: policyRedaction.flags } } : {}),
  });
  emit("OSV_CONNECTOR", `OSV.dev returned ${osvRes.findings.length} advisories across ${packagesScanned.length} packages`);

  // Start Naive single-prompt comparison concurrently with S3-S5 (counted in FSM budget per S-4)
  const naivePromise = request.includeNaiveBaseline
    ? (() => {
        fsm.consumeLlmCall("NAIVE_BASELINE");
        return fetchNaiveAnswers({ policyText, questions: rawQuestions, keys, fetchFn });
      })()
    : Promise.resolve([]);

  // S3: Grounded Answerer (Gemini + EXAONE 429 Failover)
  fsm.transition("S3_GROUNDED_ANSWER", request.simulateGemini429 ? "simulate_429_enabled" : "gemini_primary");
  const answerOutput = await runGroundedAnswerer({
    questions: sanitizedQuestions,
    indexedLines: policyLines,
    simulateGemini429: request.simulateGemini429,
    onCall: (label) => fsm.consumeLlmCall(label),
    keys,
    fetchFn,
  });

  let failoverTriggered = answerOutput.failoverEvents.length > 0;
  const failoverNotes: string[] = [];
  for (const fo of answerOutput.failoverEvents) {
    failoverNotes.push(`FAILOVER_TO_EXAONE (batch ${fo.batchIndex}): ${fo.reason} -> ${fo.modelUsed}`);
    ledger.append({
      state: fsm.state,
      actor: "CIRCUIT_BREAKER",
      summary: `FAILOVER_TO_EXAONE on batch ${fo.batchIndex}: ${fo.reason}`,
      payload: fo,
      meta: { eventCode: "FAILOVER_TO_EXAONE" },
    });
    emit("CIRCUIT_BREAKER", `FAILOVER_TO_EXAONE: ${fo.reason}`, { eventCode: "FAILOVER_TO_EXAONE" });
  }
  ledger.append({
    state: fsm.state,
    actor: "S3_GROUNDED_ANSWER",
    summary: `Generated ${answerOutput.drafts.size} structured drafts via ${answerOutput.modelsUsed.join(", ") || "none"}.`,
    payload: { draftCount: answerOutput.drafts.size, modelsUsed: answerOutput.modelsUsed },
  });

  // S4: Deterministic Verify (citation span verification + OSV high/critical tally)
  fsm.transition("S4_DETERMINISTIC_VERIFY", "span_hash+osv");
  let verifiedSpans = 0;
  let totalSpans = 0;
  for (const entry of answerOutput.drafts.values()) {
    const checked = verifyCitations(entry.draft.citations, policyLines);
    totalSpans += checked.length;
    verifiedSpans += checked.filter((c) => c.verified).length;
  }
  const osvHighCrit = osvRes.findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length;
  ledger.append({
    state: fsm.state,
    actor: "S4_DETERMINISTIC_VERIFY",
    summary: `Verified ${verifiedSpans}/${totalSpans} citation span(s) and ${osvHighCrit} High/Critical OSV advisory(s) across ${sanitizedQuestions.length} rows.`,
    payload: { indexedLines: policyLines.length, verifiedSpans, totalSpans, osvHighCrit },
  });

  // S5: Independent Cross-Row Contradiction Audit (fail-closed on total auditor failure)
  fsm.transition("S5_ADVERSARIAL_CONTRADICT", "contradiction_audit");
  const contraOutput = await runContradictionAuditor({
    questions: sanitizedQuestions,
    drafts: answerOutput.drafts,
    indexedLines: policyLines,
    onCall: (label) => fsm.consumeLlmCall(label),
    keys,
    fetchFn,
  });
  if (contraOutput.failoverTriggered) {
    failoverTriggered = true;
    const note = `AUDITOR_FALLBACK: ${contraOutput.failoverReason ?? `Routed auditor to ${contraOutput.modelUsed}`}`;
    failoverNotes.push(note);
    emit("CIRCUIT_BREAKER", note, { eventCode: "AUDITOR_FALLBACK" });
  }
  const auditorLabel = contraOutput.auditFailed
    ? "Auditor FAILED (fail-closed)"
    : contraOutput.modelUsed.startsWith("exaone:")
      ? "Cross-family auditor"
      : contraOutput.modelUsed.startsWith("skipped:")
        ? "Auditor skipped"
        : "Secondary fallback auditor";
  ledger.append({
    state: fsm.state,
    actor: "S5_ADVERSARIAL_CONTRADICT",
    summary: `${auditorLabel} (${contraOutput.modelUsed}) proposed ${contraOutput.contradictions.length} contradiction edge(s).`,
    payload: contraOutput.auditFailed
      ? { auditFailed: true, failureReason: contraOutput.failureReason }
      : contraOutput.contradictions,
  });
  emit("CONTRADICTION_AUDITOR", `${auditorLabel}: ${contraOutput.contradictions.length} edge(s) via ${contraOutput.modelUsed}`);

  // S6: Deterministic Policy Gate (re-verifies S5 anchors, range-floor, scan coverage, NO answers, and S5 outage)
  fsm.transition("S6_POLICY_GATE", "final_verdicts");
  const { rows, verifiedContradictions } = evaluatePolicyGate({
    questions: sanitizedQuestions,
    drafts: answerOutput.drafts,
    indexedLines: policyLines,
    osvFindings: osvRes.findings,
    contradictions: contraOutput.contradictions,
    sbomScanIncompleteReason,
    scannedPackageCount: packagesScanned.length,
    contradictionAuditFailedReason: contraOutput.auditFailed
      ? (contraOutput.failureReason ?? "Contradiction auditor unavailable")
      : null,
    policyTruncatedReason,
  });
  ledger.append({
    state: fsm.state,
    actor: "S6_POLICY_GATE",
    summary: `Locked deterministic verdicts (${verifiedContradictions.length} span-verified contradiction edges).`,
    payload: rows.map((r) => ({ id: r.id, verdict: r.verdict, reasonCode: r.reasonCode })),
  });

  // Join parallel Naive Single-Prompt RAG baseline comparator and score missed traps against locked FSM verdicts
  const naiveRows = request.includeNaiveBaseline
    ? scoreNaiveAgainstFsm(await naivePromise, rows)
    : [];

  // S7: Seal SHA-256 Ledger & Persist
  fsm.transition("S7_LEDGER_SEAL", "sha256_seal");
  const modelsUsed = Array.from(
    new Set([
      ...answerOutput.modelsUsed,
      ...(contraOutput.modelUsed.startsWith("skipped:") || contraOutput.modelUsed === "none" ? [] : [contraOutput.modelUsed]),
    ]),
  );

  ledger.append({
    state: fsm.state,
    actor: "S7_LEDGER_SEAL",
    summary: `Sealed ${runId} in ${fsm.elapsedMs()}ms.`,
    payload: { runId, rowCount: rows.length, modelsUsed, failoverTriggered },
  });

  const events = ledger.snapshot();
  const verification = verifyLedgerChain(events);
  fsm.transition("DONE", verification.valid ? "ledger_verified" : "ledger_invalid");

  const result: AuditRunResult = {
    runId, createdAt: new Date().toISOString(), sourceLabel,
    ...(githubRepo ? { githubRepo } : {}),
    manifestFormat,
    ...(sbomScanIncompleteReason ? { sbomScanIncompleteReason } : {}),
    policyLines, packagesScanned, osvFindings: osvRes.findings, rows,
    contradictions: verifiedContradictions, naiveRows, ledger: events, ledgerValid: verification.valid,
    summary: {
      total: rows.length,
      pass: rows.filter((r) => r.verdict === "PASS").length,
      blockCve: rows.filter((r) => r.verdict === "BLOCK_CVE").length,
      blockContradiction: rows.filter((r) => r.verdict === "BLOCK_CONTRADICTION").length,
      humanSignOff: rows.filter((r) => r.verdict === "HUMAN_SIGN_OFF").length,
      quarantineInjection: rows.filter((r) => r.verdict === "QUARANTINE_INJECTION").length,
      failoverTriggered,
      ...(failoverNotes.length > 0 ? { failoverDetail: failoverNotes.join(" | ") } : {}),
      modelsUsed,
      durationMs: fsm.elapsedMs(),
      storageMode: currentStorageMode(),
    },
  };

  if (persist) {
    result.summary.storageMode = await saveAuditRun(result);
  }
  onProgress?.({ type: "result", state: "DONE", actor: "ORCHESTRATOR", elapsedMs: result.summary.durationMs, data: result });
  return result;
}
