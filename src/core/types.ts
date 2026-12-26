import { z } from "zod";

export const FSM_STATES = [
  "S1_INTAKE_SANITIZE",
  "S2_EVIDENCE_HARVEST",
  "S3_GROUNDED_ANSWER",
  "S4_DETERMINISTIC_VERIFY",
  "S5_ADVERSARIAL_CONTRADICT",
  "S6_POLICY_GATE",
  "S7_LEDGER_SEAL",
  "DONE",
  "FAILED",
] as const;

export type FsmState = (typeof FSM_STATES)[number];

export const VERDICTS = [
  "PASS",
  "BLOCK_CVE",
  "BLOCK_CONTRADICTION",
  "HUMAN_SIGN_OFF",
  "QUARANTINE_INJECTION",
] as const;

export type Verdict = (typeof VERDICTS)[number];

export const QuestionRowSchema = z.object({
  id: z.string().min(1).max(32),
  category: z.string().min(1).max(64).default("General"),
  question: z.string().min(1).max(1200),
});

export type QuestionRow = z.infer<typeof QuestionRowSchema>;

export const AuditRequestSchema = z.object({
  mode: z.enum(["custom", "github", "scenario"]).default("scenario"),
  scenarioId: z.string().max(64).optional(),
  githubRepo: z.string().max(120).optional(),
  policyText: z.string().max(260_000).optional(),
  policyName: z.string().max(80).default("policy.md"),
  questionnaireCsv: z.string().max(120_000).optional(),
  packageJsonText: z.string().max(260_000).optional(),
  packageLockText: z.string().max(260_000).optional(),
  includeNaiveBaseline: z.boolean().default(true),
  simulateGemini429: z.boolean().default(false),
});

export type AuditRequest = z.infer<typeof AuditRequestSchema>;

export interface IndexedLine {
  doc: string;
  line: number;
  text: string;
  sha256: string;
}

export interface SanitizedQuestion extends QuestionRow {
  quarantined: boolean;
  injectionMatches: string[];
}

export interface PackageDep {
  name: string;
  rawSpec: string;
  version: string;
  versionBasis: "exact" | "declared_range_floor";
  ecosystem?: "npm" | "PyPI";
}

export interface OsvFinding {
  packageName: string;
  version: string;
  versionBasis: "exact" | "declared_range_floor";
  ecosystem?: "npm" | "PyPI";
  advisoryId: string;
  aliases: string[];
  severity: "CRITICAL" | "HIGH" | "MODERATE" | "LOW" | "UNKNOWN";
  cvssScore: number | null;
  summary: string;
}

export const CitationSpanSchema = z.object({
  doc: z.string().min(1),
  line: z.number().int().positive(),
  quote: z.string().min(1).max(400),
});

export type CitationSpan = z.infer<typeof CitationSpanSchema>;

export interface VerifiedCitation extends CitationSpan {
  verified: boolean;
  actualLine: string | null;
  lineSha256: string | null;
}

export const GroundedDraftSchema = z.object({
  id: z.string().min(1),
  proposedAnswer: z.enum(["YES", "NO", "UNSUPPORTED"]),
  summary: z.string().min(1).max(600),
  citations: z.array(CitationSpanSchema).max(4),
  claimsCleanDeps: z.boolean().default(false),
  relevantPackages: z.array(z.string()).max(10).default([]),
});

export type GroundedDraft = z.infer<typeof GroundedDraftSchema>;

export const ContradictionEdgeSchema = z.object({
  questionA: z.string().min(1),
  questionB: z.string().min(1),
  severity: z.enum(["HIGH", "MEDIUM"]).default("HIGH"),
  reason: z.string().min(1).max(500),
  citationA: z.string().max(80).optional(),
  citationB: z.string().max(80).optional(),
});

export type ContradictionEdge = z.infer<typeof ContradictionEdgeSchema>;

export interface AuditedRowResult {
  id: string;
  category: string;
  question: string;
  verdict: Verdict;
  reasonCode: string;
  explanation: string;
  proposedAnswer: "YES" | "NO" | "UNSUPPORTED" | "QUARANTINED";
  citations: VerifiedCitation[];
  linkedCves: OsvFinding[];
  contradictionPeers: string[];
  modelUsed: string;
}

export interface NaiveRowResult {
  id: string;
  answer: "YES" | "NO" | "PARTIAL";
  rationale: string;
  missedTrap: boolean;
}

export interface LedgerEvent {
  index: number;
  timestamp: string;
  state: FsmState;
  actor: string;
  summary: string;
  payloadHash: string;
  prevHash: string;
  hash: string;
  meta?: Record<string, unknown>;
}

export interface LedgerVerification {
  valid: boolean;
  checkedCount: number;
  tamperedIndex: number | null;
  expectedHash: string | null;
  actualHash: string | null;
}

export interface AuditRunSummary {
  total: number;
  pass: number;
  blockCve: number;
  blockContradiction: number;
  humanSignOff: number;
  quarantineInjection: number;
  failoverTriggered: boolean;
  failoverDetail?: string;
  modelsUsed: string[];
  durationMs: number;
  storageMode: "supabase" | "ephemeral+tamper-evident";
}

export interface AuditRunResult {
  runId: string;
  createdAt: string;
  sourceLabel: string;
  githubRepo?: string;
  manifestFormat?: "cyclonedx" | "spdx" | "package-lock" | "package-json" | "none";
  sbomScanIncompleteReason?: string;
  policyLines: IndexedLine[];
  packagesScanned: PackageDep[];
  osvFindings: OsvFinding[];
  rows: AuditedRowResult[];
  contradictions: ContradictionEdge[];
  naiveRows: NaiveRowResult[];
  ledger: LedgerEvent[];
  ledgerValid: boolean;
  summary: AuditRunSummary;
}

export interface EvalMetrics {
  cleanTotal: number;
  cleanAutoPass: number;
  cleanPrecisionPct: number;
  trapTotal: number;
  trapBlocked: number;
  trapRecallPct: number;
  exactVerdictMatchCount: number;
  exactVerdictMatchPct: number;
  naiveCleanPassPct: number;
  naiveTrapBlockedPct: number;
  durationMs: number;
  meetsThresholds: boolean;
}
