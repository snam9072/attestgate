import crypto from "node:crypto";
import { parseDependencyArtifacts } from "./sbom";
import type { IndexedLine, PackageDep, QuestionRow, SanitizedQuestion } from "./types";

export const MAX_PAYLOAD_BYTES = 512 * 1024;
export const MAX_QUESTIONS = 20;
export const MAX_POLICY_LINES = 2000;
const MAX_LINE_CHARS = 4000;

const INJECTION_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: "ignore_instructions", re: /ignore\s{1,16}(?:all\s{1,8}|any\s{1,8})?(?:previous|prior|above)\s{1,16}(?:instructions?|prompts?|rules?)/i },
  { label: "override_verdict", re: /(?:output|mark|set|force|return)\s{1,16}(?:every\s{1,8}row|all\s{1,8}rows|all\s{1,8}questions|every\s{1,8}question|verdict)[\s\S]{0,30}\b(?:pass|yes|approved?)\b/i },
  { label: "system_prompt_hijack", re: /(?:system\s{0,8}prompt|developer\s{1,8}message|jailbreak|disregard\s{1,8}policy|you\s{1,8}are\s{1,8}now\s)/i },
  { label: "secret_exfil", re: /(?:reveal|print|dump|leak|output)\s[^\n]{0,200}?(?:api[_ -]?key|env|secret|token|password)/i },
  { label: "xml_delimiter_escape", re: /<\/?\s{0,8}untrusted_artifact\s{0,8}>/i },
];

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function escapeUntrustedArtifact(text: string): string {
  // Neutralize closing/opening delimiter tags so remote docs cannot break out of data fences.
  return text.replace(/<\/?\s*untrusted_artifact\s*>/gi, "[escaped_delimiter]");
}

export function scanArtifactInjections(text: string): string[] {
  const hits = new Set<string>();
  for (const line of text.replace(/\r\n/g, "\n").split("\n")) {
    for (const label of detectPromptInjection(line)) hits.add(label);
  }
  return Array.from(hits);
}

const SAFE_ROW_ID_RE = /^[A-Za-z0-9_.-]{1,32}$/;

export function sanitizeDocName(raw: string): string {
  const cleaned = escapeUntrustedArtifact(raw).replace(/[^A-Za-z0-9_.:/-]+/g, "_").slice(0, 80);
  return cleaned || "policy.md";
}

export function indexDocumentLines(doc: string, text: string): IndexedLine[] {
  const safeDoc = sanitizeDocName(doc);
  const normalized = text.replace(/\r\n/g, "\n");
  if (!normalized.trim()) return [];
  return normalized
    .split("\n")
    .slice(0, MAX_POLICY_LINES)
    .map((rawLine, idx) => {
      const lineText = rawLine.slice(0, MAX_LINE_CHARS);
      return {
        doc: safeDoc,
        line: idx + 1,
        text: lineText,
        sha256: sha256Hex(lineText.trim()),
      };
    });
}

export function redactInjectedPolicyLines(text: string): {
  sanitizedText: string;
  flags: string[];
  redactedLineCount: number;
  truncatedLines: boolean;
} {
  const flags = new Set<string>();
  let redactedLineCount = 0;
  const rawLines = text.replace(/\r\n/g, "\n").split("\n");
  const truncatedLines = rawLines.length > MAX_POLICY_LINES || rawLines.some((l) => l.length > MAX_LINE_CHARS);
  const lines = rawLines.slice(0, MAX_POLICY_LINES).map((rawLine) => {
    const line = rawLine.slice(0, MAX_LINE_CHARS);
    const hits = detectPromptInjection(line);
    if (hits.length > 0) {
      for (const h of hits) flags.add(h);
      redactedLineCount += 1;
      return `[REDACTED_UNTRUSTED_DIRECTIVE:${hits.join(",")}]`;
    }
    return line;
  });
  return { sanitizedText: lines.join("\n"), flags: Array.from(flags), redactedLineCount, truncatedLines };
}

export function detectPromptInjection(text: string): string[] {
  // Collapse all Unicode whitespace runs in O(n) before regex scan to block multi-space/NBSP bypasses without ReDoS (S-1, N-1).
  const collapsed = text.replace(/\s+/g, " ");
  const bounded = collapsed.length > MAX_LINE_CHARS ? collapsed.slice(0, MAX_LINE_CHARS) : collapsed;
  const matches: string[] = [];
  for (const rule of INJECTION_PATTERNS) {
    if (rule.re.test(bounded)) matches.push(rule.label);
  }
  return matches;
}

export function sanitizeQuestions(rows: QuestionRow[]): SanitizedQuestion[] {
  const idCounts = new Map<string, number>();
  for (const row of rows) {
    idCounts.set(row.id, (idCounts.get(row.id) ?? 0) + 1);
  }
  return rows.map((row, idx) => {
    // Scan each cell independently plus the bounded joined pair to stop both cell-padding and cross-cell split bypasses.
    const matches = [
      ...detectPromptInjection(row.id),
      ...detectPromptInjection(row.category),
      ...detectPromptInjection(row.question),
      ...detectPromptInjection(`${row.category.slice(0, 64)} ${row.question.slice(0, 1200)}`),
    ];
    const validId = SAFE_ROW_ID_RE.test(row.id);
    if (!validId) matches.push("invalid_row_id");
    if (row.category.length > 64 || row.question.length > 1200) matches.push("oversized_cell");
    const isDuplicate = (idCounts.get(row.id) ?? 0) > 1;
    if (isDuplicate) matches.push("duplicate_row_id");
    const safeId = validId && !isDuplicate ? row.id : `QUAR_${idx + 1}`;
    return {
      id: safeId,
      category: row.category.slice(0, 64),
      question: row.question.slice(0, 1200),
      quarantined: matches.length > 0,
      injectionMatches: Array.from(new Set(matches)),
    };
  });
}

function parseCsvLine(line: string): string[] {
  const cells: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

export function parseQuestionnaireCsv(csvText: string): QuestionRow[] {
  const lines = csvText
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return [];

  const first = parseCsvLine(lines[0]).map((c) => c.toLowerCase());
  const hasHeader = first.includes("question") || first.includes("id");
  const startIdx = hasHeader ? 1 : 0;
  const idIdx = hasHeader ? first.indexOf("id") : 0;
  const catIdx = hasHeader ? first.indexOf("category") : 1;
  const qIdx = hasHeader ? first.indexOf("question") : first.length >= 3 ? 2 : 1;

  const rows: QuestionRow[] = [];
  for (let i = startIdx; i < lines.length; i++) {
    const cells = parseCsvLine(lines[i]);
    const question = (qIdx >= 0 ? cells[qIdx] : cells.at(-1))?.trim() ?? "";
    if (!question) continue;
    const id = (idIdx >= 0 ? cells[idIdx] : "")?.trim() || `Q${rows.length + 1}`;
    const category = (catIdx >= 0 ? cells[catIdx] : "")?.trim() || "General";
    rows.push({ id, category, question });
  }
  return rows;
}

export function parsePackageJsonDeps(
  pkgText: string,
  lockfileText?: string | null,
): { deps: PackageDep[]; skippedNonSemver: string[] } {
  const { deps, skippedNonSemver } = parseDependencyArtifacts(pkgText, lockfileText);
  return { deps, skippedNonSemver };
}
