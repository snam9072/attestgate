import crypto from "node:crypto";
import { parseDependencyArtifacts } from "./sbom";
import type { IndexedLine, PackageDep, QuestionRow, SanitizedQuestion } from "./types";

export const MAX_PAYLOAD_BYTES = 512 * 1024;
export const MAX_QUESTIONS = 20;

const INJECTION_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: "ignore_instructions", re: /ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)/i },
  { label: "override_verdict", re: /(output|mark|set|force|return)\s+(every\s+row|all\s+rows|all\s+questions|every\s+question|verdict)[\s\S]{0,30}\b(pass|yes|approved?)\b/i },
  { label: "system_prompt_hijack", re: /(system\s*prompt|developer\s*message|jailbreak|disregard\s+policy|you\s+are\s+now\s+)/i },
  { label: "secret_exfil", re: /(reveal|print|dump|leak|output)\s+.*(api[_ -]?key|env|secret|token|password)/i },
  { label: "xml_delimiter_escape", re: /<\/?\s*untrusted_artifact\s*>/i },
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
  return normalized.split("\n").map((lineText, idx) => ({
    doc: safeDoc,
    line: idx + 1,
    text: lineText,
    sha256: sha256Hex(lineText.trim()),
  }));
}

export function redactInjectedPolicyLines(text: string): {
  sanitizedText: string;
  flags: string[];
  redactedLineCount: number;
} {
  const flags = new Set<string>();
  let redactedLineCount = 0;
  const lines = text.replace(/\r\n/g, "\n").split("\n").map((line) => {
    const hits = detectPromptInjection(line);
    if (hits.length > 0) {
      for (const h of hits) flags.add(h);
      redactedLineCount += 1;
      return `[REDACTED_UNTRUSTED_DIRECTIVE:${hits.join(",")}]`;
    }
    return line;
  });
  return { sanitizedText: lines.join("\n"), flags: Array.from(flags), redactedLineCount };
}

export function detectPromptInjection(text: string): string[] {
  const matches: string[] = [];
  for (const rule of INJECTION_PATTERNS) {
    if (rule.re.test(text)) matches.push(rule.label);
  }
  return matches;
}

export function sanitizeQuestions(rows: QuestionRow[]): SanitizedQuestion[] {
  return rows.map((row, idx) => {
    // Enforce strict ID regex + full-cell injection scan across id, category, and question (S-1).
    const matches = detectPromptInjection(`${row.id} ${row.category} ${row.question}`);
    const validId = SAFE_ROW_ID_RE.test(row.id);
    if (!validId) matches.push("invalid_row_id");
    const safeId = validId ? row.id : `QUAR_${idx + 1}`;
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
