import type { OsvFinding } from "@/core/types";

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

function roundup(n: number): number {
  return Math.ceil(n * 10 - 1e-6) / 10;
}

export function computeCvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const metrics = new Map<string, string>();
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) metrics.set(k, v);
  }
  const av = AV[metrics.get("AV") ?? ""];
  const ac = AC[metrics.get("AC") ?? ""];
  const prKey = metrics.get("PR") ?? "";
  const ui = UI[metrics.get("UI") ?? ""];
  const s = metrics.get("S");
  const c = CIA[metrics.get("C") ?? ""];
  const i = CIA[metrics.get("I") ?? ""];
  const a = CIA[metrics.get("A") ?? ""];
  if (av === undefined || ac === undefined || ui === undefined || (s !== "U" && s !== "C") || c === undefined || i === undefined || a === undefined) {
    return null;
  }
  const pr =
    prKey === "N" ? 0.85
      : prKey === "L" ? (s === "C" ? 0.68 : 0.62)
        : prKey === "H" ? (s === "C" ? 0.5 : 0.27)
          : undefined;
  if (pr === undefined) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = s === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return s === "U" ? roundup(Math.min(impact + exploitability, 10)) : roundup(Math.min(1.08 * (impact + exploitability), 10));
}

export function severityFromCvss3Vectors(sevList?: Array<{ type?: string; score?: string }>): OsvFinding["severity"] {
  if (!Array.isArray(sevList)) return "UNKNOWN";
  let best: number | null = null;
  for (const item of sevList) {
    const score = computeCvss3BaseScore(item.score?.trim() ?? "");
    if (score !== null && (best === null || score > best)) best = score;
  }
  if (best === null) return "UNKNOWN";
  if (best >= 9.0) return "CRITICAL";
  if (best >= 7.0) return "HIGH";
  if (best >= 4.0) return "MODERATE";
  return "LOW";
}
