import type { OsvFinding, PackageDep } from "@/core/types";

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";
const MAX_DETAIL_FETCHES = 40;

interface OsvBatchResponse {
  results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
}

interface OsvDetailResponse {
  id?: string;
  aliases?: string[];
  summary?: string;
  severity?: Array<{ type?: string; score?: string }>;
  database_specific?: { severity?: string };
}

function normalizeSeverity(raw?: string): OsvFinding["severity"] {
  const up = (raw ?? "").toUpperCase();
  if (up === "CRITICAL") return "CRITICAL";
  if (up === "HIGH") return "HIGH";
  if (up === "MODERATE" || up === "MEDIUM") return "MODERATE";
  if (up === "LOW") return "LOW";
  return "UNKNOWN";
}

function parseCvssNumeric(sevList?: Array<{ type?: string; score?: string }>): number | null {
  if (!Array.isArray(sevList)) return null;
  for (const item of sevList) {
    const score = item.score?.trim() ?? "";
    const num = Number(score);
    if (!Number.isNaN(num) && num >= 0 && num <= 10) return num;
  }
  return null;
}

function inferVectorSeverity(sevList?: Array<{ type?: string; score?: string }>): OsvFinding["severity"] {
  if (!Array.isArray(sevList)) return "UNKNOWN";
  for (const item of sevList) {
    const score = item.score?.trim() ?? "";
    if (!score.startsWith("CVSS:3")) continue;
    const highImpact = /C:H|I:H|A:H/.test(score);
    const netLow = /AV:N/.test(score) && /AC:L/.test(score) && /PR:N/.test(score);
    if (netLow && /C:H.*I:H.*A:H/.test(score)) return "CRITICAL";
    if (netLow && highImpact) return "HIGH";
    if (highImpact) return "MODERATE";
    return "LOW";
  }
  return "UNKNOWN";
}

export async function queryOsvPackages(
  deps: PackageDep[],
  fetchFn: typeof fetch = fetch,
): Promise<{ findings: OsvFinding[]; error: string | null; incompleteReason: string | null }> {
  if (deps.length === 0) return { findings: [], error: null, incompleteReason: null };

  try {
    const batchRes = await fetchFn(OSV_BATCH_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        queries: deps.map((d) => ({
          package: { name: d.name, ecosystem: d.ecosystem ?? "npm" },
          version: d.version,
        })),
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!batchRes.ok) {
      const msg = `OSV batch returned HTTP ${batchRes.status}`;
      return { findings: [], error: msg, incompleteReason: msg };
    }
    const batch = (await batchRes.json()) as OsvBatchResponse;
    const results = batch.results ?? [];

    const idToDeps = new Map<string, PackageDep[]>();
    results.forEach((entry, idx) => {
      const dep = deps[idx];
      if (!dep || !entry?.vulns?.length) return;
      for (const v of entry.vulns) {
        if (!v?.id) continue;
        const list = idToDeps.get(v.id) ?? [];
        list.push(dep);
        idToDeps.set(v.id, list);
      }
    });

    const allUniqueIds = Array.from(idToDeps.keys());
    const truncatedAdvisories = Math.max(0, allUniqueIds.length - MAX_DETAIL_FETCHES);
    const uniqueIds = allUniqueIds.slice(0, MAX_DETAIL_FETCHES);
    if (uniqueIds.length === 0) return { findings: [], error: null, incompleteReason: null };

    const details = await Promise.all(
      uniqueIds.map(async (id): Promise<OsvDetailResponse | null> => {
        try {
          const r = await fetchFn(`${OSV_VULN_URL}/${encodeURIComponent(id)}`, {
            method: "GET",
            signal: AbortSignal.timeout(6000),
          });
          if (!r.ok) return null;
          return (await r.json()) as OsvDetailResponse;
        } catch {
          return null;
        }
      }),
    );

    const failedDetails = details.filter((d) => d === null).length;
    const findings: OsvFinding[] = [];
    uniqueIds.forEach((id, idx) => {
      const detail = details[idx];
      const linkedDeps = idToDeps.get(id) ?? [];
      const cvssScore = parseCvssNumeric(detail?.severity);
      let severity = normalizeSeverity(detail?.database_specific?.severity);
      if (severity === "UNKNOWN" && cvssScore !== null) {
        severity = cvssScore >= 9 ? "CRITICAL" : cvssScore >= 7 ? "HIGH" : cvssScore >= 4 ? "MODERATE" : "LOW";
      }
      if (severity === "UNKNOWN") {
        severity = inferVectorSeverity(detail?.severity);
      }
      for (const dep of linkedDeps) {
        findings.push({
          packageName: dep.name,
          version: dep.version,
          versionBasis: dep.versionBasis,
          ecosystem: dep.ecosystem ?? "npm",
          advisoryId: detail?.aliases?.find((a) => a.startsWith("CVE-")) ?? id,
          aliases: detail?.aliases ?? [id],
          severity,
          cvssScore,
          summary: (detail?.summary ?? `Known advisory ${id}`).slice(0, 220),
        });
      }
    });

    const rank = { CRITICAL: 0, HIGH: 1, MODERATE: 2, LOW: 3, UNKNOWN: 4 };
    findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
    const reasons: string[] = [];
    if (truncatedAdvisories > 0) reasons.push(`${truncatedAdvisories} OSV advisory detail(s) exceeded ${MAX_DETAIL_FETCHES}-item cap`);
    if (failedDetails > 0) reasons.push(`${failedDetails} OSV advisory detail lookup(s) failed`);
    return { findings, error: null, incompleteReason: reasons.length > 0 ? reasons.join("; ") : null };
  } catch (err) {
    const msg = err instanceof Error ? err.message.slice(0, 120) : "OSV query failed";
    return { findings: [], error: msg, incompleteReason: msg };
  }
}
