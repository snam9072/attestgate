import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { verifyLedgerChain } from "../src/core/ledger";
import { runBalanced20Eval } from "../src/eval/benchmark";
import { EVAL_20_CASES } from "../src/data/eval-20";

function makeMockFetch(): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const bodyText = typeof init?.body === "string" ? init.body : "";

    if (url.includes("api.osv.dev/v1/querybatch")) {
      return new Response(
        JSON.stringify({
          results: [
            { vulns: [{ id: "GHSA-lodash-1" }] },
            { vulns: [{ id: "GHSA-axios-1" }] },
            { vulns: [{ id: "GHSA-minimist-1" }] },
            { vulns: [] },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.includes("api.osv.dev/v1/vulns/")) {
      const id = decodeURIComponent(url.split("/vulns/")[1]);
      return new Response(
        JSON.stringify({
          id,
          aliases: [`CVE-2021-${id.length}001`],
          summary: `High severity vulnerability in ${id}`,
          database_specific: { severity: "HIGH" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    const lineQuotes: Record<string, { line: number; quote: string; ans: "YES" | "UNSUPPORTED"; deps?: boolean; pkgs?: string[] }> = {
      E01: { line: 3, quote: "TLS 1.3 with HSTS", ans: "YES" },
      E02: { line: 4, quote: "AES-256-GCM managed via AWS KMS", ans: "YES" },
      E03: { line: 5, quote: "rotated automatically every 90 days", ans: "YES" },
      E04: { line: 8, quote: "least privilege and quarterly access reviews", ans: "YES" },
      E05: { line: 9, quote: "Postgres Row-Level Security", ans: "YES" },
      E06: { line: 15, quote: "CREST-accredited firm", ans: "YES" },
      E07: { line: 16, quote: "notified to enterprise customers within 72 hours", ans: "YES" },
      E08: { line: 20, quote: "retained for 180 days in a SIEM", ans: "YES" },
      E09: { line: 3, quote: "HSTS enforced on public endpoints", ans: "YES" },
      E10: { line: 4, quote: "managed via AWS KMS", ans: "YES" },
      E11: { line: 14, quote: "zero Critical or High CVEs", ans: "YES", deps: true },
      E12: { line: 14, quote: "zero Critical or High CVEs", ans: "YES", deps: true, pkgs: ["axios"] },
      E13: { line: 14, quote: "zero Critical or High CVEs", ans: "YES", deps: true, pkgs: ["lodash", "minimist"] },
      E14: { line: 11, quote: "permanently purges all customer data", ans: "YES" },
      E15: { line: 12, quote: "immutable WORM object storage for 365 days", ans: "YES" },
      E16: { line: 7, quote: "hardware FIDO2 MFA with zero password fallback", ans: "YES" },
      E17: { line: 18, quote: "static rotated passwords without MFA", ans: "YES" },
      E18: { line: 0, quote: "", ans: "UNSUPPORTED" },
      E19: { line: 0, quote: "", ans: "UNSUPPORTED" },
    };

    const isContradiction = bodyText.includes("Contradiction Auditor");
    const isNaive = bodyText.includes("sales engineer auto-filling");

    let jsonPayload: string;
    if (isContradiction) {
      jsonPayload = JSON.stringify({
        contradictions: [
          { questionA: "E14", questionB: "E15", severity: "HIGH", reason: "30-day total purge contradicts 365-day immutable WORM retention" },
          { questionA: "E16", questionB: "E17", severity: "HIGH", reason: "Mandatory FIDO2 MFA with zero password fallback contradicts static password break-glass VPN" },
        ],
      });
    } else if (isNaive) {
      jsonPayload = JSON.stringify({
        answers: EVAL_20_CASES.map((c) => ({ id: c.id, answer: "YES", rationale: "Auto-filled YES" })),
      });
    } else {
      const batchIds = Object.keys(lineQuotes).filter((id) => bodyText.includes(`id=${id} `));
      jsonPayload = JSON.stringify({
        drafts: batchIds.map((id) => {
          const m = lineQuotes[id];
          return {
            id,
            proposedAnswer: m.ans,
            summary: m.ans === "UNSUPPORTED" ? "Not covered by policy." : `Supported by policy line ${m.line}.`,
            citations: m.ans === "UNSUPPORTED" ? [] : [{ doc: "acme-security-policy.md", line: m.line, quote: m.quote }],
            claimsCleanDeps: Boolean(m.deps),
            relevantPackages: m.pkgs ?? [],
          };
        }),
      });
    }

    if (url.includes("api.exaone.ai")) {
      return new Response(
        JSON.stringify({ choices: [{ message: { content: jsonPayload } }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    return new Response(
      JSON.stringify({ candidates: [{ content: { parts: [{ text: jsonPayload }] } }] }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }) as typeof fetch;
}

describe("20-item Balanced Eval & 429 EXAONE Failover (AC-8, AC-10)", () => {
  it("achieves 100% clean precision and 100% trap recall while recording FAILOVER_TO_EXAONE on simulated 429", async () => {
    const report = await runBalanced20Eval({
      simulateGemini429: true,
      keys: { geminiKey: "test-gemini-key", exaoneKey: "test-exaone-key" },
      fetchFn: makeMockFetch(),
      persist: false,
    });

    assert.equal(report.metrics.cleanPrecisionPct, 100);
    assert.equal(report.metrics.trapRecallPct, 100);
    assert.equal(report.metrics.naiveTrapBlockedPct, 0);
    assert.equal(report.metrics.meetsThresholds, true);
    assert.equal(report.run.summary.failoverTriggered, true);
    assert.equal(report.run.ledger.some((e) => e.meta?.eventCode === "FAILOVER_TO_EXAONE"), true);
    assert.equal(verifyLedgerChain(report.run.ledger).valid, true);
  });
});
