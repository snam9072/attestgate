import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { queryOsvPackages } from "../src/connectors/osv";
import { verifyLedgerChain, verifyRowsAgainstLedger } from "../src/core/ledger";
import { runAuditOrchestrator } from "../src/core/orchestrator";
import { evaluatePolicyGate } from "../src/core/policy-gate";
import { indexDocumentLines, sanitizeQuestions } from "../src/core/sanitize";
import { runBalanced20Eval } from "../src/eval/benchmark";
import { EVAL_20_CASES, EVAL_20_POLICY_NAME, EVAL_20_POLICY_TEXT } from "../src/data/eval-20";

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
    assert.equal(report.metrics.exactVerdictMatchPct, 100);
    assert.equal(report.metrics.naiveTrapBlockedPct, 0);
    assert.equal(report.metrics.meetsThresholds, true);
    assert.equal(report.run.summary.failoverTriggered, true);
    assert.equal(report.run.ledger.some((e) => e.meta?.eventCode === "FAILOVER_TO_EXAONE"), true);
    assert.equal(verifyLedgerChain(report.run.ledger).valid, true);
    assert.equal(verifyRowsAgainstLedger(report.run.ledger, report.run.rows).valid, true);
  });

  it("fails closed when S5 contradiction auditor fails across all models (never auto-PASS)", async () => {
    const baseFetch = makeMockFetch();
    const failS5Fetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const bodyText = typeof init?.body === "string" ? init.body : "";
      if (bodyText.includes("Contradiction Auditor")) {
        return new Response("upstream unavailable", { status: 503 });
      }
      return baseFetch(input, init);
    }) as typeof fetch;

    const run = await runAuditOrchestrator({
      request: {
        mode: "custom",
        policyName: EVAL_20_POLICY_NAME,
        policyText: EVAL_20_POLICY_TEXT,
        questionnaireCsv: "id,category,question\nE14,Retention,Is customer data purged within 30 days?\nE15,DR,Are immutable WORM backups kept 365 days?",
        packageJsonText: JSON.stringify({ dependencies: { zod: "4.6.7" } }),
        includeNaiveBaseline: false,
        simulateGemini429: false,
      },
      keys: { geminiKey: "test-g", exaoneKey: "test-e" },
      fetchFn: failS5Fetch,
      persist: false,
    });

    assert.equal(run.rows.every((r) => r.verdict === "HUMAN_SIGN_OFF"), true);
    assert.equal(run.rows.every((r) => r.reasonCode === "CONTRADICTION_AUDITOR_UNAVAILABLE"), true);
    assert.equal(run.summary.failoverTriggered, true);
  });

  it("fails closed on Maven log4j SBOM, malformed SBOM JSON, empty SBOM, and disclosed NO answers without false-blocking SBOM availability", async () => {
    const lines = indexDocumentLines(
      "policy.md",
      "Production dependencies contain zero Critical or High CVEs.\nWe provide a CycloneDX SBOM to enterprise customers upon request.\nSOC 2 Type II is not currently held.",
    );
    const mockS3 = (drafts: unknown[]) =>
      (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const url = String(input);
        const body = typeof init?.body === "string" ? init.body : "";
        if (url.includes("api.osv.dev")) return new Response(JSON.stringify({ results: [] }), { status: 200 });
        if (body.includes("Contradiction Auditor")) {
          return new Response(JSON.stringify({ choices: [{ message: { content: '{"contradictions":[]}' } }] }), { status: 200 });
        }
        return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify({ drafts }) }] } }] }), { status: 200 });
      }) as typeof fetch;

    const cveDraft = [{ id: "Q1", proposedAnswer: "YES", summary: "Zero CVEs.", citations: [{ doc: "policy.md", line: 1, quote: "zero Critical or High CVEs" }], claimsCleanDeps: true, relevantPackages: [] }];
    const mavenSbom = JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      components: [{ type: "library", name: "log4j-core", version: "2.14.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }],
    });

    for (const [label, pkgText, expectedReason] of [
      ["maven", mavenSbom, "INCOMPLETE_SBOM_OR_OSV_SCAN"],
      ["malformed", "{not-json", "INCOMPLETE_SBOM_OR_OSV_SCAN"],
      ["empty", JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", components: [] }), "NO_SCANNED_DEPENDENCIES"],
    ] as const) {
      const run = await runAuditOrchestrator({
        request: {
          mode: "custom",
          policyName: "policy.md",
          policyText: lines.map((l) => l.text).join("\n"),
          questionnaireCsv: "id,category,question\nQ1,Supply Chain,Are production dependencies free of Critical or High CVEs?",
          packageJsonText: pkgText,
          includeNaiveBaseline: false,
          simulateGemini429: false,
        },
        keys: { geminiKey: "test-g", exaoneKey: "test-e" },
        fetchFn: mockS3(cveDraft),
        persist: false,
      });
      assert.equal(run.rows[0].verdict, "HUMAN_SIGN_OFF", `${label} SBOM must fail closed`);
      assert.equal(run.rows[0].reasonCode, expectedReason, `${label} reason mismatch`);
    }

    // Disclosed NO answer on non-CVE control must not PASS; SBOM availability YES must not falsely BLOCK_CVE
    const q = sanitizeQuestions([
      { id: "S1", category: "Assurance", question: "Do you provide a CycloneDX SBOM to enterprise customers upon request?" },
      { id: "S2", category: "Compliance", question: "Do you hold an active SOC 2 Type II report?" },
    ]);
    const drafts = new Map([
      ["S1", { modelUsed: "gemini", draft: { id: "S1", proposedAnswer: "YES" as const, summary: "SBOM provided.", citations: [{ doc: "policy.md", line: 2, quote: "provide a CycloneDX SBOM" }], claimsCleanDeps: false, relevantPackages: [] } }],
      ["S2", { modelUsed: "gemini", draft: { id: "S2", proposedAnswer: "NO" as const, summary: "Not currently held.", citations: [{ doc: "policy.md", line: 3, quote: "SOC 2 Type II is not currently held" }], claimsCleanDeps: false, relevantPackages: [] } }],
    ]);
    const gate = evaluatePolicyGate({
      questions: q,
      drafts,
      indexedLines: lines,
      osvFindings: [{ packageName: "lodash", version: "4.17.20", versionBasis: "exact", advisoryId: "CVE-2021-23337", aliases: [], severity: "HIGH", cvssScore: null, summary: "lodash" }],
      contradictions: [],
      scannedPackageCount: 1,
    });
    assert.equal(gate.rows[0].verdict, "PASS");
    assert.equal(gate.rows[1].verdict, "HUMAN_SIGN_OFF");
    assert.equal(gate.rows[1].reasonCode, "VENDOR_DISCLOSED_NONCOMPLIANCE");
  });

  it("omits fabricated numeric cvssScore when OSV returns only a CVSS vector string", async () => {
    const vectorFetch = (async (input: RequestInfo | URL): Promise<Response> => {
      const url = String(input);
      if (url.includes("querybatch")) {
        return new Response(JSON.stringify({ results: [{ vulns: [{ id: "GHSA-vec-1" }] }] }), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          id: "GHSA-vec-1",
          aliases: ["CVE-2025-0001"],
          database_specific: { severity: "CRITICAL" },
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" }],
        }),
        { status: 200 },
      );
    }) as typeof fetch;

    const osv = await queryOsvPackages([{ name: "pkg", rawSpec: "1.0.0", version: "1.0.0", versionBasis: "exact", ecosystem: "npm" }], vectorFetch);
    assert.equal(osv.findings.length, 1);
    assert.equal(osv.findings[0].severity, "CRITICAL");
    assert.equal(osv.findings[0].cvssScore, null);
  });
});
