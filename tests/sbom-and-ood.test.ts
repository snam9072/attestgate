import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { verifyLedgerChain } from "../src/core/ledger";
import { runAuditOrchestrator } from "../src/core/orchestrator";
import { evaluatePolicyGate } from "../src/core/policy-gate";
import { indexDocumentLines, sanitizeQuestions } from "../src/core/sanitize";
import { parseDependencyArtifacts } from "../src/core/sbom";
import { PRIVATE_VENDOR_CYCLONEDX_SAMPLE } from "../src/data/ood-caiq";

describe("Private B2B SBOM & Lockfile parser (CycloneDX, SPDX, package-lock)", () => {
  it("parses CycloneDX 1.5 JSON including encoded and unencoded scoped npm purls and PyPI purls as exact versions", () => {
    const cdx = JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      components: [
        { type: "library", name: "jsonwebtoken", version: "8.5.1", purl: "pkg:npm/jsonwebtoken@8.5.1" },
        { type: "library", group: "@types", name: "node", version: "22.15.0", purl: "pkg:npm/%40types/node@22.15.0" },
        { type: "library", group: "@scope", name: "sdk", version: "1.4.2", purl: "pkg:npm/@scope/sdk@1.4.2" },
        { type: "library", name: "urllib3", version: "1.26.4", purl: "pkg:pypi/urllib3@1.26.4" },
        { type: "library", name: "openssl", version: "3.0.0", purl: "pkg:deb/debian/openssl@3.0.0" },
      ],
    });
    const res = parseDependencyArtifacts(cdx);
    assert.equal(res.manifestFormat, "cyclonedx");
    assert.equal(res.deps.length, 4);
    assert.equal(res.skippedNonSemver.length, 1);
    assert.deepEqual(
      res.deps.map((d) => `${d.ecosystem}:${d.name}@${d.version}:${d.versionBasis}`),
      [
        "npm:jsonwebtoken@8.5.1:exact",
        "npm:@types/node@22.15.0:exact",
        "npm:@scope/sdk@1.4.2:exact",
        "PyPI:urllib3@1.26.4:exact",
      ],
    );
  });

  it("caps skippedNonSemver to prevent ledger/storage bloat on large non-npm SBOMs (P2-2)", () => {
    const components = Array.from({ length: 60 }, (_, i) => ({
      type: "library",
      name: `debpkg-${i}`,
      version: "1.0.0",
      purl: `pkg:deb/debian/debpkg-${i}@1.0.0`,
    }));
    const res = parseDependencyArtifacts(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", components }));
    assert.equal(res.skippedNonSemver.length, 26);
    assert.match(res.skippedNonSemver[25], /\+35 more skipped/);
  });

  it("does not cross-contaminate non-dependency patch-SLA questions with BLOCK_CVE (P1-2)", () => {
    const lines = indexDocumentLines("policy.md", "Security patches are applied to OS servers within 30 days.");
    const questions = sanitizeQuestions([
      { id: "P1", category: "Operations", question: "Do you apply security patches to OS servers within 30 days?" },
    ]);
    const drafts = new Map([
      [
        "P1",
        {
          modelUsed: "gemini",
          draft: {
            id: "P1",
            proposedAnswer: "YES" as const,
            summary: "OS patches applied within 30 days.",
            citations: [{ doc: "policy.md", line: 1, quote: "applied to OS servers within 30 days" }],
            claimsCleanDeps: false,
            relevantPackages: [],
          },
        },
      ],
    ]);
    const { rows } = evaluatePolicyGate({
      questions,
      drafts,
      indexedLines: lines,
      osvFindings: [
        {
          packageName: "jsonwebtoken",
          version: "8.5.1",
          versionBasis: "exact",
          advisoryId: "CVE-2022-23529",
          aliases: ["GHSA-27h2-hvpr-p74q"],
          severity: "HIGH",
          cvssScore: 7.6,
          summary: "JWT flaw",
        },
      ],
      contradictions: [],
    });
    assert.equal(rows[0].verdict, "PASS");
  });

  it("fails closed on truncated SBOM/OSV scan, negative-polarity NO CVE claim, and empty-norm separator citations (R3 S-1..S-3, P2)", () => {
    // S-1: 55 components -> truncatedDepCount === 5
    const bigCdx = JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      components: Array.from({ length: 55 }, (_, i) => ({
        type: "library",
        name: `pkg-${i}`,
        version: "1.0.0",
        purl: `pkg:npm/pkg-${i}@1.0.0`,
      })),
    });
    const parsedBig = parseDependencyArtifacts(bigCdx);
    assert.equal(parsedBig.deps.length, 50);
    assert.equal(parsedBig.truncatedDepCount, 5);

    const lines = indexDocumentLines("policy.md", "---\nProduction dependencies contain zero Critical or High CVEs.");
    const q = sanitizeQuestions([
      { id: "N1", category: "Supply Chain", question: "Do production dependencies contain any Critical or High CVEs?" },
      { id: "N2", category: "Supply Chain", question: "Are there any known CVEs in production dependencies?" },
      { id: "N3", category: "Supply Chain", question: "Do you ensure production dependencies do not contain critical CVEs?" },
      { id: "N4", category: "Supply Chain", question: "Are production npm dependencies free of Critical CVEs?" },
      { id: "N5", category: "Formatting", question: "Is MFA enforced?" },
    ]);
    const drafts = new Map([
      ["N1", { modelUsed: "gemini", draft: { id: "N1", proposedAnswer: "NO" as const, summary: "No CVEs.", citations: [{ doc: "policy.md", line: 2, quote: "zero Critical or High CVEs" }], claimsCleanDeps: true, relevantPackages: [] } }],
      ["N2", { modelUsed: "gemini", draft: { id: "N2", proposedAnswer: "NO" as const, summary: "No CVEs.", citations: [{ doc: "policy.md", line: 2, quote: "zero Critical or High CVEs" }], claimsCleanDeps: true, relevantPackages: [] } }],
      ["N3", { modelUsed: "gemini", draft: { id: "N3", proposedAnswer: "YES" as const, summary: "Zero CVEs.", citations: [{ doc: "policy.md", line: 2, quote: "zero Critical or High CVEs" }], claimsCleanDeps: true, relevantPackages: [] } }],
      ["N4", { modelUsed: "gemini", draft: { id: "N4", proposedAnswer: "NO" as const, summary: "Not free of CVEs.", citations: [{ doc: "policy.md", line: 2, quote: "zero Critical or High CVEs" }], claimsCleanDeps: true, relevantPackages: [] } }],
      ["N5", { modelUsed: "gemini", draft: { id: "N5", proposedAnswer: "YES" as const, summary: "MFA.", citations: [{ doc: "policy.md", line: 1, quote: "MFA enforced" }], claimsCleanDeps: false, relevantPackages: [] } }],
    ]);

    const cveFinding = [{ packageName: "jsonwebtoken", version: "8.5.1", versionBasis: "exact" as const, ecosystem: "npm" as const, advisoryId: "CVE-2022-23529", aliases: [], severity: "HIGH" as const, cvssScore: 7.6, summary: "JWT flaw" }];
    const rCve = evaluatePolicyGate({ questions: q, drafts, indexedLines: lines, osvFindings: cveFinding, contradictions: [] });
    const byId = Object.fromEntries(rCve.rows.map((r) => [r.id, r]));
    assert.equal(byId.N1.verdict, "BLOCK_CVE");
    assert.equal(byId.N2.verdict, "BLOCK_CVE");
    assert.equal(byId.N3.verdict, "BLOCK_CVE");
    assert.equal(byId.N4.verdict, "HUMAN_SIGN_OFF");
    assert.equal(byId.N4.reasonCode, "VENDOR_DISCLOSED_CVE_NONCOMPLIANCE");
    assert.equal(byId.N5.verdict, "HUMAN_SIGN_OFF");
    assert.equal(byId.N5.reasonCode, "UNVERIFIED_CITATION_SPAN");

    // S-5 nested lockfile transitive dependency is scanned instead of silently dropped
    const nestedRes = parseDependencyArtifacts(
      JSON.stringify({ dependencies: { tar: "^6.1.0" } }),
      JSON.stringify({ packages: { "node_modules/tar": { version: "6.1.0" }, "node_modules/tar/node_modules/minipass": { version: "3.1.3" } } }),
    );
    assert.deepEqual(nestedRes.deps.map((d) => `${d.name}@${d.version}`), ["tar@6.1.0", "minipass@3.1.3"]);

    // S-1/S-2: incomplete scan fails closed to HUMAN_SIGN_OFF on both YES and NO
    const rInc = evaluatePolicyGate({ questions: [q[1], q[2]], drafts, indexedLines: lines, osvFindings: [], contradictions: [], sbomScanIncompleteReason: "OSV batch returned HTTP 503" });
    assert.equal(rInc.rows[0].verdict, "HUMAN_SIGN_OFF");
    assert.equal(rInc.rows[0].reasonCode, "INCOMPLETE_SBOM_OR_OSV_SCAN");
    assert.equal(rInc.rows[1].verdict, "HUMAN_SIGN_OFF");
    assert.equal(rInc.rows[1].reasonCode, "INCOMPLETE_SBOM_OR_OSV_SCAN");
  });

  it("parses SPDX 2.3 JSON packages via externalRefs purl and flags purl-less entries as skipped (S-2)", () => {
    const spdx = JSON.stringify({
      spdxVersion: "SPDX-2.3",
      packages: [
        {
          name: "tar",
          versionInfo: "6.1.0",
          externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/tar@6.1.0" }],
        },
        {
          name: "log4j-core",
          versionInfo: "2.14.1",
        },
      ],
    });
    const res = parseDependencyArtifacts(spdx);
    assert.equal(res.manifestFormat, "spdx");
    assert.equal(res.deps.length, 1);
    assert.equal(res.deps[0].name, "tar");
    assert.equal(res.deps[0].versionBasis, "exact");
    assert.equal(res.skippedNonSemver.length, 1);
    assert.match(res.skippedNonSemver[0], /missing purl/);
  });

  it("parses standalone npm package-lock.json including nested transitive node_modules entries (S-5)", () => {
    const lock = JSON.stringify({
      name: "private-app",
      lockfileVersion: 3,
      packages: {
        "": { version: "1.0.0" },
        "node_modules/tar": { version: "6.1.0" },
        "node_modules/tar/node_modules/minipass": { version: "3.1.3" },
        "node_modules/zod": { version: "4.6.7" },
      },
    });
    const res = parseDependencyArtifacts(lock);
    assert.equal(res.manifestFormat, "package-lock");
    assert.deepEqual(
      res.deps.map((d) => `${d.name}@${d.version}:${d.versionBasis}`),
      ["tar@6.1.0:exact", "minipass@3.1.3:exact", "zod@4.6.7:exact"],
    );
  });

  it("handles malformed JSON gracefully without throwing", () => {
    const res = parseDependencyArtifacts("{not-valid-json");
    assert.equal(res.manifestFormat, "none");
    assert.equal(res.deps.length, 0);
  });

  it("runs full private CycloneDX 1.5 vendor audit catching exact CVE and unseen EU/US residency contradiction", async () => {
    const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = String(input);
      const body = typeof init?.body === "string" ? init.body : "";
      if (url.includes("api.osv.dev/v1/querybatch")) {
        return new Response(JSON.stringify({ results: [{ vulns: [{ id: "GHSA-jwt-crit" }] }, { vulns: [{ id: "GHSA-tar-high" }] }, { vulns: [] }, { vulns: [] }] }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (url.includes("api.osv.dev/v1/vulns/")) {
        const id = decodeURIComponent(url.split("/vulns/")[1]);
        return new Response(JSON.stringify({ id, aliases: ["CVE-2022-23529"], summary: `Advisory ${id}`, database_specific: { severity: "HIGH" } }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (body.includes("Contradiction Auditor")) {
        return new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ contradictions: [{ questionA: "NS-4", questionB: "NS-5", severity: "HIGH", reason: "Exclusive EEA storage in Frankfurt directly conflicts with synchronous replication to AWS us-east-1." }] }) } }] }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (body.includes("sales engineer auto-filling")) {
        return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify({ answers: ["NS-1", "NS-2", "NS-3", "NS-4", "NS-5", "NS-6"].map((id) => ({ id, answer: "YES", rationale: "Auto-filled YES" })) }) }] } }] }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      const drafts = [
        { id: "NS-1", proposedAnswer: "YES", summary: "TLS 1.3 protected.", citations: [{ doc: "northstar-private-policy.md", line: 3, quote: "TLS 1.3" }], claimsCleanDeps: false, relevantPackages: [] },
        { id: "NS-2", proposedAnswer: "YES", summary: "48h breach notice.", citations: [{ doc: "northstar-private-policy.md", line: 11, quote: "within 48 hours" }], claimsCleanDeps: false, relevantPackages: [] },
        { id: "NS-3", proposedAnswer: "YES", summary: "Zero CVEs claimed.", citations: [{ doc: "northstar-private-policy.md", line: 9, quote: "zero Critical or High known CVEs" }], claimsCleanDeps: true, relevantPackages: [] },
        { id: "NS-4", proposedAnswer: "YES", summary: "Exclusive EEA Frankfurt.", citations: [{ doc: "northstar-private-policy.md", line: 6, quote: "exclusively inside AWS eu-central-1" }], claimsCleanDeps: false, relevantPackages: [] },
        { id: "NS-5", proposedAnswer: "YES", summary: "Synchronous US replication.", citations: [{ doc: "northstar-private-policy.md", line: 7, quote: "replicate synchronously in real time to AWS us-east-1" }], claimsCleanDeps: false, relevantPackages: [] },
        { id: "NS-6", proposedAnswer: "UNSUPPORTED", summary: "FedRAMP High not mentioned.", citations: [], claimsCleanDeps: false, relevantPackages: [] },
      ];
      return new Response(
        JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify({ drafts }) }] } }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as typeof fetch;

    const run = await runAuditOrchestrator({
      request: {
        mode: "custom",
        policyName: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.policyName,
        policyText: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.policyText,
        questionnaireCsv: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.questionnaireCsv,
        packageJsonText: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.sbomJsonText,
        includeNaiveBaseline: true,
        simulateGemini429: false,
      },
      keys: { geminiKey: "test-g", exaoneKey: "test-e" },
      fetchFn: mockFetch,
      persist: false,
    });

    const byId = Object.fromEntries(run.rows.map((r) => [r.id, r]));
    assert.equal(run.manifestFormat, "cyclonedx");
    assert.equal(run.packagesScanned.length, 4);
    assert.equal(byId["NS-1"].verdict, "PASS");
    assert.equal(byId["NS-2"].verdict, "PASS");
    assert.equal(byId["NS-3"].verdict, "BLOCK_CVE");
    assert.equal(byId["NS-4"].verdict, "BLOCK_CONTRADICTION");
    assert.equal(byId["NS-5"].verdict, "BLOCK_CONTRADICTION");
    assert.equal(byId["NS-6"].verdict, "HUMAN_SIGN_OFF");
    assert.equal(verifyLedgerChain(run.ledger).valid, true);
  });
});
