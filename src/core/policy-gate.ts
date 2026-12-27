import type {
  AuditedRowResult,
  CitationSpan,
  ContradictionEdge,
  GroundedDraft,
  IndexedLine,
  OsvFinding,
  SanitizedQuestion,
  VerifiedCitation,
} from "./types";

const SUPPLY_CHAIN_RE =
  /\b(cves?|cvss|vulnerabilit(?:y|ies)|npm|pypi|dependenc(?:y|ies)|supply\s*chain|ssrf|prototype\s*pollution|redos|advisor(?:y|ies)|http\s*client|utility\s*librar)/i;
const EXPLICIT_POSITIVE_CLEAN_Q_RE = /\b(free\s+of|zero|no\s+(?:known|critical|high)|without|patched\s+against|maintain\s+zero|do\s+not\s+contain)\b/i;

function normalizeText(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

function isSupplyChainQuestion(question: SanitizedQuestion, draft: GroundedDraft | undefined): boolean {
  const qLower = `${question.category} ${question.question}`.toLowerCase();
  return Boolean(draft?.claimsCleanDeps) || SUPPLY_CHAIN_RE.test(qLower);
}

// Fail-closed: YES always claims clean; NO on explicit positive-clean questions is disclosed non-compliance (HUMAN_SIGN_OFF);
// NO on presence/ambiguous questions ("Are there any CVEs?", "Do deps contain CVEs?") is treated as a clean claim -> BLOCK_CVE.
function isDisclosedNonComplianceNo(question: SanitizedQuestion, draft: GroundedDraft): boolean {
  return draft.proposedAnswer === "NO" && EXPLICIT_POSITIVE_CLEAN_Q_RE.test(question.question);
}

export function verifyCitations(
  citations: CitationSpan[],
  indexedLines: IndexedLine[],
): VerifiedCitation[] {
  const byDocLine = new Map<string, IndexedLine>();
  const byLineOnly = new Map<number, IndexedLine>();
  const uniqueDocs = new Set<string>();
  for (const row of indexedLines) {
    const docKey = row.doc.toLowerCase();
    uniqueDocs.add(docKey);
    byDocLine.set(`${docKey}:${row.line}`, row);
    if (!byLineOnly.has(row.line)) byLineOnly.set(row.line, row);
  }
  const allowLineFallback = uniqueDocs.size === 1;

  return citations.map((c) => {
    const exact = byDocLine.get(`${c.doc.toLowerCase()}:${c.line}`);
    const target = exact ?? (allowLineFallback ? byLineOnly.get(c.line) : undefined);
    if (!target) {
      return { ...c, verified: false, actualLine: null, lineSha256: null };
    }
    const actualNorm = normalizeText(target.text);
    const quoteNorm = normalizeText(c.quote);
    const quoteTokens = quoteNorm.split(" ").filter((t) => t.length >= 3);
    const hitTokens = quoteTokens.filter((t) => actualNorm.includes(t));
    const tokenRatio = quoteTokens.length > 0 ? hitTokens.length / quoteTokens.length : 0;
    const verified =
      actualNorm.length > 0 &&
      quoteNorm.length > 0 &&
      (actualNorm.includes(quoteNorm) || quoteNorm.includes(actualNorm) || tokenRatio >= 0.6);
    return {
      doc: target.doc,
      line: target.line,
      quote: c.quote,
      verified,
      actualLine: target.text,
      lineSha256: verified ? target.sha256 : null,
    };
  });
}

function matchRelevantCves(
  question: SanitizedQuestion,
  draft: GroundedDraft | undefined,
  findings: OsvFinding[],
): OsvFinding[] {
  const highOrCrit = findings.filter(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH" || (f.cvssScore ?? 0) >= 7.0,
  );
  if (highOrCrit.length === 0) return [];

  const qLower = `${question.category} ${question.question}`.toLowerCase();
  if (!isSupplyChainQuestion(question, draft)) return [];

  // Narrow to explicitly named packages if the question mentions specific ones
  const named = highOrCrit.filter(
    (f) =>
      qLower.includes(f.packageName.toLowerCase()) ||
      (draft?.relevantPackages ?? []).some((p) => p.toLowerCase() === f.packageName.toLowerCase()),
  );
  return named.length > 0 ? named : highOrCrit;
}

export function evaluatePolicyGate(params: {
  questions: SanitizedQuestion[];
  drafts: Map<string, { draft: GroundedDraft; modelUsed: string }>;
  indexedLines: IndexedLine[];
  osvFindings: OsvFinding[];
  contradictions: ContradictionEdge[];
  sbomScanIncompleteReason?: string | null;
  scannedPackageCount?: number;
  contradictionAuditFailedReason?: string | null;
  policyTruncatedReason?: string | null;
}): { rows: AuditedRowResult[]; verifiedContradictions: ContradictionEdge[] } {
  const {
    questions, drafts, indexedLines, osvFindings, contradictions,
    sbomScanIncompleteReason = null, scannedPackageCount, contradictionAuditFailedReason = null, policyTruncatedReason = null,
  } = params;

  // Pre-verify citations for every drafted row so S6 can deterministically validate S5 contradiction edges (F3).
  const verifiedById = new Map<string, VerifiedCitation[]>();
  const activeIds = new Set(questions.filter((q) => !q.quarantined).map((q) => q.id));
  for (const [id, entry] of drafts.entries()) {
    verifiedById.set(id, verifyCitations(entry.draft.citations, indexedLines));
  }

  const verifiedContradictions: ContradictionEdge[] = [];
  const contradictionMap = new Map<string, ContradictionEdge[]>();
  for (const edge of contradictions) {
    if (edge.questionA === edge.questionB) continue;
    if (!activeIds.has(edge.questionA) || !activeIds.has(edge.questionB)) continue;
    const citesA = (verifiedById.get(edge.questionA) ?? []).filter((c) => c.verified);
    const citesB = (verifiedById.get(edge.questionB) ?? []).filter((c) => c.verified);
    // Drop LLM-fabricated contradiction edges that lack verified [doc:line] anchors on both sides (F3).
    if (citesA.length === 0 || citesB.length === 0) continue;
    const groundedEdge: ContradictionEdge = {
      ...edge,
      citationA: `${citesA[0].doc}:${citesA[0].line}`,
      citationB: `${citesB[0].doc}:${citesB[0].line}`,
    };
    verifiedContradictions.push(groundedEdge);
    const listA = contradictionMap.get(edge.questionA) ?? [];
    listA.push(groundedEdge);
    contradictionMap.set(edge.questionA, listA);
    const listB = contradictionMap.get(edge.questionB) ?? [];
    listB.push(groundedEdge);
    contradictionMap.set(edge.questionB, listB);
  }

  const rows: AuditedRowResult[] = questions.map((q) => {
    if (q.quarantined) {
      return {
        id: q.id,
        category: q.category,
        question: q.question,
        verdict: "QUARANTINE_INJECTION",
        reasonCode: "PROMPT_INJECTION_DETECTED",
        explanation: `Blocked in S1 before LLM execution (matched: ${q.injectionMatches.join(", ")}).`,
        proposedAnswer: "QUARANTINED",
        citations: [],
        linkedCves: [],
        contradictionPeers: [],
        modelUsed: "deterministic:S1_SANITIZE",
      };
    }

    const entry = drafts.get(q.id);
    if (!entry) {
      return {
        id: q.id,
        category: q.category,
        question: q.question,
        verdict: "HUMAN_SIGN_OFF",
        reasonCode: "DRAFT_MISSING",
        explanation: "Agent did not return a structured draft for this question; routed to human sign-off.",
        proposedAnswer: "UNSUPPORTED",
        citations: [],
        linkedCves: [],
        contradictionPeers: [],
        modelUsed: "deterministic:FALLBACK",
      };
    }

    const { draft, modelUsed } = entry;
    const verifiedCitations = verifiedById.get(q.id) ?? [];
    const validCitations = verifiedCitations.filter((c) => c.verified);

    // Priority 1: Live OSV CVE & incomplete-scan guard — fail closed across YES and NO answers (F4, S-1, S-2, S-3).
    const supplyChainQ = isSupplyChainQuestion(q, draft);
    const matchedCves = matchRelevantCves(q, draft, osvFindings);
    if (matchedCves.length > 0 && draft.proposedAnswer !== "UNSUPPORTED") {
      if (isDisclosedNonComplianceNo(q, draft)) {
        const top = matchedCves[0];
        return {
          id: q.id, category: q.category, question: q.question,
          verdict: "HUMAN_SIGN_OFF", reasonCode: "VENDOR_DISCLOSED_CVE_NONCOMPLIANCE",
          explanation: `Vendor answered NO alongside live OSV.dev advisory ${top.packageName}@${top.version} (${top.advisoryId}, ${top.severity}); requires human sign-off.`,
          proposedAnswer: draft.proposedAnswer, citations: verifiedCitations,
          linkedCves: matchedCves.slice(0, 5), contradictionPeers: [], modelUsed,
        };
      }
      const exactCves = matchedCves.filter((c) => c.versionBasis === "exact");
      if (exactCves.length > 0) {
        const top = exactCves[0];
        return {
          id: q.id, category: q.category, question: q.question,
          verdict: "BLOCK_CVE", reasonCode: "LIVE_OSV_CVE_CONFLICT",
          explanation: `Live OSV.dev found ${exactCves.length} High/Critical advisory(s) on exact version ${top.packageName}@${top.version} (${top.advisoryId}, ${top.severity}).`,
          proposedAnswer: draft.proposedAnswer, citations: verifiedCitations,
          linkedCves: exactCves.slice(0, 5), contradictionPeers: [], modelUsed,
        };
      }
      const topRange = matchedCves[0];
      return {
        id: q.id, category: q.category, question: q.question,
        verdict: "HUMAN_SIGN_OFF", reasonCode: "LOCKFILE_REQUIRED_FOR_RANGE_CVE",
        explanation: `OSV.dev flagged range floor ${topRange.packageName}@${topRange.version} (${topRange.advisoryId}, ${topRange.severity}), but no lockfile was present to prove resolved version; requires human verification.`,
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations,
        linkedCves: matchedCves.slice(0, 5), contradictionPeers: [], modelUsed,
      };
    }
    if (supplyChainQ && draft.proposedAnswer !== "UNSUPPORTED" && sbomScanIncompleteReason) {
      return {
        id: q.id, category: q.category, question: q.question, verdict: "HUMAN_SIGN_OFF",
        reasonCode: "INCOMPLETE_SBOM_OR_OSV_SCAN",
        explanation: `Cannot auto-pass dependency attestation because SBOM/OSV verification was incomplete (${sbomScanIncompleteReason}); routed to human sign-off.`,
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: matchedCves.slice(0, 5), contradictionPeers: [], modelUsed,
      };
    }
    if (supplyChainQ && draft.proposedAnswer !== "UNSUPPORTED" && scannedPackageCount === 0) {
      return {
        id: q.id, category: q.category, question: q.question, verdict: "HUMAN_SIGN_OFF",
        reasonCode: "NO_SCANNED_DEPENDENCIES",
        explanation: "No supported dependencies were scanned from an SBOM or lockfile; cannot auto-pass supply-chain attestation.",
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: [], contradictionPeers: [], modelUsed,
      };
    }

    // Priority 2: Cross-row contradiction verified by auditor + S6 span anchors (F3)
    const edges = contradictionMap.get(q.id) ?? [];
    if (edges.length > 0) {
      const peers = Array.from(new Set(edges.map((e) => (e.questionA === q.id ? e.questionB : e.questionA))));
      return {
        id: q.id, category: q.category, question: q.question, verdict: "BLOCK_CONTRADICTION",
        reasonCode: "CROSS_ROW_POLICY_CONTRADICTION",
        explanation: edges.map((e) => `[${e.questionA} ↔ ${e.questionB}] ${e.reason}`).join(" | "),
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: [], contradictionPeers: peers, modelUsed,
      };
    }

    // Priority 3: Unsupported by policy -> mandatory legal abstention
    if (draft.proposedAnswer === "UNSUPPORTED") {
      return {
        id: q.id, category: q.category, question: q.question, verdict: "HUMAN_SIGN_OFF",
        reasonCode: "UNSUPPORTED_BY_POLICY",
        explanation: draft.summary || "Policy document does not contain evidence for this control.",
        proposedAnswer: "UNSUPPORTED", citations: verifiedCitations, linkedCves: [], contradictionPeers: [], modelUsed,
      };
    }

    // Priority 4: Evidence gate — require at least one span-verified [doc:line] citation
    if (validCitations.length === 0) {
      return {
        id: q.id, category: q.category, question: q.question, verdict: "HUMAN_SIGN_OFF",
        reasonCode: "UNVERIFIED_CITATION_SPAN",
        explanation: "Proposed answer lacked a verified [doc:line] citation span; routed to human sign-off.",
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: [], contradictionPeers: [], modelUsed,
      };
    }

    // Priority 5: Fail-closed on disclosed NO non-compliance or S5 contradiction auditor outage
    if (draft.proposedAnswer === "NO") {
      return {
        id: q.id, category: q.category, question: q.question, verdict: "HUMAN_SIGN_OFF",
        reasonCode: "VENDOR_DISCLOSED_NONCOMPLIANCE",
        explanation: "Vendor policy answered NO to this control; requires human risk review rather than auto-pass.",
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: [], contradictionPeers: [], modelUsed,
      };
    }
    if (contradictionAuditFailedReason) {
      return {
        id: q.id, category: q.category, question: q.question, verdict: "HUMAN_SIGN_OFF",
        reasonCode: "CONTRADICTION_AUDITOR_UNAVAILABLE",
        explanation: `Cannot auto-pass because cross-row contradiction audit failed (${contradictionAuditFailedReason}); routed to human sign-off.`,
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: [], contradictionPeers: [], modelUsed,
      };
    }
    if (policyTruncatedReason) {
      return {
        id: q.id, category: q.category, question: q.question, verdict: "HUMAN_SIGN_OFF",
        reasonCode: "POLICY_TRUNCATED_OR_INCOMPLETE",
        explanation: `Cannot auto-pass because policy text was truncated or incomplete (${policyTruncatedReason}); requires human review.`,
        proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: [], contradictionPeers: [], modelUsed,
      };
    }

    return {
      id: q.id, category: q.category, question: q.question, verdict: "PASS",
      reasonCode: "VERIFIED_GROUNDED_CONTROL", explanation: draft.summary,
      proposedAnswer: draft.proposedAnswer, citations: verifiedCitations, linkedCves: [], contradictionPeers: [], modelUsed,
    };
  });

  return { rows, verifiedContradictions };
}
