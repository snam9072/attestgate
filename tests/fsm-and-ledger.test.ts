import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AuditFsm, BudgetExceededError, IllegalTransitionError } from "../src/core/fsm";
import { AuditLedger, verifyLedgerChain, verifyRowsAgainstLedger } from "../src/core/ledger";

describe("AuditFsm deterministic transitions & budgets", () => {
  it("enforces the legal 7-stage happy path to DONE", () => {
    const fsm = new AuditFsm(6, 60_000);
    assert.equal(fsm.state, "S1_INTAKE_SANITIZE");
    fsm.transition("S2_EVIDENCE_HARVEST");
    fsm.transition("S3_GROUNDED_ANSWER");
    fsm.transition("S4_DETERMINISTIC_VERIFY");
    fsm.transition("S5_ADVERSARIAL_CONTRADICT");
    fsm.transition("S6_POLICY_GATE");
    fsm.transition("S7_LEDGER_SEAL");
    fsm.transition("DONE");
    assert.equal(fsm.state, "DONE");
    assert.equal(fsm.history.length, 7);
  });

  it("rejects illegal stage skips (e.g. S1 -> S6 or S3 -> DONE)", () => {
    const fsm = new AuditFsm();
    assert.throws(() => fsm.transition("S6_POLICY_GATE"), IllegalTransitionError);
    fsm.transition("S2_EVIDENCE_HARVEST");
    fsm.transition("S3_GROUNDED_ANSWER");
    assert.throws(() => fsm.transition("DONE"), IllegalTransitionError);
  });

  it("enforces per-run LLM call budget", () => {
    const fsm = new AuditFsm(2, 60_000);
    assert.equal(fsm.consumeLlmCall("call1"), 1);
    assert.equal(fsm.consumeLlmCall("call2"), 2);
    assert.throws(() => fsm.consumeLlmCall("call3"), BudgetExceededError);
  });
});

describe("AuditLedger SHA-256 hash chain (AC-9)", () => {
  it("verifies an untampered chain", () => {
    const ledger = new AuditLedger();
    ledger.append({ state: "S1_INTAKE_SANITIZE", actor: "S1", summary: "ok", payload: { n: 10 } });
    ledger.append({ state: "S2_EVIDENCE_HARVEST", actor: "S2", summary: "osv", payload: { vulns: 2 } });
    ledger.append({ state: "S7_LEDGER_SEAL", actor: "S7", summary: "sealed", payload: { pass: 8 } });

    const res = verifyLedgerChain(ledger.snapshot());
    assert.equal(res.valid, true);
    assert.equal(res.checkedCount, 3);
    assert.equal(res.tamperedIndex, null);
  });

  it("detects single-field tampering with exact index and hash mismatch", () => {
    const ledger = new AuditLedger();
    ledger.append({ state: "S1_INTAKE_SANITIZE", actor: "S1", summary: "clean", payload: { n: 5 } });
    ledger.append({ state: "S6_POLICY_GATE", actor: "S6", summary: "blocked 2 CVEs", payload: { block: 2 } });
    ledger.append({ state: "S7_LEDGER_SEAL", actor: "S7", summary: "done", payload: { ok: true } });

    const tampered = ledger.snapshot();
    tampered[1].summary = "passed all rows";

    const res = verifyLedgerChain(tampered);
    assert.equal(res.valid, false);
    assert.equal(res.tamperedIndex, 1);
    assert.notEqual(res.expectedHash, res.actualHash);
  });

  it("detects tampered verdict rows against the S6_POLICY_GATE payloadHash", () => {
    const ledger = new AuditLedger();
    const originalRows = [
      { id: "Q1", verdict: "PASS", reasonCode: "VERIFIED_GROUNDED_CONTROL" },
      { id: "Q5", verdict: "BLOCK_CVE", reasonCode: "LIVE_OSV_CVE_CONFLICT" },
    ];
    ledger.append({ state: "S1_INTAKE_SANITIZE", actor: "S1_SANITIZE", summary: "ok", payload: { total: 2 } });
    ledger.append({ state: "S6_POLICY_GATE", actor: "S6_POLICY_GATE", summary: "locked", payload: originalRows });
    ledger.append({ state: "S7_LEDGER_SEAL", actor: "S7_LEDGER_SEAL", summary: "done", payload: { rowCount: 2 } });

    const snap = ledger.snapshot();
    assert.equal(verifyRowsAgainstLedger(snap, originalRows).valid, true);

    const forgedRows = originalRows.map((r) => ({ ...r, verdict: "PASS" }));
    const forgedCheck = verifyRowsAgainstLedger(snap, forgedRows);
    assert.equal(forgedCheck.valid, false);
    assert.equal(forgedCheck.tamperedIndex, 1);
    assert.notEqual(forgedCheck.expectedHash, forgedCheck.actualHash);
  });
});
