import crypto from "node:crypto";
import type { FsmState, LedgerEvent, LedgerVerification } from "./types";

const GENESIS_HASH = "0".repeat(64);

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalize((value as Record<string, unknown>)[k])}`);
  return `{${pairs.join(",")}}`;
}

function sha256(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function computeEventHash(event: Omit<LedgerEvent, "hash">): string {
  return sha256(
    canonicalize({
      index: event.index,
      timestamp: event.timestamp,
      state: event.state,
      actor: event.actor,
      summary: event.summary,
      payloadHash: event.payloadHash,
      prevHash: event.prevHash,
      meta: event.meta ?? null,
    }),
  );
}

export class AuditLedger {
  private readonly events: LedgerEvent[] = [];

  append(input: {
    state: FsmState;
    actor: string;
    summary: string;
    payload: unknown;
    meta?: Record<string, unknown>;
    timestamp?: string;
  }): LedgerEvent {
    const index = this.events.length;
    const prevHash = index === 0 ? GENESIS_HASH : this.events[index - 1].hash;
    const base: Omit<LedgerEvent, "hash"> = {
      index,
      timestamp: input.timestamp ?? new Date().toISOString(),
      state: input.state,
      actor: input.actor,
      summary: input.summary,
      payloadHash: sha256(canonicalize(input.payload)),
      prevHash,
      ...(input.meta ? { meta: input.meta } : {}),
    };
    const event: LedgerEvent = { ...base, hash: computeEventHash(base) };
    this.events.push(event);
    return event;
  }

  snapshot(): LedgerEvent[] {
    return this.events.map((e) => ({ ...e, ...(e.meta ? { meta: { ...e.meta } } : {}) }));
  }
}

export function verifyLedgerChain(events: LedgerEvent[]): LedgerVerification {
  if (!Array.isArray(events) || events.length === 0) {
    return { valid: false, checkedCount: 0, tamperedIndex: 0, expectedHash: null, actualHash: null };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.index !== i || e.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i,
        tamperedIndex: i,
        expectedHash: expectedPrev,
        actualHash: e.prevHash ?? null,
      };
    }
    const expectedHash = computeEventHash({
      index: e.index,
      timestamp: e.timestamp,
      state: e.state,
      actor: e.actor,
      summary: e.summary,
      payloadHash: e.payloadHash,
      prevHash: e.prevHash,
      ...(e.meta ? { meta: e.meta } : {}),
    });
    if (e.hash !== expectedHash) {
      return {
        valid: false,
        checkedCount: i,
        tamperedIndex: i,
        expectedHash,
        actualHash: e.hash,
      };
    }
    expectedPrev = e.hash;
  }

  return {
    valid: true,
    checkedCount: events.length,
    tamperedIndex: null,
    expectedHash: null,
    actualHash: null,
  };
}

export function verifyRowsAgainstLedger(
  events: LedgerEvent[],
  rows: Array<{ id: string; verdict: string; reasonCode: string }>,
): LedgerVerification {
  const chainCheck = verifyLedgerChain(events);
  if (!chainCheck.valid) return chainCheck;
  const s6 = events.find((e) => e.state === "S6_POLICY_GATE" && e.actor === "S6_POLICY_GATE");
  if (!s6) {
    return { valid: false, checkedCount: events.length, tamperedIndex: events.length - 1, expectedHash: "S6_POLICY_GATE_EVENT", actualHash: null };
  }
  const actualHash = sha256(
    canonicalize(rows.map((r) => ({ id: r.id, verdict: r.verdict, reasonCode: r.reasonCode }))),
  );
  if (actualHash !== s6.payloadHash) {
    return {
      valid: false,
      checkedCount: events.length,
      tamperedIndex: s6.index,
      expectedHash: s6.payloadHash,
      actualHash,
    };
  }
  return chainCheck;
}
