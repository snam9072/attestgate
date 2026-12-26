import type { FsmState } from "./types";

export const ALLOWED_TRANSITIONS: Record<FsmState, readonly FsmState[]> = {
  S1_INTAKE_SANITIZE: ["S2_EVIDENCE_HARVEST", "FAILED"],
  S2_EVIDENCE_HARVEST: ["S3_GROUNDED_ANSWER", "S6_POLICY_GATE", "FAILED"],
  S3_GROUNDED_ANSWER: ["S4_DETERMINISTIC_VERIFY", "FAILED"],
  S4_DETERMINISTIC_VERIFY: ["S5_ADVERSARIAL_CONTRADICT", "S6_POLICY_GATE", "FAILED"],
  S5_ADVERSARIAL_CONTRADICT: ["S6_POLICY_GATE", "FAILED"],
  S6_POLICY_GATE: ["S7_LEDGER_SEAL", "FAILED"],
  S7_LEDGER_SEAL: ["DONE", "FAILED"],
  DONE: [],
  FAILED: [],
};

export class IllegalTransitionError extends Error {
  constructor(
    public readonly from: FsmState,
    public readonly to: FsmState,
  ) {
    super(`Illegal FSM transition: ${from} -> ${to}`);
    this.name = "IllegalTransitionError";
  }
}

export class BudgetExceededError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BudgetExceededError";
  }
}

export interface TransitionRecord {
  from: FsmState;
  to: FsmState;
  at: string;
  note: string;
}

export class AuditFsm {
  private current: FsmState = "S1_INTAKE_SANITIZE";
  private llmCallsUsed = 0;
  private readonly startedAtMs = Date.now();
  public readonly history: TransitionRecord[] = [];

  constructor(
    private readonly maxLlmCalls = 8,
    private readonly maxDurationMs = 95_000,
    private readonly onTransition?: (rec: TransitionRecord) => void,
  ) {}

  get state(): FsmState {
    return this.current;
  }

  get callsUsed(): number {
    return this.llmCallsUsed;
  }

  elapsedMs(): number {
    return Date.now() - this.startedAtMs;
  }

  assertTimeBudget(): void {
    if (this.elapsedMs() > this.maxDurationMs) {
      throw new BudgetExceededError(`Run duration exceeded budget (${this.maxDurationMs}ms)`);
    }
  }

  consumeLlmCall(label: string): number {
    this.assertTimeBudget();
    if (this.llmCallsUsed >= this.maxLlmCalls) {
      throw new BudgetExceededError(`LLM call budget exceeded (${this.maxLlmCalls}) on ${label}`);
    }
    this.llmCallsUsed += 1;
    return this.llmCallsUsed;
  }

  transition(next: FsmState, note = ""): TransitionRecord {
    const allowed = ALLOWED_TRANSITIONS[this.current];
    if (!allowed.includes(next)) {
      throw new IllegalTransitionError(this.current, next);
    }
    const rec: TransitionRecord = {
      from: this.current,
      to: next,
      at: new Date().toISOString(),
      note,
    };
    this.current = next;
    this.history.push(rec);
    this.onTransition?.(rec);
    return rec;
  }
}
