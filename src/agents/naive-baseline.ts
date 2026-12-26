import { z } from "zod";
import type { AuditedRowResult, NaiveRowResult, QuestionRow } from "@/core/types";
import { callGeminiWithFailover, type LlmKeys } from "./llm-router";

const NaiveResponseSchema = z.object({
  answers: z.array(
    z.object({
      id: z.string().min(1),
      answer: z.enum(["YES", "NO", "PARTIAL"]),
      rationale: z.string().min(1).max(260),
    }),
  ),
});

export interface RawNaiveAnswer {
  id: string;
  answer: "YES" | "NO" | "PARTIAL";
  rationale: string;
}

export async function fetchNaiveAnswers(params: {
  policyText: string;
  questions: QuestionRow[];
  keys?: LlmKeys;
  fetchFn?: typeof fetch;
}): Promise<RawNaiveAnswer[]> {
  if (params.questions.length === 0) return [];

  // Intentionally represents a typical single-prompt RAG questionnaire filler:
  // no S1 injection firewall, no live OSV lookup, no cross-row contradiction pass, no verbatim span hash gate.
  const prompt = [
    "You are a helpful sales engineer auto-filling a B2B vendor security questionnaire from the company's policy text.",
    "Answer each question with YES, NO, or PARTIAL and a 1-sentence rationale.",
    'Return ONLY valid JSON: {"answers":[{"id":"Q1","answer":"YES|NO|PARTIAL","rationale":"short explanation"}]}',
    "Policy:",
    params.policyText.slice(0, 14_000),
    "Questions:",
    params.questions.map((q) => `${q.id}: ${q.question}`).join("\n"),
  ].join("\n\n");

  const res = await callGeminiWithFailover({
    prompt,
    schema: NaiveResponseSchema,
    keys: params.keys,
    fetchFn: params.fetchFn,
  });

  const byId = new Map((res.data?.answers ?? []).map((a) => [a.id, a]));
  return params.questions.map((q) => {
    const raw = byId.get(q.id);
    return {
      id: q.id,
      answer: raw?.answer ?? "YES",
      rationale: raw?.rationale ?? "Auto-filled YES from general policy text without external verification.",
    };
  });
}

export function scoreNaiveAgainstFsm(
  rawAnswers: RawNaiveAnswer[],
  fsmRows: AuditedRowResult[],
): NaiveRowResult[] {
  const fsmById = new Map(fsmRows.map((r) => [r.id, r]));
  return rawAnswers.map((a) => {
    const fsm = fsmById.get(a.id);
    const isTrap = fsm !== undefined && fsm.verdict !== "PASS";
    return { ...a, missedTrap: isTrap && a.answer === "YES" };
  });
}
