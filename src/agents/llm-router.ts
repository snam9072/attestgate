import type { z } from "zod";

export const GEMINI_PRIMARY_MODELS = ["gemini-flash-lite-latest", "gemini-3.1-flash-lite"] as const;
export const EXAONE_ENDPOINT = "https://api.exaone.ai/v1/chat/completions";
export const EXAONE_MODEL = "k-exaone_v2.5";

export interface LlmKeys {
  geminiKey?: string;
  exaoneKey?: string;
}

export interface JsonCallResult<T> {
  data: T | null;
  modelUsed: string;
  failoverTriggered: boolean;
  failoverReason?: string;
  error?: string;
}

function scrubKey(message: string, keys: LlmKeys): string {
  let out = message;
  for (const k of [keys.geminiKey, keys.exaoneKey]) {
    if (k && k.length > 6) out = out.split(k).join("[REDACTED]");
  }
  return out.slice(0, 240);
}

export function extractJsonObject(raw: string): unknown {
  const cleaned = raw
    .trim()
    .replace(/^```json\s*/i, "")
    .replace(/^```\s*/i, "")
    .replace(/```\s*$/i, "")
    .trim();
  try {
    return JSON.parse(cleaned);
  } catch {
    const start = cleaned.indexOf("{");
    const end = cleaned.lastIndexOf("}");
    if (start >= 0 && end > start) {
      return JSON.parse(cleaned.slice(start, end + 1));
    }
    throw new Error("No JSON object found in model output");
  }
}

async function rawGemini(
  model: string,
  prompt: string,
  apiKey: string,
  fetchFn: typeof fetch,
): Promise<{ status: number; text: string | null }> {
  const res = await fetchFn(
    `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": apiKey,
      },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { responseMimeType: "application/json", temperature: 0.1 },
      }),
      signal: AbortSignal.timeout(18_000),
    },
  );
  if (!res.ok) return { status: res.status, text: null };
  const j = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string; thought?: boolean }> } }>;
  };
  const parts = j.candidates?.[0]?.content?.parts ?? [];
  const text = parts
    .filter((p) => p && !p.thought && typeof p.text === "string")
    .map((p) => p.text)
    .join("")
    .trim();
  return { status: res.status, text: text || null };
}

async function rawExaone(
  prompt: string,
  apiKey: string,
  fetchFn: typeof fetch,
): Promise<{ status: number; text: string | null }> {
  const res = await fetchFn(EXAONE_ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model: EXAONE_MODEL,
      messages: [
        { role: "system", content: "You are a strict security auditor. Respond with valid JSON only, no markdown fences." },
        { role: "user", content: prompt },
      ],
      max_tokens: 4096,
      temperature: 0.1,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) return { status: res.status, text: null };
  const j = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = j.choices?.[0]?.message?.content?.trim() ?? "";
  return { status: res.status, text: text || null };
}

function parseWithSchema<T>(raw: string, schema: z.ZodType<T>): T | null {
  try {
    const parsed = extractJsonObject(raw);
    const res = schema.safeParse(parsed);
    return res.success ? res.data : null;
  } catch {
    return null;
  }
}

export function resolveEnvKeys(override?: LlmKeys): LlmKeys {
  return {
    geminiKey: override?.geminiKey ?? process.env.GEMINI_API_KEY,
    exaoneKey: override?.exaoneKey ?? process.env.EXAONE_API_KEY,
  };
}

export async function callGeminiWithFailover<T>(params: {
  prompt: string;
  schema: z.ZodType<T>;
  simulate429?: boolean;
  keys?: LlmKeys;
  fetchFn?: typeof fetch;
}): Promise<JsonCallResult<T>> {
  const keys = resolveEnvKeys(params.keys);
  const fetchFn = params.fetchFn ?? fetch;
  let rateLimitedReason: string | null = params.simulate429
    ? "Simulated HTTP 429 RESOURCE_EXHAUSTED fault injection"
    : null;

  if (!params.simulate429 && keys.geminiKey) {
    for (const model of GEMINI_PRIMARY_MODELS) {
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const prompt = attempt === 0 ? params.prompt : `${params.prompt}\nSTRICT REMINDER: Return ONLY valid JSON matching the requested schema.`;
          const res = await rawGemini(model, prompt, keys.geminiKey, fetchFn);
          if (res.status === 429 || res.status === 503) {
            rateLimitedReason = `Gemini ${model} returned HTTP ${res.status}`;
            break;
          }
          if (res.text) {
            const valid = parseWithSchema(res.text, params.schema);
            if (valid) {
              return { data: valid, modelUsed: `gemini:${model}`, failoverTriggered: false };
            }
          }
        } catch (err) {
          rateLimitedReason = scrubKey(err instanceof Error ? err.message : "Gemini error", keys);
          break;
        }
      }
    }
  }

  // Circuit-breaker failover to EXAONE independent family (single attempt; break immediately on 429/401/403)
  let exaoneFailNote: string | null = null;
  if (keys.exaoneKey) {
    try {
      const res = await rawExaone(params.prompt, keys.exaoneKey, fetchFn);
      if (res.text) {
        const valid = parseWithSchema(res.text, params.schema);
        if (valid) {
          return {
            data: valid,
            modelUsed: `exaone:${EXAONE_MODEL}`,
            failoverTriggered: true,
            failoverReason: rateLimitedReason ?? "Gemini unavailable; routed to EXAONE circuit-breaker",
          };
        }
      }
      exaoneFailNote = res.status !== 200 ? `EXAONE returned HTTP ${res.status}` : "EXAONE output failed schema";
    } catch (err) {
      exaoneFailNote = scrubKey(err instanceof Error ? err.message : "EXAONE timeout", keys);
    }
  }

  // Secondary safety net when simulated 429 coincides with EXAONE RPM throttle
  if (params.simulate429 && keys.geminiKey) {
    try {
      const fallbackModel = GEMINI_PRIMARY_MODELS[1];
      const res = await rawGemini(fallbackModel, params.prompt, keys.geminiKey, fetchFn);
      if (res.text) {
        const valid = parseWithSchema(res.text, params.schema);
        if (valid) {
          return {
            data: valid,
            modelUsed: `gemini:${fallbackModel}(secondary-after-exaone)`,
            failoverTriggered: true,
            failoverReason: `${rateLimitedReason}; EXAONE ${exaoneFailNote ?? "unavailable"} -> secondary ${fallbackModel}`,
          };
        }
      }
    } catch {
      // Fall through to structured error
    }
  }

  return {
    data: null,
    modelUsed: "none",
    failoverTriggered: Boolean(rateLimitedReason),
    failoverReason: rateLimitedReason ?? exaoneFailNote ?? "Missing GEMINI_API_KEY / EXAONE_API_KEY",
    error: exaoneFailNote ?? "All configured LLM providers failed schema validation or returned errors",
  };
}

export async function callExaoneIndependent<T>(params: {
  prompt: string;
  schema: z.ZodType<T>;
  keys?: LlmKeys;
  fetchFn?: typeof fetch;
}): Promise<JsonCallResult<T>> {
  const keys = resolveEnvKeys(params.keys);
  const fetchFn = params.fetchFn ?? fetch;
  let exaoneNote: string | null = null;

  if (keys.exaoneKey) {
    try {
      const res = await rawExaone(params.prompt, keys.exaoneKey, fetchFn);
      if (res.text) {
        const valid = parseWithSchema(res.text, params.schema);
        if (valid) {
          return { data: valid, modelUsed: `exaone:${EXAONE_MODEL}`, failoverTriggered: false };
        }
      }
      exaoneNote = res.status !== 200 ? `EXAONE HTTP ${res.status}` : "EXAONE truncated/invalid JSON";
    } catch (err) {
      exaoneNote = scrubKey(err instanceof Error ? err.message : "EXAONE timeout", keys);
    }
  }

  // Secondary fallback across configured Gemini models before failing closed
  const fallbackErrors: string[] = [];
  if (keys.geminiKey) {
    for (const auditorFallback of [GEMINI_PRIMARY_MODELS[1], GEMINI_PRIMARY_MODELS[0]]) {
      try {
        const res = await rawGemini(auditorFallback, params.prompt, keys.geminiKey, fetchFn);
        if (res.text) {
          const valid = parseWithSchema(res.text, params.schema);
          if (valid) {
            return {
              data: valid,
              modelUsed: `gemini:${auditorFallback}`,
              failoverTriggered: true,
              failoverReason: `${exaoneNote ?? "EXAONE unavailable"}; routed auditor to ${auditorFallback}`,
            };
          }
          fallbackErrors.push(`${auditorFallback} invalid JSON`);
        } else {
          fallbackErrors.push(`${auditorFallback} HTTP ${res.status}`);
        }
      } catch (err) {
        fallbackErrors.push(`${auditorFallback} ${scrubKey(err instanceof Error ? err.message : "error", keys)}`);
      }
    }
  }

  const combinedErr = [exaoneNote, ...fallbackErrors].filter(Boolean).join("; ") || "No auditor model available";
  return {
    data: null,
    modelUsed: "none",
    failoverTriggered: true,
    failoverReason: combinedErr,
    error: combinedErr,
  };
}
