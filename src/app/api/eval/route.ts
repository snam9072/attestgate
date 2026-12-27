import { NextResponse } from "next/server";
import { readBoundedBody } from "@/core/http-body";
import { checkRateLimit } from "@/core/rate-limit";
import { MAX_PAYLOAD_BYTES } from "@/core/sanitize";
import { runBalanced20Eval } from "@/eval/benchmark";

export const maxDuration = 300;
export const dynamic = "force-dynamic";

export async function POST(req: Request): Promise<Response> {
  const rl = checkRateLimit(req, "eval", 6, 10 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "RATE_LIMITED", message: `Eval rate limit reached. Retry in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }
  const raw = await readBoundedBody(req, MAX_PAYLOAD_BYTES);
  if (raw === null) {
    return NextResponse.json({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KB cap." }, { status: 413 });
  }
  let simulateGemini429 = false;
  try {
    const body = raw.trim() ? (JSON.parse(raw) as { simulateGemini429?: boolean }) : {};
    simulateGemini429 = Boolean(body?.simulateGemini429);
  } catch {
    simulateGemini429 = false;
  }

  try {
    const report = await runBalanced20Eval({ simulateGemini429 });
    return NextResponse.json(report, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      { error: "EVAL_FAILED", message: err instanceof Error ? err.message : "Eval failed" },
      { status: 500 },
    );
  }
}
