import { NextResponse } from "next/server";
import { verifyLedgerChain, verifyRowsAgainstLedger } from "@/core/ledger";
import { checkRateLimit } from "@/core/rate-limit";
import { MAX_PAYLOAD_BYTES } from "@/core/sanitize";
import type { LedgerEvent } from "@/core/types";
import { loadAuditRun } from "@/storage/runs";

export const dynamic = "force-dynamic";

export async function GET(
  req: Request,
  context: { params: Promise<{ runId: string }> },
): Promise<Response> {
  const rl = checkRateLimit(req, "verify-run", 30, 10 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "RATE_LIMITED", message: `Too many requests. Retry in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }
  const { runId } = await context.params;
  const run = await loadAuditRun(runId);
  if (!run) {
    return NextResponse.json(
      {
        error: "RUN_NOT_FOUND",
        message: "Run not found in ephemeral instance store. Submit ledger JSON to POST /api/verify for stateless verification.",
      },
      { status: 404 },
    );
  }
  const verification = verifyRowsAgainstLedger(run.ledger, run.rows);
  // Omit raw uploaded policyLines from unauthenticated GET lookup.
  return NextResponse.json(
    {
      runId,
      stateless: false,
      verification,
      createdAt: run.createdAt,
      sourceLabel: run.sourceLabel,
      summary: run.summary,
      ledger: run.ledger,
    },
    { status: 200 },
  );
}

export async function POST(
  req: Request,
  context: { params: Promise<{ runId: string }> },
): Promise<Response> {
  const rl = checkRateLimit(req, "verify-run-post", 60, 10 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "RATE_LIMITED", message: `Too many requests. Retry in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }
  const { runId } = await context.params;
  const cl = req.headers.get("content-length");
  if (cl && Number(cl) > MAX_PAYLOAD_BYTES) {
    return NextResponse.json({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KB cap." }, { status: 413 });
  }
  try {
    const raw = await req.text();
    if (Buffer.byteLength(raw, "utf8") > MAX_PAYLOAD_BYTES) {
      return NextResponse.json({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KB cap." }, { status: 413 });
    }
    const body = JSON.parse(raw) as {
      ledger?: LedgerEvent[];
      rows?: Array<{ id: string; verdict: string; reasonCode: string }>;
    };
    if (!Array.isArray(body?.ledger) || body.ledger.length === 0) {
      return NextResponse.json({ error: "INVALID_LEDGER", message: "Non-empty ledger array required." }, { status: 400 });
    }
    const verification = Array.isArray(body.rows)
      ? verifyRowsAgainstLedger(body.ledger, body.rows)
      : verifyLedgerChain(body.ledger);
    return NextResponse.json({ runId, stateless: true, rowsChecked: Array.isArray(body.rows), verification }, { status: 200 });
  } catch {
    return NextResponse.json({ error: "INVALID_JSON", message: "Malformed JSON body." }, { status: 400 });
  }
}
