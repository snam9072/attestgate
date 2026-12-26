import { NextResponse } from "next/server";
import { verifyLedgerChain } from "@/core/ledger";
import type { LedgerEvent } from "@/core/types";
import { loadAuditRun } from "@/storage/runs";

export const dynamic = "force-dynamic";

export async function GET(
  _req: Request,
  context: { params: Promise<{ runId: string }> },
): Promise<Response> {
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
  const verification = verifyLedgerChain(run.ledger);
  return NextResponse.json({ runId, stateless: false, verification, run }, { status: 200 });
}

export async function POST(
  req: Request,
  context: { params: Promise<{ runId: string }> },
): Promise<Response> {
  const { runId } = await context.params;
  try {
    const body = (await req.json()) as { ledger?: LedgerEvent[] };
    if (!Array.isArray(body?.ledger) || body.ledger.length === 0) {
      return NextResponse.json({ error: "INVALID_LEDGER", message: "Non-empty ledger array required." }, { status: 400 });
    }
    const verification = verifyLedgerChain(body.ledger);
    return NextResponse.json({ runId, stateless: true, verification }, { status: 200 });
  } catch {
    return NextResponse.json({ error: "INVALID_JSON", message: "Malformed JSON body." }, { status: 400 });
  }
}
