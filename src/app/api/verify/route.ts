import { NextResponse } from "next/server";
import { verifyLedgerChain } from "@/core/ledger";
import type { LedgerEvent } from "@/core/types";

export const dynamic = "force-dynamic";

export async function POST(req: Request): Promise<Response> {
  try {
    const body = (await req.json()) as { ledger?: LedgerEvent[]; runId?: string };
    if (!Array.isArray(body?.ledger) || body.ledger.length === 0) {
      return NextResponse.json(
        { error: "INVALID_LEDGER", message: "Provide a non-empty ledger array for SHA-256 chain verification." },
        { status: 400 },
      );
    }
    const verification = verifyLedgerChain(body.ledger);
    return NextResponse.json(
      { runId: body.runId ?? null, stateless: true, verification },
      { status: 200 },
    );
  } catch {
    return NextResponse.json({ error: "INVALID_JSON", message: "Malformed JSON body." }, { status: 400 });
  }
}
