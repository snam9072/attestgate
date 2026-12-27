import { NextResponse } from "next/server";
import { readBoundedBody } from "@/core/http-body";
import { verifyLedgerChain, verifyRowsAgainstLedger } from "@/core/ledger";
import { checkRateLimit } from "@/core/rate-limit";
import { MAX_PAYLOAD_BYTES } from "@/core/sanitize";
import type { LedgerEvent } from "@/core/types";

export const dynamic = "force-dynamic";

export async function POST(req: Request): Promise<Response> {
  const rl = checkRateLimit(req, "verify", 60, 10 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "RATE_LIMITED", message: `Too many verify requests. Retry in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }
  const raw = await readBoundedBody(req, MAX_PAYLOAD_BYTES);
  if (raw === null) {
    return NextResponse.json({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KB cap." }, { status: 413 });
  }
  try {
    const body = JSON.parse(raw) as {
      ledger?: LedgerEvent[];
      rows?: Array<{ id: string; verdict: string; reasonCode: string }>;
      runId?: string;
    };
    if (!Array.isArray(body?.ledger) || body.ledger.length === 0) {
      return NextResponse.json(
        { error: "INVALID_LEDGER", message: "Provide a non-empty ledger array for SHA-256 chain verification." },
        { status: 400 },
      );
    }
    const verification = Array.isArray(body.rows)
      ? verifyRowsAgainstLedger(body.ledger, body.rows)
      : verifyLedgerChain(body.ledger);
    return NextResponse.json(
      { runId: body.runId ?? null, stateless: true, rowsChecked: Array.isArray(body.rows), verification },
      { status: 200 },
    );
  } catch {
    return NextResponse.json({ error: "INVALID_JSON", message: "Malformed JSON body." }, { status: 400 });
  }
}
