import { NextResponse } from "next/server";
import { verifyLedgerChain, verifyRowsAgainstLedger } from "@/core/ledger";
import { checkRateLimit } from "@/core/rate-limit";
import { MAX_PAYLOAD_BYTES } from "@/core/sanitize";
import type { LedgerEvent } from "@/core/types";

export const dynamic = "force-dynamic";

async function readTextBounded(req: Request, maxBytes: number): Promise<string | null> {
  const cl = req.headers.get("content-length");
  if (cl && Number(cl) > maxBytes) return null;
  if (!req.body) {
    const t = await req.text();
    return Buffer.byteLength(t, "utf8") > maxBytes ? null : t;
  }
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return null;
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
}

export async function POST(req: Request): Promise<Response> {
  const rl = checkRateLimit(req, "verify", 60, 10 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "RATE_LIMITED", message: `Too many verify requests. Retry in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }
  const raw = await readTextBounded(req, MAX_PAYLOAD_BYTES);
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
