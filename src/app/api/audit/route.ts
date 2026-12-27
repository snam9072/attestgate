import { NextResponse } from "next/server";
import { GithubConnectorError, validateGithubRepoSlug } from "@/connectors/github";
import { readBoundedBody } from "@/core/http-body";
import { runAuditOrchestrator } from "@/core/orchestrator";
import { checkRateLimit } from "@/core/rate-limit";
import { MAX_PAYLOAD_BYTES } from "@/core/sanitize";
import { AuditRequestSchema } from "@/core/types";

export const maxDuration = 300;
export const dynamic = "force-dynamic";

export async function POST(req: Request): Promise<Response> {
  const rl = checkRateLimit(req, "audit", 20, 10 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "RATE_LIMITED", message: `Too many audit requests. Retry in ${rl.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }

  const rawBody = await readBoundedBody(req, MAX_PAYLOAD_BYTES);
  if (rawBody === null) {
    return NextResponse.json(
      { error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KB safety cap." },
      { status: 413 },
    );
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawBody);
  } catch {
    return NextResponse.json({ error: "INVALID_JSON", message: "Request body must be valid JSON." }, { status: 400 });
  }

  const validated = AuditRequestSchema.safeParse(parsedJson);
  if (!validated.success) {
    return NextResponse.json(
      { error: "INVALID_REQUEST", message: validated.error.issues[0]?.message ?? "Validation failed." },
      { status: 400 },
    );
  }

  const auditReq = validated.data;
  if (auditReq.mode === "github") {
    try {
      validateGithubRepoSlug(auditReq.githubRepo ?? "");
    } catch (err) {
      if (err instanceof GithubConnectorError) {
        return NextResponse.json({ error: err.code, message: err.message }, { status: err.status });
      }
      return NextResponse.json({ error: "INVALID_REPO_FORMAT", message: "Invalid repository slug." }, { status: 400 });
    }
  }

  const wantsStream = (req.headers.get("accept") ?? "").includes("text/event-stream");
  if (!wantsStream) {
    try {
      const result = await runAuditOrchestrator({ request: auditReq });
      return NextResponse.json(result, { status: 200 });
    } catch (err) {
      if (err instanceof GithubConnectorError) {
        return NextResponse.json({ error: err.code, message: err.message }, { status: err.status });
      }
      const message = err instanceof Error ? err.message : "Audit failed";
      const status = /exceeds|zero valid/i.test(message) ? 400 : 500;
      return NextResponse.json({ error: "AUDIT_ERROR", message }, { status });
    }
  }

  const encoder = new TextEncoder();
  let closed = false;
  let heartbeat: ReturnType<typeof setInterval> | null = null;
  const cleanup = () => {
    closed = true;
    if (heartbeat) {
      clearInterval(heartbeat);
      heartbeat = null;
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const safeEnqueue = (chunk: string) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          cleanup();
        }
      };
      heartbeat = setInterval(() => safeEnqueue(": heartbeat\n\n"), 5000);

      runAuditOrchestrator({
        request: auditReq,
        onProgress: (ev) => {
          safeEnqueue(`data: ${JSON.stringify(ev)}\n\n`);
        },
      })
        .catch((err) => {
          const code = err instanceof GithubConnectorError ? err.code : "AUDIT_ERROR";
          const status = err instanceof GithubConnectorError ? err.status : 500;
          const message = err instanceof Error ? err.message : "Audit stream error";
          safeEnqueue(
            `data: ${JSON.stringify({ type: "error", actor: "API", message, elapsedMs: 0, data: { code, status } })}\n\n`,
          );
        })
        .finally(() => {
          const wasClosed = closed;
          cleanup();
          if (!wasClosed) {
            try {
              controller.close();
            } catch {
              // Stream already closed by client abort.
            }
          }
        });
    },
    cancel() {
      cleanup();
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
