import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import type { AuditRunResult } from "@/core/types";

const MAX_MEMORY_RUNS = 50;
const memoryStore = new Map<string, AuditRunResult>();
const TMP_DIR = path.join(os.tmpdir(), "attestgate-runs");

function getActiveSupabaseConfig(): { url: string; anonKey: string } | null {
  // Opt-in ATTESTGATE_SUPABASE_URL avoids hitting unrelated/inactive legacy VITE_SUPABASE_URL projects.
  const url = process.env.ATTESTGATE_SUPABASE_URL?.trim();
  const anonKey = process.env.ATTESTGATE_SUPABASE_ANON_KEY?.trim();
  if (!url || !anonKey) return null;
  return { url: url.replace(/\/+$/, ""), anonKey };
}

export function currentStorageMode(): "supabase" | "ephemeral+tamper-evident" {
  return getActiveSupabaseConfig() ? "supabase" : "ephemeral+tamper-evident";
}

export async function saveAuditRun(run: AuditRunResult): Promise<"supabase" | "ephemeral+tamper-evident"> {
  if (memoryStore.size >= MAX_MEMORY_RUNS) {
    const oldest = memoryStore.keys().next().value;
    if (oldest) memoryStore.delete(oldest);
  }
  memoryStore.set(run.runId, run);

  try {
    fs.mkdirSync(TMP_DIR, { recursive: true });
    fs.writeFileSync(path.join(TMP_DIR, `${run.runId}.json`), JSON.stringify(run), "utf8");
  } catch {
    // Ephemeral /tmp write is best-effort only.
  }

  const supa = getActiveSupabaseConfig();
  if (supa) {
    try {
      const res = await fetch(`${supa.url}/rest/v1/attestgate_runs`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: supa.anonKey,
          Authorization: `Bearer ${supa.anonKey}`,
          Prefer: "return=minimal",
        },
        body: JSON.stringify({ run_id: run.runId, payload: run }),
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) return "supabase";
    } catch {
      // Fall back transparently to ephemeral + stateless verification.
    }
  }

  return "ephemeral+tamper-evident";
}

export async function loadAuditRun(runId: string): Promise<AuditRunResult | null> {
  if (!/^[a-zA-Z0-9_-]{4,64}$/.test(runId)) return null;

  const mem = memoryStore.get(runId);
  if (mem) return mem;

  try {
    const file = path.join(TMP_DIR, `${runId}.json`);
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as AuditRunResult;
      memoryStore.set(runId, parsed);
      return parsed;
    }
  } catch {
    // Ignore /tmp miss on cold start.
  }

  const supa = getActiveSupabaseConfig();
  if (supa) {
    try {
      const res = await fetch(
        `${supa.url}/rest/v1/attestgate_runs?run_id=eq.${encodeURIComponent(runId)}&select=payload&limit=1`,
        {
          headers: { apikey: supa.anonKey, Authorization: `Bearer ${supa.anonKey}` },
          signal: AbortSignal.timeout(5000),
        },
      );
      if (res.ok) {
        const rows = (await res.json()) as Array<{ payload?: AuditRunResult }>;
        if (rows[0]?.payload) return rows[0].payload;
      }
    } catch {
      return null;
    }
  }

  return null;
}
