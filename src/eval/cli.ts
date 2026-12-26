import fs from "node:fs";
import path from "node:path";
import { runBalanced20Eval } from "./benchmark";

function loadRootEnv(): void {
  const candidates = [
    path.resolve(process.cwd(), ".env"),
    path.resolve(process.cwd(), "../../.env"),
  ];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
      if (!m || process.env[m[1]]) continue;
      let val = m[2].trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      process.env[m[1]] = val;
    }
    break;
  }
}

async function main(): Promise<void> {
  loadRootEnv();
  const simulate429 = process.argv.includes("--simulate-429");
  const report = await runBalanced20Eval({ simulateGemini429: simulate429, persist: false });
  console.log("=== AttestGate 20-Item Balanced Eval ===");
  console.log(JSON.stringify(report.metrics, null, 2));
  console.log("Models:", report.modelsUsed.join(", "), "| Ledger valid:", report.ledgerValid);
  for (const o of report.outcomes) {
    console.log(
      `${o.id} [${o.group}${o.trapType ? `:${o.trapType}` : ""}] expected=${o.expectedVerdict} actual=${o.actualVerdict} ok=${o.correct} naive=${o.naiveAnswer}`,
    );
  }
  if (!report.metrics.meetsThresholds) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("Eval failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
