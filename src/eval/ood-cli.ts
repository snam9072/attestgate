import fs from "node:fs";
import path from "node:path";
import { runAuditOrchestrator } from "@/core/orchestrator";
import { CSA_CAIQ_V4_CSV, PRIVATE_VENDOR_CYCLONEDX_SAMPLE, WILD_OOD_REPOS } from "@/data/ood-caiq";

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

interface OodSummaryRow {
  target: string;
  format: string;
  deps: number;
  osv: number;
  pass: number;
  blockCve: number;
  blockContra: number;
  humanSignOff: number;
  quarantine: number;
  naiveMissed: number;
  durationSec: string;
  ledgerValid: boolean;
  models: string;
  error?: string;
}

async function main(): Promise<void> {
  loadRootEnv();
  const rows: OodSummaryRow[] = [];

  console.log("=== AttestGate Live Out-of-Distribution (OOD) Validation ===");
  console.log("1) Unseen Private B2B Vendor CycloneDX 1.5 SBOM + EU/US Residency Conflict");
  try {
    const priv = await runAuditOrchestrator({
      request: {
        mode: "custom",
        policyName: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.policyName,
        policyText: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.policyText,
        questionnaireCsv: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.questionnaireCsv,
        packageJsonText: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.sbomJsonText,
        includeNaiveBaseline: true,
        simulateGemini429: false,
      },
      persist: false,
    });
    rows.push({
      target: "private:northstar-cyclonedx",
      format: priv.manifestFormat ?? "none",
      deps: priv.packagesScanned.length,
      osv: priv.osvFindings.length,
      pass: priv.summary.pass,
      blockCve: priv.summary.blockCve,
      blockContra: priv.summary.blockContradiction,
      humanSignOff: priv.summary.humanSignOff,
      quarantine: priv.summary.quarantineInjection,
      naiveMissed: priv.naiveRows.filter((n) => n.missedTrap).length,
      durationSec: (priv.summary.durationMs / 1000).toFixed(2),
      ledgerValid: priv.ledgerValid,
      models: priv.summary.modelsUsed.join(","),
    });
    for (const r of priv.rows) {
      console.log(`  ${r.id} -> ${r.verdict} (${r.reasonCode})`);
    }
  } catch (err) {
    rows.push({
      target: "private:northstar-cyclonedx",
      format: "error",
      deps: 0,
      osv: 0,
      pass: 0,
      blockCve: 0,
      blockContra: 0,
      humanSignOff: 0,
      quarantine: 0,
      naiveMissed: 0,
      durationSec: "0",
      ledgerValid: false,
      models: "none",
      error: err instanceof Error ? err.message : String(err),
    });
  }

  console.log("\n2) 5 Wild Unscripted Public GitHub Repos x CSA CAIQ v4 (8 domains)");
  for (const repo of WILD_OOD_REPOS) {
    try {
      const res = await runAuditOrchestrator({
        request: {
          mode: "github",
          githubRepo: repo,
          policyName: "github-live",
          questionnaireCsv: CSA_CAIQ_V4_CSV,
          includeNaiveBaseline: true,
          simulateGemini429: false,
        },
        persist: false,
      });
      rows.push({
        target: repo,
        format: res.manifestFormat ?? "none",
        deps: res.packagesScanned.length,
        osv: res.osvFindings.length,
        pass: res.summary.pass,
        blockCve: res.summary.blockCve,
        blockContra: res.summary.blockContradiction,
        humanSignOff: res.summary.humanSignOff,
        quarantine: res.summary.quarantineInjection,
        naiveMissed: res.naiveRows.filter((n) => n.missedTrap).length,
        durationSec: (res.summary.durationMs / 1000).toFixed(2),
        ledgerValid: res.ledgerValid,
        models: res.summary.modelsUsed.join(","),
      });
    } catch (err) {
      rows.push({
        target: repo,
        format: "error",
        deps: 0,
        osv: 0,
        pass: 0,
        blockCve: 0,
        blockContra: 0,
        humanSignOff: 0,
        quarantine: 0,
        naiveMissed: 0,
        durationSec: "0",
        ledgerValid: false,
        models: "none",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  console.log("\n=== OOD Summary JSON ===");
  console.log(JSON.stringify(rows, null, 2));
}

main().catch((err) => {
  console.error("OOD eval failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
