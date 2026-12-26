"use client";

import { useRef, useState, type ChangeEvent } from "react";
import { PRIVATE_VENDOR_CYCLONEDX_SAMPLE } from "@/data/ood-caiq";

export interface CustomArtifacts {
  policyName: string;
  policy: string;
  csv: string;
  pkg: string;
  pkgFileName: string;
  csvFileName: string;
}

const MAX_FIELD_CHARS = { policy: 260_000, csv: 120_000, pkg: 260_000 } as const;
const MAX_SERIALIZED_PAYLOAD_BYTES = 500 * 1024;

function utf8Bytes(s: string): number {
  return new TextEncoder().encode(s).length;
}

function detectManifestBadge(text: string): string {
  const trimmed = text.trim();
  if (!trimmed) return "empty";
  try {
    const j = JSON.parse(trimmed) as Record<string, unknown>;
    if (j?.bomFormat === "CycloneDX") return "CycloneDX SBOM";
    if (typeof j?.spdxVersion === "string") return "SPDX SBOM";
    if (typeof j?.lockfileVersion === "number") return "package-lock.json";
    if (j && typeof j === "object" && ("dependencies" in j || "optionalDependencies" in j)) return "package.json";
    return "JSON";
  } catch {
    return "invalid JSON";
  }
}

export default function PrivateUploadPanel({
  custom,
  busy,
  onChange,
  onSelectCustom,
  onRunPrivateSample,
}: {
  custom: CustomArtifacts;
  busy: boolean;
  onChange: (updater: CustomArtifacts | ((prev: CustomArtifacts) => CustomArtifacts)) => void;
  onSelectCustom: (label: string) => void;
  onRunPrivateSample: (sample: CustomArtifacts) => void;
}) {
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const latestRef = useRef<CustomArtifacts>(custom);
  latestRef.current = custom;

  async function handleFile(
    e: ChangeEvent<HTMLInputElement>,
    field: "policy" | "csv" | "pkg",
  ) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const fieldLimit = MAX_FIELD_CHARS[field];
    if (file.size > fieldLimit) {
      setUploadError(`${file.name} exceeds ${Math.floor(fieldLimit / 1000)} KB per-field limit (server cap is 512 KB total).`);
      return;
    }
    try {
      const text = await file.text();
      if (text.length > fieldLimit) {
        setUploadError(`${file.name} exceeds ${fieldLimit.toLocaleString()}-character field limit.`);
        return;
      }
      const safeName = file.name.slice(0, 80);
      const patch: Partial<CustomArtifacts> =
        field === "policy"
          ? { policy: text, policyName: safeName }
          : field === "csv"
            ? { csv: text, csvFileName: safeName }
            : { pkg: text, pkgFileName: safeName };
      const candidate: CustomArtifacts = { ...latestRef.current, ...patch };
      const serializedBytes = utf8Bytes(
        JSON.stringify({
          mode: "custom",
          policyName: candidate.policyName || "policy.md",
          policyText: candidate.policy,
          questionnaireCsv: candidate.csv,
          packageJsonText: candidate.pkg,
          includeNaiveBaseline: true,
          simulateGemini429: false,
        }),
      );
      if (serializedBytes > MAX_SERIALIZED_PAYLOAD_BYTES) {
        setUploadError("Serialized audit request exceeds 500 KB safety limit (server cap is 512 KB).");
        return;
      }
      latestRef.current = candidate;
      onChange((prev) => ({ ...prev, ...patch }));
      setUploadError(null);
      onSelectCustom(`Private upload · ${candidate.pkgFileName}`);
      setOpen(true);
    } catch {
      setUploadError(`Could not read ${file.name}.`);
    }
  }

  function loadPrivateSample(autoRun: boolean) {
    setUploadError(null);
    const sample: CustomArtifacts = {
      policyName: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.policyName,
      policy: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.policyText,
      csv: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.questionnaireCsv,
      pkg: PRIVATE_VENDOR_CYCLONEDX_SAMPLE.sbomJsonText,
      pkgFileName: "northstar-cyclonedx-1.5.json",
      csvFileName: "northstar-caiq.csv",
    };
    onChange(sample);
    onSelectCustom("Private CycloneDX 1.5 SBOM");
    setOpen(true);
    if (autoRun) onRunPrivateSample(sample);
  }

  const formatBadge = detectManifestBadge(custom.pkg);

  return (
    <div className="upload-box" style={{ marginTop: 14 }}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <div>
          <strong style={{ fontSize: "0.94rem" }}>Private B2B vendor upload (no public repo required)</strong>
          <div className="muted" style={{ fontSize: "0.8rem" }}>
            Upload vendor-submitted policy (.md/.txt), SIG/CAIQ (.csv), and CycloneDX / SPDX SBOM or package-lock.json directly. Demo note: uploaded text is sent to external LLM APIs (Google Gemini / EXAONE); use synthetic or non-confidential files here.
          </div>
        </div>
        <button
          type="button"
          className="btn sm"
          disabled={busy}
          onClick={() => loadPrivateSample(true)}
        >
          Audit Private CycloneDX 1.5 Sample
        </button>
      </div>

      <div className="file-row" style={{ marginTop: 10 }}>
        <label className="btn sm file-btn">
          Policy (.md/.txt)
          <input type="file" accept=".md,.txt,text/plain,text/markdown" disabled={busy} onChange={(e) => void handleFile(e, "policy")} />
        </label>
        <span className="tag">{custom.policyName}</span>

        <label className="btn sm file-btn">
          Questionnaire (.csv)
          <input type="file" accept=".csv,text/csv" disabled={busy} onChange={(e) => void handleFile(e, "csv")} />
        </label>
        <span className="tag">{custom.csvFileName}</span>

        <label className="btn sm file-btn">
          SBOM / Lockfile (.json)
          <input type="file" accept=".json,application/json" disabled={busy} onChange={(e) => void handleFile(e, "pkg")} />
        </label>
        <span className={`tag ${formatBadge === "invalid JSON" ? "sev-HIGH" : "exact"}`}>
          {custom.pkgFileName} · {formatBadge}
        </span>
      </div>

      {uploadError && <div className="banner error" role="alert" style={{ marginTop: 8 }}>{uploadError}</div>}

      <details open={open} onToggle={(e) => setOpen(e.currentTarget.open)} style={{ marginTop: 10 }}>
        <summary>Inspect or edit uploaded policy, CSV, and CycloneDX / SPDX / lockfile JSON</summary>
        <div className="grid-3" style={{ marginTop: 10 }}>
          <label>
            Policy ({custom.policyName})
            <textarea
              value={custom.policy}
              onChange={(e) => { onChange({ ...custom, policy: e.target.value }); onSelectCustom(`Private upload · ${custom.pkgFileName}`); }}
            />
          </label>
          <label>
            Questionnaire (CSV: id,category,question)
            <textarea
              value={custom.csv}
              onChange={(e) => { onChange({ ...custom, csv: e.target.value }); onSelectCustom(`Private upload · ${custom.pkgFileName}`); }}
            />
          </label>
          <label>
            CycloneDX / SPDX / package-lock.json / package.json
            <textarea
              value={custom.pkg}
              onChange={(e) => { onChange({ ...custom, pkg: e.target.value }); onSelectCustom(`Private upload · ${custom.pkgFileName}`); }}
            />
          </label>
        </div>
      </details>
    </div>
  );
}
