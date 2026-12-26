import type { PackageDep } from "./types";

export type ManifestFormat = "cyclonedx" | "spdx" | "package-lock" | "package-json" | "none";

export interface ParsedManifestDeps {
  deps: PackageDep[];
  skippedNonSemver: string[];
  manifestFormat: ManifestFormat;
  truncatedDepCount: number;
}

const MAX_PARSED_DEPS = 50;
const MAX_SKIPPED_RECORDED = 25;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const NON_REGISTRY_SPEC_RE = /^(?:\*|latest|next|canary|file:|link:|workspace:|git\+|git:|https?:|github:|npm:|portal:|patch:)/i;

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function recordSkipped(list: string[], droppedRef: { count: number }, label: string): void {
  if (list.length < MAX_SKIPPED_RECORDED) {
    list.push(label);
  } else {
    droppedRef.count += 1;
  }
}

function finalizeSkipped(list: string[], dropped: number): string[] {
  return dropped > 0 ? [...list, `... (+${dropped} more skipped)`] : list;
}

function parsePurl(purl: string): { ecosystem: "npm" | "PyPI"; name: string; version: string } | null {
  const trimmed = purl.trim();
  const match = /^pkg:([a-z0-9+.-]+)\/([^?#]+)/i.exec(trimmed);
  if (!match) return null;
  const rawEco = match[1].toLowerCase();
  const ecosystem = rawEco === "npm" ? "npm" : rawEco === "pypi" ? "PyPI" : null;
  const body = match[2];
  // Split at the last '@' so unencoded scoped npm purls (pkg:npm/@scope/pkg@1.0.0) parse cleanly.
  const atIdx = body.lastIndexOf("@");
  if (!ecosystem || atIdx <= 0) return null;
  const rawName = safeDecode(body.slice(0, atIdx)).slice(0, 120);
  const rawVer = safeDecode(body.slice(atIdx + 1)).trim().replace(/^v/i, "");
  if (!rawName || !rawVer) return null;
  return { ecosystem, name: rawName, version: rawVer };
}

function pushUnique(
  map: Map<string, PackageDep>,
  dep: PackageDep,
  truncatedRef: { count: number },
): void {
  const key = `${dep.ecosystem ?? "npm"}:${dep.name}@${dep.version}`;
  if (map.has(key)) return;
  if (map.size < MAX_PARSED_DEPS) {
    map.set(key, dep);
  } else {
    truncatedRef.count += 1;
  }
}

function addComponentDep(
  deps: Map<string, PackageDep>,
  skipped: string[],
  dropped: { count: number },
  truncated: { count: number },
  purl: unknown,
  name: unknown,
  version: unknown,
  group?: unknown,
): void {
  if (typeof purl === "string" && purl.trim()) {
    const p = parsePurl(purl);
    if (p) {
      pushUnique(deps, { name: p.name, rawSpec: purl.trim().slice(0, 140), version: p.version, versionBasis: "exact", ecosystem: p.ecosystem }, truncated);
    } else {
      recordSkipped(skipped, dropped, purl.trim().slice(0, 80));
    }
    return;
  }
  if (typeof name === "string" && typeof version === "string" && SEMVER_RE.test(version.trim())) {
    const fullName = typeof group === "string" && group.trim() ? `${group.trim()}/${name.trim()}` : name.trim();
    pushUnique(deps, { name: fullName.slice(0, 120), rawSpec: version.trim(), version: version.trim(), versionBasis: "exact", ecosystem: "npm" }, truncated);
  }
}

function parseCycloneDx(parsed: Record<string, unknown>): ParsedManifestDeps {
  const components = Array.isArray(parsed.components) ? parsed.components : [];
  const deps = new Map<string, PackageDep>();
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  const truncated = { count: 0 };
  for (const item of components) {
    if (!item || typeof item !== "object") continue;
    const c = item as { name?: unknown; version?: unknown; purl?: unknown; group?: unknown };
    addComponentDep(deps, skippedNonSemver, dropped, truncated, c.purl, c.name, c.version, c.group);
  }
  return { deps: Array.from(deps.values()), skippedNonSemver: finalizeSkipped(skippedNonSemver, dropped.count), manifestFormat: "cyclonedx", truncatedDepCount: truncated.count };
}

function parseSpdx(parsed: Record<string, unknown>): ParsedManifestDeps {
  const packages = Array.isArray(parsed.packages) ? parsed.packages : [];
  const deps = new Map<string, PackageDep>();
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  const truncated = { count: 0 };
  for (const item of packages) {
    if (!item || typeof item !== "object") continue;
    const pkg = item as { name?: unknown; versionInfo?: unknown; externalRefs?: Array<{ referenceType?: unknown; referenceLocator?: unknown }> };
    const purlRef = Array.isArray(pkg.externalRefs)
      ? pkg.externalRefs.find((r) => r?.referenceType === "purl" && typeof r.referenceLocator === "string")
      : undefined;
    addComponentDep(deps, skippedNonSemver, dropped, truncated, purlRef?.referenceLocator, pkg.name, pkg.versionInfo);
  }
  return { deps: Array.from(deps.values()), skippedNonSemver: finalizeSkipped(skippedNonSemver, dropped.count), manifestFormat: "spdx", truncatedDepCount: truncated.count };
}

function extractLockVersions(lock: Record<string, unknown>): { versions: Map<string, string>; nestedSkipped: number } {
  const lockVersions = new Map<string, string>();
  let nestedSkipped = 0;
  const packages = lock.packages as Record<string, { version?: string }> | undefined;
  const dependencies = lock.dependencies as Record<string, { version?: string }> | undefined;

  if (packages && typeof packages === "object") {
    for (const [p, meta] of Object.entries(packages)) {
      if (p.startsWith("node_modules/") && typeof meta?.version === "string") {
        const name = p.slice("node_modules/".length);
        if (name.includes("node_modules/")) {
          nestedSkipped += 1;
        } else {
          lockVersions.set(name, meta.version.trim());
        }
      }
    }
  }
  if (dependencies && typeof dependencies === "object") {
    for (const [name, meta] of Object.entries(dependencies)) {
      if (typeof meta?.version === "string" && !lockVersions.has(name)) {
        lockVersions.set(name, meta.version.trim());
      }
    }
  }
  return { versions: lockVersions, nestedSkipped };
}

function parseStandaloneLockfile(parsed: Record<string, unknown>): ParsedManifestDeps {
  const { versions: lockVersions, nestedSkipped } = extractLockVersions(parsed);
  const deps = new Map<string, PackageDep>();
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  const truncated = { count: nestedSkipped };

  for (const [name, version] of lockVersions.entries()) {
    if (SEMVER_RE.test(version)) {
      pushUnique(deps, { name: name.slice(0, 120), rawSpec: `lock:${version}`, version, versionBasis: "exact", ecosystem: "npm" }, truncated);
    } else {
      recordSkipped(skippedNonSemver, dropped, `${name}@${version}`);
    }
  }
  return {
    deps: Array.from(deps.values()),
    skippedNonSemver: finalizeSkipped(skippedNonSemver, dropped.count),
    manifestFormat: "package-lock",
    truncatedDepCount: truncated.count,
  };
}

export function parseDependencyArtifacts(
  manifestText: string,
  lockfileText?: string | null,
): ParsedManifestDeps {
  const trimmed = manifestText.trim();
  if (!trimmed) {
    if (lockfileText?.trim()) {
      try {
        const parsedLock = JSON.parse(lockfileText) as Record<string, unknown>;
        return parseStandaloneLockfile(parsedLock);
      } catch {
        return { deps: [], skippedNonSemver: [], manifestFormat: "none", truncatedDepCount: 0 };
      }
    }
    return { deps: [], skippedNonSemver: [], manifestFormat: "none", truncatedDepCount: 0 };
  }

  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(trimmed);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return { deps: [], skippedNonSemver: [], manifestFormat: "none", truncatedDepCount: 0 };
    }
    parsed = raw as Record<string, unknown>;
  } catch {
    return { deps: [], skippedNonSemver: [], manifestFormat: "none", truncatedDepCount: 0 };
  }

  if (parsed.bomFormat === "CycloneDX" && Array.isArray(parsed.components)) {
    return parseCycloneDx(parsed);
  }
  if (typeof parsed.spdxVersion === "string" && Array.isArray(parsed.packages)) {
    return parseSpdx(parsed);
  }
  if (typeof parsed.lockfileVersion === "number" && (parsed.packages || parsed.dependencies)) {
    return parseStandaloneLockfile(parsed);
  }

  let lockVersions = new Map<string, string>();
  let nestedLockSkipped = 0;
  if (lockfileText?.trim()) {
    try {
      const lockObj = JSON.parse(lockfileText) as Record<string, unknown>;
      if (lockObj && typeof lockObj === "object") {
        const extracted = extractLockVersions(lockObj);
        lockVersions = extracted.versions;
        nestedLockSkipped = extracted.nestedSkipped;
      }
    } catch {
      // Ignore malformed lockfile; fall back to package.json specs.
    }
  }

  const merged: Record<string, string> = {};
  for (const field of ["dependencies", "optionalDependencies"]) {
    const section = parsed[field];
    if (section && typeof section === "object") {
      for (const [k, v] of Object.entries(section as Record<string, unknown>)) {
        if (typeof v === "string") merged[k] = v.trim();
      }
    }
  }

  const deps: PackageDep[] = [];
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  for (const [name, rawSpec] of Object.entries(merged)) {
    const locked = lockVersions.get(name);
    if (locked && SEMVER_RE.test(locked)) {
      deps.push({ name, rawSpec, version: locked, versionBasis: "exact", ecosystem: "npm" });
      continue;
    }
    if (!rawSpec || NON_REGISTRY_SPEC_RE.test(rawSpec)) {
      recordSkipped(skippedNonSemver, dropped, `${name}@${rawSpec || "empty"}`);
      continue;
    }
    const exactMatch = rawSpec.match(/^(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/);
    if (exactMatch) {
      deps.push({ name, rawSpec, version: exactMatch[1], versionBasis: "exact", ecosystem: "npm" });
      continue;
    }
    const rangeMatch = rawSpec.match(/^[~^]\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/);
    if (rangeMatch) {
      deps.push({ name, rawSpec, version: rangeMatch[1], versionBasis: "declared_range_floor", ecosystem: "npm" });
    } else {
      recordSkipped(skippedNonSemver, dropped, `${name}@${rawSpec}`);
    }
  }

  const truncatedDepCount = Math.max(0, deps.length - MAX_PARSED_DEPS) + nestedLockSkipped;
  return {
    deps: deps.slice(0, MAX_PARSED_DEPS),
    skippedNonSemver: finalizeSkipped(skippedNonSemver, dropped.count),
    manifestFormat: "package-json",
    truncatedDepCount,
  };
}

export function describeIncompleteScan(params: {
  rawManifestProvided: boolean;
  manifestFormat: ManifestFormat;
  skippedNonSemver: string[];
  truncatedDepCount: number;
  osvIncompleteReason: string | null;
}): string | null {
  const reasons: string[] = [];
  if (params.rawManifestProvided && params.manifestFormat === "none") {
    reasons.push("manifest could not be parsed as CycloneDX, SPDX, package-lock.json, or package.json");
  }
  if (params.skippedNonSemver.length > 0) {
    reasons.push(`${params.skippedNonSemver.length} unsupported or non-semver dependency entry(s) skipped`);
  }
  if (params.truncatedDepCount > 0) {
    reasons.push(`${params.truncatedDepCount} dependency/nested-lockfile entry(s) exceeded scan cap`);
  }
  if (params.osvIncompleteReason) {
    reasons.push(params.osvIncompleteReason);
  }
  return reasons.length > 0 ? reasons.join("; ") : null;
}
