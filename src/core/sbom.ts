import { extractLockEntries } from "./sbom-lock";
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
const MAX_COMPONENT_DEPTH = 16;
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
  // Fail closed when SBOM components omit purl rather than assuming npm (S-2).
  const nm = typeof name === "string" && name.trim() ? name.trim() : "unnamed-component";
  const grp = typeof group === "string" && group.trim() ? `${group.trim()}/` : "";
  const ver = typeof version === "string" && version.trim() ? version.trim() : "unversioned";
  recordSkipped(skipped, dropped, `${grp}${nm}@${ver} (missing purl)`.slice(0, 80));
}

function walkCycloneDx(
  items: unknown[],
  deps: Map<string, PackageDep>,
  skipped: string[],
  dropped: { count: number },
  truncated: { count: number },
  depth: number,
): void {
  if (depth > MAX_COMPONENT_DEPTH) {
    recordSkipped(skipped, dropped, `nested components exceeded depth ${MAX_COMPONENT_DEPTH}`);
    return;
  }
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const c = item as { name?: unknown; version?: unknown; purl?: unknown; group?: unknown; components?: unknown };
    addComponentDep(deps, skipped, dropped, truncated, c.purl, c.name, c.version, c.group);
    if (Array.isArray(c.components) && c.components.length > 0) {
      walkCycloneDx(c.components, deps, skipped, dropped, truncated, depth + 1);
    }
  }
}

function parseCycloneDx(parsed: Record<string, unknown>, extraSkipped: string[] = []): ParsedManifestDeps {
  const components = Array.isArray(parsed.components) ? parsed.components : [];
  const metaComp = (parsed.metadata as { component?: { components?: unknown } } | undefined)?.component;
  const metaChildren = Array.isArray(metaComp?.components) ? metaComp.components : [];
  const deps = new Map<string, PackageDep>();
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  const truncated = { count: 0 };
  for (const s of extraSkipped) recordSkipped(skippedNonSemver, dropped, s);
  walkCycloneDx([...metaChildren, ...components], deps, skippedNonSemver, dropped, truncated, 0);
  return { deps: Array.from(deps.values()), skippedNonSemver: finalizeSkipped(skippedNonSemver, dropped.count), manifestFormat: "cyclonedx", truncatedDepCount: truncated.count };
}

function parseSpdx(parsed: Record<string, unknown>, extraSkipped: string[] = []): ParsedManifestDeps {
  const packages = Array.isArray(parsed.packages) ? parsed.packages : [];
  const deps = new Map<string, PackageDep>();
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  const truncated = { count: 0 };
  for (const s of extraSkipped) recordSkipped(skippedNonSemver, dropped, s);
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

function parseStandaloneLockfile(parsed: Record<string, unknown>): ParsedManifestDeps {
  const extracted = extractLockEntries(parsed);
  const deps = new Map<string, PackageDep>();
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  const truncated = { count: 0 };
  for (const s of extracted.skipped) recordSkipped(skippedNonSemver, dropped, s);
  for (const entry of extracted.entries) {
    pushUnique(deps, { name: entry.name, rawSpec: `lock:${entry.version}`, version: entry.version, versionBasis: "exact", ecosystem: "npm" }, truncated);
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
  options?: { forcePackageJson?: boolean },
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

  const hasPkgDepFields = Boolean(
    (parsed.dependencies && typeof parsed.dependencies === "object" && !Array.isArray(parsed.dependencies)) ||
    (parsed.optionalDependencies && typeof parsed.optionalDependencies === "object" && !Array.isArray(parsed.optionalDependencies)) ||
    lockfileText?.trim(),
  );
  const polyglotWarn = hasPkgDepFields ? ["ambiguous polyglot manifest mixing SBOM and package.json/lockfile fields"] : [];
  if (!options?.forcePackageJson) {
    if (parsed.bomFormat === "CycloneDX" && Array.isArray(parsed.components)) return parseCycloneDx(parsed, polyglotWarn);
    if (typeof parsed.spdxVersion === "string" && Array.isArray(parsed.packages)) return parseSpdx(parsed, polyglotWarn);
    if (typeof parsed.lockfileVersion === "number" && (parsed.packages || parsed.dependencies)) return parseStandaloneLockfile(parsed);
  }

  const deps = new Map<string, PackageDep>();
  const skippedNonSemver: string[] = [];
  const dropped = { count: 0 };
  const truncated = { count: 0 };

  let lockDirect = new Map<string, { name: string; version: string }>();
  let lockSkippedAliases = new Set<string>();
  if (lockfileText?.trim()) {
    try {
      const lockObj = JSON.parse(lockfileText) as Record<string, unknown>;
      if (lockObj && typeof lockObj === "object") {
        const extracted = extractLockEntries(lockObj);
        lockDirect = extracted.directByAlias;
        lockSkippedAliases = extracted.skippedAliases;
        for (const s of extracted.skipped) recordSkipped(skippedNonSemver, dropped, s);
        for (const entry of extracted.entries) {
          pushUnique(deps, { name: entry.name, rawSpec: `lock:${entry.version}`, version: entry.version, versionBasis: "exact", ecosystem: "npm" }, truncated);
        }
      } else {
        recordSkipped(skippedNonSemver, dropped, "package-lock.json (malformed JSON)");
      }
    } catch {
      recordSkipped(skippedNonSemver, dropped, "package-lock.json (malformed JSON)");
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

  for (const [name, rawSpec] of Object.entries(merged)) {
    if (lockSkippedAliases.has(name)) continue;
    const locked = lockDirect.get(name);
    if (locked) {
      pushUnique(deps, { name: locked.name, rawSpec, version: locked.version, versionBasis: "exact", ecosystem: "npm" }, truncated);
      continue;
    }
    if (!rawSpec || NON_REGISTRY_SPEC_RE.test(rawSpec)) {
      recordSkipped(skippedNonSemver, dropped, `${name}@${rawSpec || "empty"}`);
      continue;
    }
    const exactMatch = rawSpec.match(/^(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/);
    if (exactMatch) {
      pushUnique(deps, { name, rawSpec, version: exactMatch[1], versionBasis: "exact", ecosystem: "npm" }, truncated);
      continue;
    }
    const rangeMatch = rawSpec.match(/^[~^]\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/);
    if (rangeMatch) {
      pushUnique(deps, { name, rawSpec, version: rangeMatch[1], versionBasis: "declared_range_floor", ecosystem: "npm" }, truncated);
    } else {
      recordSkipped(skippedNonSemver, dropped, `${name}@${rawSpec}`);
    }
  }

  return {
    deps: Array.from(deps.values()),
    skippedNonSemver: finalizeSkipped(skippedNonSemver, dropped.count),
    manifestFormat: "package-json",
    truncatedDepCount: truncated.count,
  };
}

export function describeIncompleteScan(params: {
  rawManifestProvided: boolean;
  manifestFormat: ManifestFormat;
  skippedNonSemver: string[];
  truncatedDepCount: number;
  osvIncompleteReason: string | null;
  lockfileLoadError?: string | null;
}): string | null {
  const reasons: string[] = [];
  if (params.rawManifestProvided && params.manifestFormat === "none") {
    reasons.push("manifest could not be parsed as CycloneDX, SPDX, package-lock.json, or package.json");
  }
  if (params.lockfileLoadError) reasons.push(params.lockfileLoadError);
  if (params.skippedNonSemver.length > 0) {
    reasons.push(`${params.skippedNonSemver.length} unsupported, purl-less, or non-registry dependency entry(s) skipped`);
  }
  if (params.truncatedDepCount > 0) {
    reasons.push(`${params.truncatedDepCount} dependency entry(s) exceeded scan cap`);
  }
  if (params.osvIncompleteReason) reasons.push(params.osvIncompleteReason);
  return reasons.length > 0 ? reasons.join("; ") : null;
}
