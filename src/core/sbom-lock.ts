export interface LockEntry {
  name: string;
  version: string;
  aliasKey?: string;
}

export interface ExtractedLockfile {
  entries: LockEntry[];
  directByAlias: Map<string, LockEntry>;
  skipped: string[];
  skippedAliases: Set<string>;
}

const REGISTRY_URL_RE = /^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\//i;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

function isNonRegistryResolved(resolved: unknown): boolean {
  if (typeof resolved !== "string" || !resolved.trim()) return false;
  return !REGISTRY_URL_RE.test(resolved.trim());
}

export function extractLockEntries(lock: Record<string, unknown>): ExtractedLockfile {
  const entries: LockEntry[] = [];
  const directByAlias = new Map<string, LockEntry>();
  const skipped: string[] = [];
  const skippedAliases = new Set<string>();
  const seen = new Set<string>();

  const packages = lock.packages as
    | Record<string, { name?: unknown; version?: unknown; resolved?: unknown; link?: unknown }>
    | undefined;

  if (packages && typeof packages === "object") {
    for (const [pkgPath, meta] of Object.entries(packages)) {
      if (!pkgPath.includes("node_modules/") || !meta || typeof meta !== "object") continue;
      const idx = pkgPath.lastIndexOf("node_modules/");
      const pathName = pkgPath.slice(idx + "node_modules/".length);
      const isDirect = !pkgPath.slice(0, idx).includes("node_modules/");
      const realName = typeof meta.name === "string" && meta.name.trim() ? meta.name.trim() : pathName;
      const version = typeof meta.version === "string" ? meta.version.trim() : "";

      if (meta.link === true) {
        skipped.push(`${pathName}@link`);
        if (isDirect) skippedAliases.add(pathName);
        continue;
      }
      if (isNonRegistryResolved(meta.resolved)) {
        skipped.push(`${realName}@non-registry(${String(meta.resolved).slice(0, 48)})`);
        if (isDirect) skippedAliases.add(pathName);
        continue;
      }
      if (!realName || !SEMVER_RE.test(version)) {
        skipped.push(`${realName || pathName}@${version || "missing"}`);
        if (isDirect) skippedAliases.add(pathName);
        continue;
      }
      const entry: LockEntry = { name: realName.slice(0, 120), version, aliasKey: pathName };
      if (isDirect && !directByAlias.has(pathName)) directByAlias.set(pathName, entry);
      const dedupKey = `${entry.name}@${entry.version}`;
      if (!seen.has(dedupKey)) {
        seen.add(dedupKey);
        entries.push(entry);
      }
    }
  }

  const dependencies = lock.dependencies as
    | Record<string, { version?: unknown; resolved?: unknown; dependencies?: unknown }>
    | undefined;
  const walkV1Deps = (
    depsObj: Record<string, { version?: unknown; resolved?: unknown; dependencies?: unknown }>,
    depth: number,
  ): void => {
    if (depth > 16) {
      skipped.push("v1 lockfile nested dependencies exceeded depth 16");
      return;
    }
    for (const [name, meta] of Object.entries(depsObj)) {
      if (!meta || typeof meta !== "object") continue;
      const version = typeof meta.version === "string" ? meta.version.trim() : "";
      if (isNonRegistryResolved(meta.resolved)) {
        skipped.push(`${name}@non-registry`);
        if (depth === 0) skippedAliases.add(name);
      } else if (!SEMVER_RE.test(version)) {
        skipped.push(`${name}@${version || "missing"}`);
        if (depth === 0) skippedAliases.add(name);
      } else {
        const entry: LockEntry = { name: name.slice(0, 120), version, aliasKey: name };
        if (depth === 0 && !directByAlias.has(name)) directByAlias.set(name, entry);
        const dedupKey = `${entry.name}@${entry.version}`;
        if (!seen.has(dedupKey)) {
          seen.add(dedupKey);
          entries.push(entry);
        }
      }
      if (meta.dependencies && typeof meta.dependencies === "object" && !Array.isArray(meta.dependencies)) {
        walkV1Deps(
          meta.dependencies as Record<string, { version?: unknown; resolved?: unknown; dependencies?: unknown }>,
          depth + 1,
        );
      }
    }
  };
  if (dependencies && typeof dependencies === "object" && entries.length === 0) {
    walkV1Deps(dependencies, 0);
  }

  return { entries, directByAlias, skipped, skippedAliases };
}
