const REPO_RE = /^[A-Za-z0-9_.-]{1,64}\/[A-Za-z0-9_.-]{1,100}$/;
const MAX_GITHUB_FILE_BYTES = 512 * 1024;

export class GithubConnectorError extends Error {
  constructor(
    public readonly code: "INVALID_REPO_FORMAT" | "GITHUB_ARTIFACT_UNAVAILABLE" | "PAYLOAD_TOO_LARGE",
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "GithubConnectorError";
  }
}

export interface GithubRepoArtifacts {
  repo: string;
  packageJsonText: string;
  packageLockText: string | null;
  policyName: string;
  policyText: string;
  fetchedFiles: string[];
}

export function validateGithubRepoSlug(raw: string): string {
  const cleaned = raw.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/\/+$/, "");
  if (raw.includes("://") && !/^https?:\/\/github\.com\//i.test(raw.trim())) {
    throw new GithubConnectorError(
      "INVALID_REPO_FORMAT",
      400,
      "Only public GitHub 'owner/repo' slugs are allowed (arbitrary URLs are blocked for SSRF safety).",
    );
  }
  if (!REPO_RE.test(cleaned) || cleaned.includes("..")) {
    throw new GithubConnectorError(
      "INVALID_REPO_FORMAT",
      400,
      `Invalid GitHub repository format: "${raw.slice(0, 60)}". Expected "owner/repo".`,
    );
  }
  return cleaned;
}

async function readBodyWithLimit(res: Response, maxBytes: number, filePath: string): Promise<string> {
  const clHeader = res.headers.get("content-length");
  if (clHeader && Number(clHeader) > maxBytes) {
    throw new GithubConnectorError("PAYLOAD_TOO_LARGE", 413, `${filePath} exceeds 512 KB safety cap.`);
  }
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new GithubConnectorError("PAYLOAD_TOO_LARGE", 413, `${filePath} exceeds 512 KB safety cap.`);
    }
    return text;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new GithubConnectorError("PAYLOAD_TOO_LARGE", 413, `${filePath} exceeds 512 KB safety cap.`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
}

async function fetchRawFile(
  repo: string,
  filePath: string,
  fetchFn: typeof fetch,
): Promise<string | null> {
  // Pinned host + redirect: error prevents SSRF to internal networks or non-GitHub hosts.
  const url = `https://raw.githubusercontent.com/${repo}/HEAD/${filePath}`;
  const res = await fetchFn(url, {
    method: "GET",
    redirect: "error",
    headers: { "User-Agent": "AttestGate-Audit/1.0" },
    signal: AbortSignal.timeout(8000),
  });
  if (res.status === 404) return null;
  if (!res.ok) {
    throw new GithubConnectorError(
      "GITHUB_ARTIFACT_UNAVAILABLE",
      422,
      `GitHub raw fetch failed for ${repo}/${filePath} (HTTP ${res.status}).`,
    );
  }
  return readBodyWithLimit(res, MAX_GITHUB_FILE_BYTES, filePath);
}

export async function fetchGithubArtifacts(
  rawRepo: string,
  fetchFn: typeof fetch = fetch,
): Promise<GithubRepoArtifacts> {
  const repo = validateGithubRepoSlug(rawRepo);
  const fetchedFiles: string[] = [];

  const [pkgText, pkgLockText, secRoot, secDotGithub, readme] = await Promise.all([
    fetchRawFile(repo, "package.json", fetchFn),
    fetchRawFile(repo, "package-lock.json", fetchFn).catch(() => null),
    fetchRawFile(repo, "SECURITY.md", fetchFn).catch(() => null),
    fetchRawFile(repo, ".github/SECURITY.md", fetchFn).catch(() => null),
    fetchRawFile(repo, "README.md", fetchFn).catch(() => null),
  ]);

  if (!pkgText) {
    throw new GithubConnectorError(
      "GITHUB_ARTIFACT_UNAVAILABLE",
      422,
      `Could not fetch package.json from public GitHub repo "${repo}". Verify the repo is public and contains a root package.json, or paste artifacts manually.`,
    );
  }
  fetchedFiles.push("package.json");
  if (pkgLockText) fetchedFiles.push("package-lock.json");

  const policyParts: string[] = [];
  let policyName = `${repo}:README.md`;
  if (secRoot) {
    fetchedFiles.push("SECURITY.md");
    policyName = `${repo}:SECURITY.md`;
    policyParts.push(`# SECURITY.md (${repo})\n${secRoot.slice(0, 18_000)}`);
  } else if (secDotGithub) {
    fetchedFiles.push(".github/SECURITY.md");
    policyName = `${repo}:.github/SECURITY.md`;
    policyParts.push(`# .github/SECURITY.md (${repo})\n${secDotGithub.slice(0, 18_000)}`);
  }
  if (readme) {
    fetchedFiles.push("README.md");
    policyParts.push(`# README.md (${repo})\n${readme.slice(0, 12_000)}`);
  }

  const policyText =
    policyParts.join("\n\n") ||
    `# Repository Metadata (${repo})\nNo SECURITY.md or README.md found at repository root.`;

  return {
    repo,
    packageJsonText: pkgText,
    packageLockText: pkgLockText,
    policyName,
    policyText,
    fetchedFiles,
  };
}
