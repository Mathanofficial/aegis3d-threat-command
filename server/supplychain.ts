import type {
  GitHubSupplyChainResponse,
  SupplyChainDependencyAudit,
} from '../src/types/security.ts';
import { parseGitHubRepoInput } from './security.ts';

function extractCleanSemver(rawRange: string): string | null {
  const match = rawRange.match(/(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?)/);
  if (match) return match[1];
  const shortMatch = rawRange.match(/(\d+\.\d+)/);
  return shortMatch ? `${shortMatch[1]}.0` : null;
}

function parseRequirementsTxt(content: string): Array<{ name: string; declared: string; cleaned: string | null }> {
  const deps: Array<{ name: string; declared: string; cleaned: string | null }> = [];
  const seen = new Set<string>();

  for (const rawLine of content.split('\n')) {
    const line = rawLine.split('#')[0].trim();
    if (!line || line.startsWith('-')) continue;
    const match = line.match(/^([a-zA-Z0-9_.-]+)\s*(?:[=~<>!]=?\s*([^\s;,]+))?/);
    if (!match) continue;
    const name = match[1];
    const declared = match[2] || 'unpinned';
    const key = name.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    deps.push({ name, declared, cleaned: extractCleanSemver(declared) });
    if (deps.length >= 45) break;
  }
  return deps;
}

async function fetchRawManifest(
  owner: string,
  repo: string,
  branch: string,
  filename: string,
): Promise<string | null> {
  const url = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${filename}`;
  const res = await fetch(url, {
    signal: AbortSignal.timeout(5500),
    headers: { 'User-Agent': 'Aegis3D-SupplyChain/1.0' },
  });
  if (!res.ok) return null;
  const text = await res.text();
  if (text.length > 512_000) return null;
  return text;
}

export async function auditGitHubSupplyChain(rawRepo: string): Promise<GitHubSupplyChainResponse> {
  const start = Date.now();
  const { owner, repo } = parseGitHubRepoInput(rawRepo);

  // Discover default branch from GitHub API (falls back to main/master if rate-limited)
  let defaultBranch = 'main';
  try {
    const metaRes = await fetch(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
      {
        signal: AbortSignal.timeout(5000),
        headers: {
          Accept: 'application/vnd.github+json',
          'User-Agent': 'Aegis3D-SupplyChain/1.0',
        },
      },
    );
    if (metaRes.status === 404) {
      throw new Error(`Public GitHub repository "${owner}/${repo}" was not found.`);
    }
    if (metaRes.ok) {
      const meta = (await metaRes.json()) as { default_branch?: string };
      if (meta.default_branch) defaultBranch = meta.default_branch;
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('not found')) throw err;
  }

  const candidateBranches = Array.from(new Set([defaultBranch, 'main', 'master']));
  let manifestPath = '';
  let ecosystem: 'npm' | 'PyPI' = 'npm';
  let resolvedBranch = defaultBranch;
  let parsedDeps: Array<{ name: string; declared: string; cleaned: string | null }> = [];

  for (const branch of candidateBranches) {
    const pkgJsonText = await fetchRawManifest(owner, repo, branch, 'package.json');
    if (pkgJsonText) {
      try {
        const pkg = JSON.parse(pkgJsonText) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const merged = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
        parsedDeps = Object.entries(merged)
          .slice(0, 45)
          .map(([name, declared]) => ({
            name,
            declared: String(declared),
            cleaned: extractCleanSemver(String(declared)),
          }));
        manifestPath = 'package.json';
        ecosystem = 'npm';
        resolvedBranch = branch;
        break;
      } catch {
        // Malformed package.json; try requirements.txt
      }
    }

    const reqTxt = await fetchRawManifest(owner, repo, branch, 'requirements.txt');
    if (reqTxt) {
      parsedDeps = parseRequirementsTxt(reqTxt);
      manifestPath = 'requirements.txt';
      ecosystem = 'PyPI';
      resolvedBranch = branch;
      break;
    }
  }

  if (!manifestPath) {
    throw new Error(
      `No root package.json or requirements.txt found in public repository ${owner}/${repo}.`,
    );
  }

  if (parsedDeps.length === 0) {
    return {
      repo: `${owner}/${repo}`,
      branch: resolvedBranch,
      manifestPath,
      ecosystem,
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - start,
      totalDependencies: 0,
      vulnerableDependencies: 0,
      totalVulnerabilities: 0,
      dependencies: [],
    };
  }

  // Single lightning-fast batch query to live OSV.dev API
  const queries = parsedDeps.map((dep) => {
    const base: { package: { name: string; ecosystem: string }; version?: string } = {
      package: { name: dep.name, ecosystem },
    };
    if (dep.cleaned) {
      base.version = dep.cleaned;
    }
    return base;
  });

  const osvRes = await fetch('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'Aegis3D-SupplyChain/1.0',
    },
    body: JSON.stringify({ queries }),
    signal: AbortSignal.timeout(9500),
  });

  if (!osvRes.ok) {
    throw new Error(`OSV.dev batch vulnerability API returned HTTP ${osvRes.status}.`);
  }

  const batchData = (await osvRes.json()) as {
    results?: Array<{ vulns?: Array<{ id?: string; modified?: string }> }>;
  };

  const results = batchData.results ?? [];
  const dependencies: SupplyChainDependencyAudit[] = parsedDeps.map((dep, idx) => {
    const rawVulns = results[idx]?.vulns ?? [];
    const ids = rawVulns.map((v) => v.id).filter((id): id is string => Boolean(id));
    return {
      name: dep.name,
      declaredVersion: dep.declared,
      cleanedVersion: dep.cleaned,
      ecosystem,
      vulnCount: ids.length,
      vulnIds: ids.slice(0, 8),
      topSummary:
        ids.length > 0
          ? `${ids.length} active OSV advisor${ids.length === 1 ? 'y' : 'ies'} affecting ${dep.cleaned ?? 'package'}`
          : null,
    };
  });

  // Sort vulnerable dependencies first
  dependencies.sort((a, b) => b.vulnCount - a.vulnCount || a.name.localeCompare(b.name));

  const vulnerableDependencies = dependencies.filter((d) => d.vulnCount > 0).length;
  const totalVulnerabilities = dependencies.reduce((acc, d) => acc + d.vulnCount, 0);

  return {
    repo: `${owner}/${repo}`,
    branch: resolvedBranch,
    manifestPath,
    ecosystem,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - start,
    totalDependencies: dependencies.length,
    vulnerableDependencies,
    totalVulnerabilities,
    dependencies,
  };
}
