import { useMemo, useState } from 'react';
import { ExternalLink, GitBranch, RefreshCw, Search, Sparkles } from 'lucide-react';
import type {
  CisaKevItem,
  GitHubSupplyChainResponse,
  LiveThreatFeedResponse,
  OsvQueryResponse,
  OsvVulnerability,
} from '../types/security';

interface ZeroDayPanelProps {
  feed: LiveThreatFeedResponse | null;
  feedLoading: boolean;
  feedError: string | null;
  onRefreshFeed: () => void;
  onAnalyzeKev: (item: CisaKevItem) => void;
  onAnalyzeOsv: (pkg: string, eco: string, vuln: OsvVulnerability) => void;
  onAnalyzeSupplyChain: (audit: GitHubSupplyChainResponse) => void;
}

const ECOSYSTEMS = ['npm', 'PyPI', 'Go', 'Maven', 'NuGet', 'crates.io', 'Packagist'];

const QUICK_PACKAGES = [
  { name: 'express', ecosystem: 'npm' },
  { name: 'lodash', ecosystem: 'npm' },
  { name: 'django', ecosystem: 'PyPI' },
  { name: 'org.apache.logging.log4j:log4j-core', ecosystem: 'Maven' },
];

const QUICK_REPOS = ['expressjs/express', 'juice-shop/juice-shop', 'pallets/flask', 'vitejs/vite'];

export function ZeroDayPanel({
  feed,
  feedLoading,
  feedError,
  onRefreshFeed,
  onAnalyzeKev,
  onAnalyzeOsv,
  onAnalyzeSupplyChain,
}: ZeroDayPanelProps) {
  const [subTab, setSubTab] = useState<'cisa' | 'github' | 'osv'>('cisa');
  const [kevSearch, setKevSearch] = useState('');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);

  // Live OSV.dev single package query state
  const [pkgName, setPkgName] = useState('express');
  const [ecosystem, setEcosystem] = useState('npm');
  const [osvLoading, setOsvLoading] = useState(false);
  const [osvError, setOsvError] = useState<string | null>(null);
  const [osvResult, setOsvResult] = useState<OsvQueryResponse | null>(null);

  // Live GitHub Repo Supply-Chain Batch Audit state
  const [repoInput, setRepoInput] = useState('juice-shop/juice-shop');
  const [repoLoading, setRepoLoading] = useState(false);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [repoAudit, setRepoAudit] = useState<GitHubSupplyChainResponse | null>(null);

  const filteredKev = useMemo(() => {
    const items = feed?.kevCatalog ?? [];
    const q = kevSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (ransomwareOnly && item.knownRansomwareCampaignUse.toLowerCase() !== 'known') {
        return false;
      }
      if (!q) return true;
      return (
        item.cveID.toLowerCase().includes(q) ||
        item.vendorProject.toLowerCase().includes(q) ||
        item.product.toLowerCase().includes(q) ||
        item.vulnerabilityName.toLowerCase().includes(q)
      );
    });
  }, [feed, kevSearch, ransomwareOnly]);

  const runOsvQuery = async (targetPkg: string, targetEco: string) => {
    setOsvLoading(true);
    setOsvError(null);
    try {
      const res = await fetch('/api/osv/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageName: targetPkg, ecosystem: targetEco }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'OSV query failed.');
      }
      setOsvResult(data as OsvQueryResponse);
    } catch (err) {
      setOsvError(err instanceof Error ? err.message : 'Unable to query OSV.dev.');
    } finally {
      setOsvLoading(false);
    }
  };

  const runRepoAudit = async (targetRepo: string) => {
    setRepoLoading(true);
    setRepoError(null);
    try {
      const res = await fetch('/api/supplychain/github', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repo: targetRepo }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'GitHub supply-chain audit failed.');
      }
      setRepoAudit(data as GitHubSupplyChainResponse);
    } catch (err) {
      setRepoError(err instanceof Error ? err.message : 'Unable to audit GitHub repository.');
    } finally {
      setRepoLoading(false);
    }
  };

  return (
    <div className="h-full w-full overflow-y-auto bg-[#05070B]/96 px-6 py-6 md:px-10">
      <div className="mx-auto max-w-6xl space-y-6 pb-20">
        {/* Header Row */}
        <div className="flex flex-col gap-4 border-b border-[#1C2638] pb-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#E6EDF7]">
              Live Zero-Day &amp; Supply Chain Intelligence
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Real-time CISA Known Exploited Vulnerabilities, live GitHub repository dependency auditing, and OSV.dev package queries.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex border border-[#1C2638] bg-[#0B1018] p-0.5">
              <button
                type="button"
                onClick={() => setSubTab('cisa')}
                className={`px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  subTab === 'cisa'
                    ? 'bg-[#06B6D4] text-[#041016]'
                    : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                }`}
              >
                CISA KEV Stream
              </button>
              <button
                type="button"
                onClick={() => setSubTab('github')}
                className={`px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  subTab === 'github'
                    ? 'bg-[#06B6D4] text-[#041016]'
                    : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                }`}
              >
                GitHub Repo Auditor
              </button>
              <button
                type="button"
                onClick={() => setSubTab('osv')}
                className={`px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  subTab === 'osv'
                    ? 'bg-[#06B6D4] text-[#041016]'
                    : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                }`}
              >
                OSV Package Lookup
              </button>
            </div>

            {subTab === 'cisa' && (
              <button
                type="button"
                disabled={feedLoading}
                onClick={onRefreshFeed}
                className="flex h-9 items-center gap-1.5 border border-[#24324A] bg-[#0B1018] px-3 text-xs font-medium text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${feedLoading ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            )}
          </div>
        </div>

        {/* SUB-TAB 1: CISA KEV */}
        {subTab === 'cisa' && (
          <div className="space-y-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8] tabular-nums">
                <span>Total Catalog: {feed?.kevTotalCount ?? 0} CVEs</span>
                <span aria-hidden="true">·</span>
                <span className="text-[#F43F5E]">
                  Ransomware Linked: {feed?.ransomwareCount ?? 0}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  Synced {feed ? new Date(feed.fetchedAt).toLocaleTimeString() : 'Pending'}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-[#CBD5E1]">
                  <input
                    type="checkbox"
                    checked={ransomwareOnly}
                    onChange={(e) => setRansomwareOnly(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[#EF4444]"
                  />
                  Known ransomware only
                </label>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
                  <input
                    type="text"
                    value={kevSearch}
                    onChange={(e) => setKevSearch(e.target.value)}
                    placeholder="Filter CVE, vendor, product..."
                    className="h-9 w-64 border border-[#24324A] bg-[#0B1018] pl-8 pr-3 text-xs text-[#E6EDF7] placeholder-[#64748B] focus:border-[#06B6D4] focus:outline-none"
                  />
                </div>
              </div>
            </div>

            {feedError && (
              <div className="border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
                {feedError}
              </div>
            )}

            {feedLoading && !feed ? (
              <div className="space-y-2 border border-[#1C2638] bg-[#0B1018] p-5">
                {Array.from({ length: 6 }).map((_, i) => (
                  <div key={i} className="h-12 animate-pulse bg-[#111824]" />
                ))}
              </div>
            ) : (
              <div className="overflow-x-auto border border-[#1C2638] bg-[#0B1018]">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-[#1C2638] bg-[#080C12] text-xs text-[#94A3B8]">
                    <tr>
                      <th className="px-4 py-3 font-medium">CVE ID</th>
                      <th className="px-4 py-3 font-medium">Vendor &amp; Product</th>
                      <th className="px-4 py-3 font-medium">Vulnerability</th>
                      <th className="px-4 py-3 font-medium">Added / Due</th>
                      <th className="px-4 py-3 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#151F30]">
                    {filteredKev.slice(0, 60).map((item) => {
                      const isRansomware = item.knownRansomwareCampaignUse.toLowerCase() === 'known';
                      return (
                        <tr key={item.cveID} className="hover:bg-[#111824]/60">
                          <td className="px-4 py-3.5 align-top font-mono text-xs font-semibold text-[#22D3EE] whitespace-nowrap">
                            <div>{item.cveID}</div>
                            {isRansomware && (
                              <div className="mt-1 text-[11px] font-medium text-[#F43F5E]">
                                Ransomware Active
                              </div>
                            )}
                          </td>
                          <td className="px-4 py-3.5 align-top">
                            <div className="text-xs font-medium text-[#E6EDF7]">
                              {item.vendorProject}
                            </div>
                            <div className="mt-0.5 text-xs text-[#94A3B8]">{item.product}</div>
                          </td>
                          <td className="px-4 py-3.5 align-top">
                            <div className="text-xs font-medium text-[#E6EDF7]">
                              {item.vulnerabilityName}
                            </div>
                            <p className="mt-1 line-clamp-2 max-w-md text-xs text-[#94A3B8]">
                              {item.shortDescription}
                            </p>
                          </td>
                          <td className="px-4 py-3.5 align-top font-mono text-xs text-[#94A3B8] tabular-nums whitespace-nowrap">
                            <div>Added {item.dateAdded}</div>
                            <div className="mt-0.5 text-[#CBD5E1]">Due {item.dueDate}</div>
                          </td>
                          <td className="px-4 py-3.5 align-top text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => onAnalyzeKev(item)}
                              className="inline-flex items-center gap-1.5 border border-[#24324A] bg-[#111824] px-3 py-1.5 text-xs font-medium text-[#22D3EE] transition-colors hover:border-[#06B6D4] hover:bg-[#06B6D4]/10"
                            >
                              <Sparkles className="h-3.5 w-3.5" />
                              AI Playbook
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                {filteredKev.length === 0 && (
                  <div className="p-8 text-center text-sm text-[#94A3B8]">
                    No CISA KEV entries match your current filter.
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* SUB-TAB 2: Live GitHub Supply-Chain Repo Auditor */}
        {subTab === 'github' && (
          <div className="space-y-5">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (repoInput.trim()) void runRepoAudit(repoInput.trim());
              }}
              className="flex flex-col gap-3 border border-[#1C2638] bg-[#0B1018] p-5 sm:flex-row sm:items-end"
            >
              <div className="flex-1">
                <label className="block text-xs text-[#94A3B8]">
                  Public GitHub Repository (owner/repo or URL)
                </label>
                <div className="relative mt-1.5">
                  <GitBranch className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]" />
                  <input
                    type="text"
                    value={repoInput}
                    onChange={(e) => setRepoInput(e.target.value)}
                    placeholder="e.g. juice-shop/juice-shop or https://github.com/expressjs/express"
                    className="h-10 w-full border border-[#24324A] bg-[#080C12] pl-9 pr-3 font-mono text-sm text-[#E6EDF7] placeholder-[#64748B] focus:border-[#06B6D4] focus:outline-none"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={repoLoading || !repoInput.trim()}
                className="h-10 bg-[#06B6D4] px-5 text-sm font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {repoLoading ? 'Auditing Dependencies...' : 'Audit Live Repo'}
              </button>
            </form>

            <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
              <span className="text-[#64748B]">Quick live repos:</span>
              {QUICK_REPOS.map((r) => (
                <button
                  key={r}
                  type="button"
                  disabled={repoLoading}
                  onClick={() => {
                    setRepoInput(r);
                    void runRepoAudit(r);
                  }}
                  className="border border-[#1C2638] bg-[#0B1018] px-2.5 py-1 font-mono text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
                >
                  {r}
                </button>
              ))}
            </div>

            {repoError && (
              <div className="border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
                {repoError}
              </div>
            )}

            {repoAudit && (
              <div className="space-y-4">
                <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                  <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <div className="font-mono text-lg font-semibold text-[#E6EDF7]">
                        {repoAudit.repo}
                      </div>
                      <div className="mt-0.5 text-xs text-[#94A3B8] tabular-nums">
                        Manifest {repoAudit.manifestPath} ({repoAudit.branch}) · Ecosystem{' '}
                        {repoAudit.ecosystem} · Batch audited in {repoAudit.durationMs} ms
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => onAnalyzeSupplyChain(repoAudit)}
                      className="flex items-center gap-2 bg-[#06B6D4] px-4 py-2 text-xs font-semibold text-[#041016] hover:bg-[#22D3EE] whitespace-nowrap shrink-0"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      AI Upgrade Playbook
                    </button>
                  </div>

                  <div className="mt-5 grid grid-cols-3 gap-4 border-t border-[#1C2638] pt-4">
                    <div>
                      <div className="text-xs text-[#64748B]">Dependencies Scanned</div>
                      <div className="mt-1 font-mono text-xl font-semibold text-[#E6EDF7] tabular-nums">
                        {repoAudit.totalDependencies}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-[#64748B]">Vulnerable Packages</div>
                      <div
                        className={`mt-1 font-mono text-xl font-semibold tabular-nums ${
                          repoAudit.vulnerableDependencies > 0 ? 'text-[#F43F5E]' : 'text-[#10B981]'
                        }`}
                      >
                        {repoAudit.vulnerableDependencies}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-[#64748B]">Active OSV Advisories</div>
                      <div
                        className={`mt-1 font-mono text-xl font-semibold tabular-nums ${
                          repoAudit.totalVulnerabilities > 0 ? 'text-[#F59E0B]' : 'text-[#10B981]'
                        }`}
                      >
                        {repoAudit.totalVulnerabilities}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="overflow-x-auto border border-[#1C2638] bg-[#0B1018]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-[#1C2638] bg-[#080C12] text-[#94A3B8]">
                      <tr>
                        <th className="px-4 py-3 font-medium">Dependency</th>
                        <th className="px-4 py-3 font-medium">Version Spec</th>
                        <th className="px-4 py-3 font-medium">Status</th>
                        <th className="px-4 py-3 font-medium">Live OSV Advisories</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#151F30] font-mono">
                      {repoAudit.dependencies.map((dep) => (
                        <tr key={dep.name} className="hover:bg-[#111824]/60">
                          <td className="px-4 py-3 text-[#E6EDF7]">{dep.name}</td>
                          <td className="px-4 py-3 text-[#94A3B8]">{dep.declaredVersion}</td>
                          <td className="px-4 py-3 whitespace-nowrap">
                            <span
                              className={
                                dep.vulnCount > 0
                                  ? 'font-semibold text-[#F43F5E]'
                                  : 'font-semibold text-[#10B981]'
                              }
                            >
                              {dep.vulnCount > 0 ? `${dep.vulnCount} VULN` : 'CLEAN'}
                            </span>
                          </td>
                          <td className="px-4 py-3">
                            {dep.vulnIds.length === 0 ? (
                              <span className="text-[#64748B]">No known CVEs for pinned version</span>
                            ) : (
                              <div className="flex flex-wrap gap-2">
                                {dep.vulnIds.map((vid) => (
                                  <a
                                    key={vid}
                                    href={`https://osv.dev/vulnerability/${encodeURIComponent(vid)}`}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="inline-flex items-center gap-1 text-[#22D3EE] hover:underline"
                                  >
                                    {vid}
                                    <ExternalLink className="h-3 w-3" />
                                  </a>
                                ))}
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* SUB-TAB 3: OSV.dev Live Package Lookup */}
        {subTab === 'osv' && (
          <div className="space-y-5">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (pkgName.trim()) void runOsvQuery(pkgName.trim(), ecosystem);
              }}
              className="flex flex-col gap-3 border border-[#1C2638] bg-[#0B1018] p-5 sm:flex-row sm:items-end"
            >
              <div className="flex-1">
                <label className="block text-xs text-[#94A3B8]">Package Name</label>
                <input
                  type="text"
                  value={pkgName}
                  onChange={(e) => setPkgName(e.target.value)}
                  placeholder="e.g. express, lodash, django, openssl"
                  className="mt-1.5 h-10 w-full border border-[#24324A] bg-[#080C12] px-3 font-mono text-sm text-[#E6EDF7] placeholder-[#64748B] focus:border-[#06B6D4] focus:outline-none"
                />
              </div>

              <div className="w-full sm:w-44">
                <label className="block text-xs text-[#94A3B8]">Ecosystem</label>
                <select
                  value={ecosystem}
                  onChange={(e) => setEcosystem(e.target.value)}
                  className="mt-1.5 h-10 w-full border border-[#24324A] bg-[#080C12] px-3 text-sm text-[#E6EDF7] focus:border-[#06B6D4] focus:outline-none"
                >
                  {ECOSYSTEMS.map((eco) => (
                    <option key={eco} value={eco}>
                      {eco}
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                disabled={osvLoading || !pkgName.trim()}
                className="h-10 bg-[#06B6D4] px-5 text-sm font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {osvLoading ? 'Querying OSV.dev...' : 'Query Live OSV'}
              </button>
            </form>

            <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
              <span className="text-[#64748B]">Quick live queries:</span>
              {QUICK_PACKAGES.map((p) => (
                <button
                  key={`${p.ecosystem}:${p.name}`}
                  type="button"
                  onClick={() => {
                    setPkgName(p.name);
                    setEcosystem(p.ecosystem);
                    void runOsvQuery(p.name, p.ecosystem);
                  }}
                  className="border border-[#1C2638] bg-[#0B1018] px-2.5 py-1 font-mono text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
                >
                  {p.name} ({p.ecosystem})
                </button>
              ))}
            </div>

            {osvError && (
              <div className="border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
                {osvError}
              </div>
            )}

            {osvResult && (
              <div className="border border-[#1C2638] bg-[#0B1018]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1C2638] bg-[#080C12] px-4 py-3 text-xs text-[#94A3B8] tabular-nums">
                  <span className="font-mono text-[#E6EDF7]">
                    {osvResult.ecosystem}:{osvResult.packageName}
                  </span>
                  <span>
                    {osvResult.vulnerabilities.length} live advisories returned ·{' '}
                    {new Date(osvResult.queriedAt).toLocaleTimeString()}
                  </span>
                </div>

                {osvResult.vulnerabilities.length === 0 ? (
                  <div className="p-8 text-center text-sm text-[#10B981]">
                    No known vulnerabilities reported in OSV.dev for {osvResult.ecosystem}:
                    {osvResult.packageName}.
                  </div>
                ) : (
                  <div className="divide-y divide-[#151F30]">
                    {osvResult.vulnerabilities.map((v) => (
                      <div
                        key={v.id}
                        className="flex flex-col gap-3 p-4 sm:flex-row sm:items-start sm:justify-between"
                      >
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <span className="font-mono font-semibold text-[#22D3EE]">{v.id}</span>
                            <span aria-hidden="true" className="text-[#475569]">
                              ·
                            </span>
                            <span
                              className={`font-mono font-semibold ${
                                v.severityLabel === 'Critical'
                                  ? 'text-[#F43F5E]'
                                  : v.severityLabel === 'High'
                                    ? 'text-[#F59E0B]'
                                    : 'text-[#94A3B8]'
                              }`}
                            >
                              {v.severityLabel}
                            </span>
                            {v.aliases.length > 0 && (
                              <>
                                <span aria-hidden="true" className="text-[#475569]">
                                  ·
                                </span>
                                <span className="font-mono text-[#94A3B8]">
                                  {v.aliases.join(', ')}
                                </span>
                              </>
                            )}
                          </div>
                          <p className="text-sm font-medium text-[#E6EDF7]">{v.summary}</p>
                          {v.published && (
                            <div className="font-mono text-[11px] text-[#64748B] tabular-nums">
                              Published {v.published.slice(0, 10)}
                              {v.affectedVersions.length > 0
                                ? ` · Sample affected: ${v.affectedVersions.slice(0, 4).join(', ')}`
                                : ''}
                            </div>
                          )}
                        </div>

                        <div className="flex items-center gap-2 shrink-0">
                          {v.referenceUrl && (
                            <a
                              href={v.referenceUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 border border-[#24324A] bg-[#111824] px-3 py-1.5 text-xs text-[#CBD5E1] hover:border-[#475569] hover:text-[#E6EDF7]"
                            >
                              Advisory
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                          <button
                            type="button"
                            onClick={() =>
                              onAnalyzeOsv(osvResult.packageName, osvResult.ecosystem, v)
                            }
                            className="inline-flex items-center gap-1.5 border border-[#24324A] bg-[#111824] px-3 py-1.5 text-xs font-medium text-[#22D3EE] hover:border-[#06B6D4]"
                          >
                            <Sparkles className="h-3.5 w-3.5" />
                            AI Fix
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
