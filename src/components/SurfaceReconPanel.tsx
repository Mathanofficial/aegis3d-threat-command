import { useMemo, useState } from 'react';
import {
  Download,
  ExternalLink,
  Globe,
  Network,
  Printer,
  Search,
  Sparkles,
} from 'lucide-react';
import type { TargetReconReport } from '../types/security';

interface SurfaceReconPanelProps {
  report: TargetReconReport | null;
  history: TargetReconReport[];
  scanning: boolean;
  scanError: string | null;
  onScanDomain: (domain: string) => void;
  onSelectHistory: (report: TargetReconReport) => void;
  onOpenTopology: () => void;
  onFocusGeoOnGlobe: (lat: number, lon: number) => void;
  onGenerateAI: (report: TargetReconReport) => void;
}

type ReconTab = 'checks' | 'ports-rdap' | 'tls-http' | 'dns' | 'subdomains';

const QUICK_TARGETS = ['github.com', 'cloudflare.com', 'nasa.gov', 'mozilla.org'];

export function SurfaceReconPanel({
  report,
  history,
  scanning,
  scanError,
  onScanDomain,
  onSelectHistory,
  onOpenTopology,
  onFocusGeoOnGlobe,
  onGenerateAI,
}: SurfaceReconPanelProps) {
  const [domainInput, setDomainInput] = useState(report?.domain ?? '');
  const [activeTab, setActiveTab] = useState<ReconTab>('checks');
  const [subFilter, setSubFilter] = useState('');

  const filteredSubdomains = useMemo(() => {
    if (!report) return [];
    const q = subFilter.trim().toLowerCase();
    if (!q) return report.subdomains.items;
    return report.subdomains.items.filter((s) => s.toLowerCase().includes(q));
  }, [report, subFilter]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (domainInput.trim()) {
      onScanDomain(domainInput.trim());
    }
  };

  const handleExportJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis3d-recon-${report.domain}-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const ports = report?.ports ?? [];
  const openPortCount = ports.filter((p) => p.state === 'open').length;

  return (
    <div className="h-full w-full overflow-y-auto bg-[#05070B]/96 px-6 py-6 md:px-10">
      <div className="mx-auto max-w-6xl space-y-6 pb-20">
        {/* Top Scan Form Row */}
        <div className="no-print flex flex-col gap-4 border-b border-[#1C2638] pb-6 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#E6EDF7]">
              Live Attack Surface Reconnaissance
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              11-point real-time DNS, TLS handshake, HTTP headers, edge TCP ports, RDAP domain lock, GeoIP, and Certificate Transparency audit.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="flex w-full max-w-xl items-center gap-2">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]" />
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="Enter any public domain (e.g. github.com)"
                className="h-10 w-full border border-[#24324A] bg-[#0B1018] pl-9 pr-3 font-mono text-sm text-[#E6EDF7] placeholder-[#64748B] focus:border-[#06B6D4] focus:outline-none"
                disabled={scanning}
              />
            </div>
            <button
              type="submit"
              disabled={scanning || !domainInput.trim()}
              className="h-10 shrink-0 whitespace-nowrap bg-[#06B6D4] px-5 text-sm font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {scanning ? 'Scanning...' : 'Run Live Scan'}
            </button>
          </form>
        </div>

        {/* Quick Live Targets & Cached History */}
        <div className="no-print flex flex-wrap items-center justify-between gap-4 text-xs text-[#94A3B8]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[#64748B]">Quick live targets:</span>
            {QUICK_TARGETS.map((target) => (
              <button
                key={target}
                type="button"
                disabled={scanning}
                onClick={() => {
                  setDomainInput(target);
                  onScanDomain(target);
                }}
                className="border border-[#1C2638] bg-[#0B1018] px-2.5 py-1 font-mono text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
              >
                {target}
              </button>
            ))}
          </div>

          {history.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[#64748B]">Recent scans:</span>
              {history.slice(0, 5).map((item) => (
                <button
                  key={item.domain}
                  type="button"
                  onClick={() => {
                    setDomainInput(item.domain);
                    onSelectHistory(item);
                  }}
                  className={`px-2 py-1 font-mono transition-colors whitespace-nowrap shrink-0 ${
                    report?.domain === item.domain
                      ? 'border border-[#06B6D4] bg-[#06B6D4]/15 text-[#22D3EE]'
                      : 'border border-[#1C2638] bg-[#0B1018] text-[#94A3B8] hover:text-[#E6EDF7]'
                  }`}
                >
                  {item.domain} ({item.grade})
                </button>
              ))}
            </div>
          )}
        </div>

        {scanError && (
          <div className="border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
            {scanError}
          </div>
        )}

        {/* Scanning Loading State */}
        {scanning && (
          <div className="border border-[#1C2638] bg-[#0B1018] p-8">
            <p className="font-mono text-sm text-[#22D3EE]">
              Executing live parallel probes (DNS · TLS Handshake · HTTP/HTTPS Redirect · TCP Ports · RDAP Registry · CT Subdomains · GeoIP)...
            </p>
            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-4">
              <div className="h-16 animate-pulse bg-[#111824]" />
              <div className="h-16 animate-pulse bg-[#111824]" />
              <div className="h-16 animate-pulse bg-[#111824]" />
              <div className="h-16 animate-pulse bg-[#111824]" />
            </div>
          </div>
        )}

        {/* Empty State */}
        {!scanning && !report && (
          <div className="border border-[#1C2638] bg-[#0B1018] p-10 text-center">
            <h2 className="text-lg font-semibold text-[#E6EDF7]">No Active Reconnaissance Target</h2>
            <p className="mx-auto mt-2 max-w-xl text-sm text-[#94A3B8]">
              Enter any public domain above to run real-time DNS, TLS certificate, HTTP header,
              TCP service port, RDAP registrar lock, and Certificate Transparency subdomain discovery.
            </p>
            <button
              type="button"
              onClick={() => {
                setDomainInput('github.com');
                onScanDomain('github.com');
              }}
              className="mt-5 bg-[#06B6D4] px-5 py-2.5 text-sm font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE]"
            >
              Scan github.com Live
            </button>
          </div>
        )}

        {/* Populated Real-Time Report */}
        {!scanning && report && (
          <>
            {/* Executive Summary Strip */}
            <div className="border border-[#1C2638] bg-[#0B1018] p-6">
              <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-3">
                    <h2 className="font-mono text-2xl font-semibold text-[#E6EDF7]">
                      {report.domain}
                    </h2>
                    <span
                      className={`font-display text-xl font-bold tabular-nums ${
                        report.score >= 82
                          ? 'text-[#10B981]'
                          : report.score >= 56
                            ? 'text-[#F59E0B]'
                            : 'text-[#F43F5E]'
                      }`}
                    >
                      Grade {report.grade} ({report.score}/100)
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8] tabular-nums">
                    <span>Scanned {new Date(report.scannedAt).toLocaleTimeString()}</span>
                    <span aria-hidden="true">·</span>
                    <span>Probe time {report.durationMs} ms</span>
                    <span aria-hidden="true">·</span>
                    <span>HTTP {report.http.statusCode ?? 'N/A'}</span>
                    <span aria-hidden="true">·</span>
                    <span>TLS {report.tls.protocol ?? 'Unavailable'}</span>
                    {report.rdap?.available && report.rdap.ageYears !== null && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>Domain Age {report.rdap.ageYears} yrs</span>
                      </>
                    )}
                  </div>
                </div>

                <div className="no-print flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={onOpenTopology}
                    className="flex items-center gap-2 border border-[#24324A] bg-[#111824] px-3.5 py-2 text-xs font-medium text-[#E6EDF7] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
                  >
                    <Network className="h-3.5 w-3.5" />
                    3D Topology
                  </button>
                  <button
                    type="button"
                    onClick={() => onGenerateAI(report)}
                    className="flex items-center gap-2 bg-[#06B6D4] px-4 py-2 text-xs font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE] whitespace-nowrap shrink-0"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    AI Playbook
                  </button>
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="flex items-center gap-2 border border-[#24324A] bg-[#111824] px-3.5 py-2 text-xs font-medium text-[#CBD5E1] transition-colors hover:border-[#475569] hover:text-[#E6EDF7] whitespace-nowrap shrink-0"
                  >
                    <Printer className="h-3.5 w-3.5" />
                    Print PDF
                  </button>
                  <button
                    type="button"
                    onClick={handleExportJson}
                    className="flex items-center gap-2 border border-[#24324A] bg-[#111824] px-3.5 py-2 text-xs font-medium text-[#CBD5E1] transition-colors hover:border-[#475569] hover:text-[#E6EDF7] whitespace-nowrap shrink-0"
                  >
                    <Download className="h-3.5 w-3.5" />
                    JSON
                  </button>
                </div>
              </div>

              {/* 4-Column Evidence Metrics Row */}
              <div className="mt-6 grid grid-cols-2 gap-4 border-t border-[#1C2638] pt-5 md:grid-cols-4">
                <div>
                  <div className="text-xs text-[#64748B]">Audit Controls Passed</div>
                  <div className="mt-1 font-mono text-xl font-semibold text-[#E6EDF7] tabular-nums">
                    {report.checks.filter((c) => c.status === 'pass').length} / {report.checks.length}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-[#64748B]">Certificate Validity</div>
                  <div className="mt-1 font-mono text-xl font-semibold text-[#E6EDF7] tabular-nums">
                    {report.tls.daysRemaining !== null ? `${report.tls.daysRemaining} days` : 'Unverified'}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-[#64748B]">CT Subdomains Found</div>
                  <div className="mt-1 font-mono text-xl font-semibold text-[#22D3EE] tabular-nums">
                    {report.subdomains.totalDiscovered}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-[#64748B]">Open Probed Ports</div>
                  <div className="mt-1 font-mono text-xl font-semibold text-[#E6EDF7] tabular-nums">
                    {openPortCount} / {ports.length || 6}
                  </div>
                </div>
              </div>
            </div>

            {/* Section Filter Tabs */}
            <div className="no-print flex flex-wrap items-center gap-1 border-b border-[#1C2638]">
              {(
                [
                  { id: 'checks', label: `Audit Breakdown (${report.checks.length})` },
                  { id: 'ports-rdap', label: `Ports & RDAP (${openPortCount} open)` },
                  { id: 'tls-http', label: 'TLS & HTTP Headers' },
                  { id: 'dns', label: `DNS & GeoIP (${report.dns.a.length + report.dns.mx.length})` },
                  { id: 'subdomains', label: `CT Subdomains (${report.subdomains.totalDiscovered})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`px-4 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                    activeTab === tab.id
                      ? 'border-b-2 border-[#06B6D4] text-[#22D3EE]'
                      : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {/* Tab 1: Itemized Checks Table */}
            {activeTab === 'checks' && (
              <div className="overflow-x-auto border border-[#1C2638] bg-[#0B1018]">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-[#1C2638] bg-[#080C12] text-xs text-[#94A3B8]">
                    <tr>
                      <th className="px-4 py-3 font-medium">Control</th>
                      <th className="px-4 py-3 font-medium">Status</th>
                      <th className="px-4 py-3 font-medium">Observed Live Evidence</th>
                      <th className="px-4 py-3 text-right font-medium">Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#151F30]">
                    {report.checks.map((chk) => (
                      <tr key={chk.id} className="hover:bg-[#111824]/60">
                        <td className="px-4 py-3.5 align-top">
                          <div className="font-medium text-[#E6EDF7]">{chk.label}</div>
                          <div className="mt-0.5 text-xs text-[#64748B]">{chk.category}</div>
                        </td>
                        <td className="px-4 py-3.5 align-top whitespace-nowrap">
                          <span
                            className={`font-mono text-xs font-semibold ${
                              chk.status === 'pass'
                                ? 'text-[#10B981]'
                                : chk.status === 'warn'
                                  ? 'text-[#F59E0B]'
                                  : 'text-[#F43F5E]'
                            }`}
                          >
                            {chk.status === 'pass'
                              ? 'PASS'
                              : chk.status === 'warn'
                                ? 'WARNING'
                                : 'FAILED'}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 align-top">
                          <div className="font-mono text-xs text-[#CBD5E1]">{chk.value}</div>
                          <div className="mt-1 text-xs text-[#94A3B8]">{chk.detail}</div>
                        </td>
                        <td className="px-4 py-3.5 align-top text-right font-mono text-xs text-[#CBD5E1] tabular-nums whitespace-nowrap">
                          {chk.earned} / {chk.weight}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Tab 2: Live TCP Edge Ports & RDAP Registration Intelligence */}
            {activeTab === 'ports-rdap' && (
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                  <h3 className="text-base font-semibold text-[#E6EDF7]">
                    Live TCP Edge Service Probes
                  </h3>
                  <p className="mt-0.5 text-xs text-[#94A3B8]">
                    Direct handshake latency against verified public edge IP ({report.dns.a[0] ?? 'N/A'}).
                  </p>
                  <div className="mt-4 overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-[#1C2638] text-[#64748B]">
                        <tr>
                          <th className="py-2 font-medium">Port</th>
                          <th className="py-2 font-medium">Service</th>
                          <th className="py-2 font-medium">State</th>
                          <th className="py-2 text-right font-medium">Latency</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#151F30] font-mono tabular-nums">
                        {ports.length === 0 ? (
                          <tr>
                            <td colSpan={4} className="py-4 text-[#94A3B8]">
                              Run a fresh scan to capture live TCP port probes.
                            </td>
                          </tr>
                        ) : (
                          ports.map((p) => (
                            <tr key={p.port}>
                              <td className="py-2.5 text-[#E6EDF7]">{p.port}</td>
                              <td className="py-2.5 text-[#CBD5E1]">{p.service}</td>
                              <td className="py-2.5">
                                <span
                                  className={
                                    p.state === 'open'
                                      ? p.port === 22
                                        ? 'font-semibold text-[#F43F5E]'
                                        : 'font-semibold text-[#22D3EE]'
                                      : 'text-[#64748B]'
                                  }
                                >
                                  {p.state.toUpperCase()}
                                </span>
                              </td>
                              <td className="py-2.5 text-right text-[#94A3B8]">{p.latencyMs} ms</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                  <h3 className="text-base font-semibold text-[#E6EDF7]">
                    Live RDAP Domain Registry Intelligence
                  </h3>
                  <p className="mt-0.5 text-xs text-[#94A3B8]">
                    Official Registration Data Access Protocol (modern WHOIS) status &amp; hijack lock audit.
                  </p>
                  {!report.rdap || !report.rdap.available ? (
                    <p className="mt-4 text-xs text-[#94A3B8]">
                      {report.rdap?.error ?? 'Run a fresh scan to query live RDAP registry standing.'}
                    </p>
                  ) : (
                    <dl className="mt-4 divide-y divide-[#151F30] text-xs">
                      {[
                        ['Registrar', report.rdap.registrar ?? 'Undisclosed'],
                        [
                          'Transfer Lock',
                          report.rdap.transferLocked
                            ? 'Protected (transferProhibited)'
                            : 'Not locked / Unverified',
                        ],
                        [
                          'Domain Age',
                          report.rdap.ageYears !== null ? `${report.rdap.ageYears} years` : 'Unknown',
                        ],
                        [
                          'Registered On',
                          report.rdap.createdAt ? report.rdap.createdAt.slice(0, 10) : 'Unknown',
                        ],
                        [
                          'Registry Expiry',
                          report.rdap.expiresAt ? report.rdap.expiresAt.slice(0, 10) : 'Unknown',
                        ],
                        [
                          'EPP Status Flags',
                          report.rdap.statuses.length > 0 ? report.rdap.statuses.join(' · ') : 'None',
                        ],
                      ].map(([k, v]) => (
                        <div key={k} className="py-2.5">
                          <dt className="text-[#64748B]">{k}</dt>
                          <dd className="mt-0.5 break-words font-mono text-[#CBD5E1]">{v}</dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </div>
              </div>
            )}

            {/* Tab 3: TLS & HTTP Headers */}
            {activeTab === 'tls-http' && (
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                  <h3 className="text-base font-semibold text-[#E6EDF7]">X.509 TLS Certificate</h3>
                  <dl className="mt-4 divide-y divide-[#151F30] text-sm">
                    {[
                      ['Subject CN', report.tls.subject ?? 'N/A'],
                      ['Issuer', report.tls.issuer ?? 'N/A'],
                      ['Protocol & Cipher', `${report.tls.protocol ?? 'N/A'} · ${report.tls.cipher ?? 'N/A'}`],
                      ['Valid From', report.tls.validFrom ?? 'N/A'],
                      ['Valid Until', report.tls.validTo ?? 'N/A'],
                      ['Serial Number', report.tls.serialNumber ?? 'N/A'],
                      ['SHA-256 Fingerprint', report.tls.fingerprint256 ?? 'N/A'],
                    ].map(([k, v]) => (
                      <div key={k} className="py-2.5">
                        <dt className="text-xs text-[#64748B]">{k}</dt>
                        <dd className="mt-0.5 break-all font-mono text-xs text-[#CBD5E1]">{v}</dd>
                      </div>
                    ))}
                  </dl>
                </div>

                <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                  <h3 className="text-base font-semibold text-[#E6EDF7]">Live HTTP Security Headers</h3>
                  <dl className="mt-4 divide-y divide-[#151F30] text-sm">
                    {[
                      ['Final URL', report.http.finalUrl ?? 'Unreachable'],
                      [
                        'HTTP → HTTPS Redirect',
                        report.http.httpRedirectsToHttps === true
                          ? 'Enforced (301/308 to HTTPS)'
                          : report.http.httpRedirectsToHttps === false
                            ? 'Not enforced'
                            : 'Port 80 closed or unreachable',
                      ],
                      ['Server Banner', report.http.serverBanner ?? 'Not disclosed'],
                      ['X-Powered-By', report.http.poweredBy ?? 'Not disclosed'],
                      ['Strict-Transport-Security', report.http.headers.strictTransportSecurity ?? 'Missing'],
                      ['Content-Security-Policy', report.http.headers.contentSecurityPolicy ?? 'Missing'],
                      ['X-Frame-Options', report.http.headers.xFrameOptions ?? 'Missing'],
                      ['X-Content-Type-Options', report.http.headers.xContentTypeOptions ?? 'Missing'],
                      ['Referrer-Policy', report.http.headers.referrerPolicy ?? 'Missing'],
                      ['Permissions-Policy', report.http.headers.permissionsPolicy ?? 'Missing'],
                      ['Cross-Origin-Opener-Policy', report.http.headers.crossOriginOpenerPolicy ?? 'Missing'],
                    ].map(([k, v]) => (
                      <div key={k} className="py-2.5">
                        <dt className="text-xs text-[#64748B]">{k}</dt>
                        <dd
                          className={`mt-0.5 break-all font-mono text-xs ${
                            v === 'Missing' || v === 'Not enforced' ? 'text-[#F43F5E]' : 'text-[#CBD5E1]'
                          }`}
                        >
                          {v}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              </div>
            )}

            {/* Tab 4: DNS & GeoIP */}
            {activeTab === 'dns' && (
              <div className="space-y-6">
                {report.geoLocations.length > 0 && (
                  <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                    <h3 className="text-base font-semibold text-[#E6EDF7]">
                      Resolved Edge Server Locations (Live GeoIP)
                    </h3>
                    <div className="mt-4 divide-y divide-[#151F30]">
                      {report.geoLocations.map((geo) => (
                        <div
                          key={geo.ip}
                          className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
                        >
                          <div>
                            <div className="font-mono text-sm font-medium text-[#22D3EE]">
                              {geo.ip}
                            </div>
                            <div className="mt-0.5 text-xs text-[#94A3B8] tabular-nums">
                              {geo.city}, {geo.country} ({geo.countryCode}) · {geo.asn} · {geo.isp} ·{' '}
                              {geo.lat.toFixed(2)}, {geo.lon.toFixed(2)}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => onFocusGeoOnGlobe(geo.lat, geo.lon)}
                            className="no-print flex items-center gap-1.5 border border-[#24324A] bg-[#111824] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
                          >
                            <Globe className="h-3.5 w-3.5" />
                            Locate on 3D Globe
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                  <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                    <h3 className="text-base font-semibold text-[#E6EDF7]">DNS Resolution Records</h3>
                    <div className="mt-4 space-y-4 text-xs">
                      <div>
                        <div className="text-[#64748B]">IPv4 (A)</div>
                        <div className="mt-1 font-mono text-[#CBD5E1]">
                          {report.dns.a.length > 0 ? report.dns.a.join(', ') : 'None'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">IPv6 (AAAA)</div>
                        <div className="mt-1 break-all font-mono text-[#CBD5E1]">
                          {report.dns.aaaa.length > 0 ? report.dns.aaaa.join(', ') : 'None'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">Mail Exchange (MX)</div>
                        <div className="mt-1 space-y-1 font-mono text-[#CBD5E1]">
                          {report.dns.mx.length > 0
                            ? report.dns.mx.map((m) => (
                                <div key={`${m.priority}-${m.exchange}`}>
                                  [{m.priority}] {m.exchange}
                                </div>
                              ))
                            : 'None'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">Name Servers (NS)</div>
                        <div className="mt-1 space-y-1 font-mono text-[#CBD5E1]">
                          {report.dns.ns.length > 0
                            ? report.dns.ns.map((ns) => <div key={ns}>{ns}</div>)
                            : 'None'}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                    <h3 className="text-base font-semibold text-[#E6EDF7]">
                      Email &amp; CA Trust Policies
                    </h3>
                    <div className="mt-4 space-y-4 text-xs">
                      <div>
                        <div className="text-[#64748B]">SPF Policy</div>
                        <div
                          className={`mt-1 break-all font-mono ${
                            report.dns.spf ? 'text-[#10B981]' : 'text-[#F43F5E]'
                          }`}
                        >
                          {report.dns.spf ?? 'No v=spf1 record detected'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">DMARC Policy (_dmarc)</div>
                        <div
                          className={`mt-1 break-all font-mono ${
                            report.dns.dmarc ? 'text-[#10B981]' : 'text-[#F43F5E]'
                          }`}
                        >
                          {report.dns.dmarc ?? 'No v=DMARC1 record detected'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">CAA Records</div>
                        <div className="mt-1 space-y-1 font-mono text-[#CBD5E1]">
                          {report.dns.caa.length > 0
                            ? report.dns.caa.map((c) => <div key={c}>{c}</div>)
                            : 'Unrestricted (no CAA record)'}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Tab 5: Live Certificate Transparency Subdomains */}
            {activeTab === 'subdomains' && (
              <div className="border border-[#1C2638] bg-[#0B1018] p-5">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <h3 className="text-base font-semibold text-[#E6EDF7]">
                      Certificate Transparency Subdomains
                    </h3>
                    <p className="mt-0.5 text-xs text-[#94A3B8]">
                      Source: {report.subdomains.source} · {report.subdomains.totalDiscovered} discovered
                      {report.subdomains.note ? ` · ${report.subdomains.note}` : ''}
                    </p>
                  </div>
                  <input
                    type="text"
                    value={subFilter}
                    onChange={(e) => setSubFilter(e.target.value)}
                    placeholder="Filter subdomains..."
                    className="no-print h-9 w-full border border-[#24324A] bg-[#080C12] px-3 font-mono text-xs text-[#E6EDF7] placeholder-[#64748B] focus:border-[#06B6D4] focus:outline-none sm:w-64"
                  />
                </div>

                {filteredSubdomains.length === 0 ? (
                  <p className="mt-6 text-sm text-[#94A3B8]">
                    No subdomains matched the current filter.
                  </p>
                ) : (
                  <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {filteredSubdomains.map((sub) => (
                      <div
                        key={sub}
                        className="flex items-center justify-between gap-2 border border-[#151F30] bg-[#080C12] px-3 py-2"
                      >
                        <span className="truncate font-mono text-xs text-[#CBD5E1]" title={sub}>
                          {sub}
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            setDomainInput(sub);
                            onScanDomain(sub);
                          }}
                          className="no-print flex items-center gap-1 text-[11px] font-medium text-[#22D3EE] hover:underline whitespace-nowrap shrink-0"
                        >
                          Scan
                          <ExternalLink className="h-3 w-3" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
