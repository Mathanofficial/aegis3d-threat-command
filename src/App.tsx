import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Globe,
  Network,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import { AIPlaybookPanel } from './components/AIPlaybookPanel';
import { CyberViewport3D } from './components/CyberViewport3D';
import { SurfaceReconPanel } from './components/SurfaceReconPanel';
import { ZeroDayPanel } from './components/ZeroDayPanel';
import type {
  AIPlaybookResponse,
  ActiveNavView,
  CisaKevItem,
  GitHubSupplyChainResponse,
  LiveThreatFeedResponse,
  OsvVulnerability,
  Selected3DEntity,
  TargetReconReport,
  ViewportMode,
} from './types/security';

const HISTORY_KEY = 'aegis3d_recon_history_v1';

function loadCachedHistory(): TargetReconReport[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as TargetReconReport[]).slice(0, 8) : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [activeView, setActiveView] = useState<ActiveNavView>('globe');
  const [viewportMode, setViewportMode] = useState<ViewportMode>('globe');
  const [dockCollapsed, setDockCollapsed] = useState(false);
  const [autoRotate, setAutoRotate] = useState(true);
  const [resetCounter, setResetCounter] = useState(0);
  const [focusCoord, setFocusCoord] = useState<{ lat: number; lon: number; seq: number } | null>(
    null,
  );

  // Live Threat Intelligence Feed State
  const [threatFeed, setThreatFeed] = useState<LiveThreatFeedResponse | null>(null);
  const [feedLoading, setFeedLoading] = useState(true);
  const [feedError, setFeedError] = useState<string | null>(null);

  // Live Target Recon State
  const [reconHistory, setReconHistory] = useState<TargetReconReport[]>(() => loadCachedHistory());
  const [activeRecon, setActiveRecon] = useState<TargetReconReport | null>(
    () => loadCachedHistory()[0] ?? null,
  );
  const [dockDomainInput, setDockDomainInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  // 3D Selected Entity Inspector State
  const [selectedEntity, setSelectedEntity] = useState<Selected3DEntity | null>(null);

  // AI Remediation Playbook State
  const [playbook, setPlaybook] = useState<AIPlaybookResponse | null>(null);
  const [playbookLoading, setPlaybookLoading] = useState(false);
  const [playbookError, setPlaybookError] = useState<string | null>(null);

  const dockInputRef = useRef<HTMLInputElement | null>(null);

  const fetchLiveFeeds = useCallback(async (force = false) => {
    setFeedLoading(true);
    setFeedError(null);
    try {
      const res = await fetch(`/api/threats/live${force ? '?force=true' : ''}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to fetch live threat intelligence.');
      }
      setThreatFeed(data as LiveThreatFeedResponse);
    } catch (err) {
      setFeedError(err instanceof Error ? err.message : 'Unable to reach live threat feeds.');
    } finally {
      setFeedLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchLiveFeeds(false);
  }, [fetchLiveFeeds]);

  // Keyboard shortcut: 'H' toggles HUD dock when not typing in an input
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (e.key === 'h' || e.key === 'H') {
        setDockCollapsed((prev) => !prev);
      } else if (e.key === 'Escape') {
        setSelectedEntity(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const runDomainScan = useCallback(async (rawDomain: string, switchToTopology = false) => {
    const clean = rawDomain.trim();
    if (!clean) return;
    setScanning(true);
    setScanError(null);

    try {
      const res = await fetch('/api/recon', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: clean }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Reconnaissance scan failed.');
      }
      const report = data as TargetReconReport;
      setActiveRecon(report);
      setDockDomainInput(report.domain);
      setReconHistory((prev) => {
        const next = [report, ...prev.filter((r) => r.domain !== report.domain)].slice(0, 8);
        try {
          window.localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
        } catch {
          // Ignore storage quota errors
        }
        return next;
      });

      if (switchToTopology) {
        setActiveView('globe');
        setViewportMode('topology');
      }
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to scan target domain.');
    } finally {
      setScanning(false);
    }
  }, []);

  const requestAIPlaybook = useCallback(
    async (
      payload:
        | { mode: 'recon'; recon: TargetReconReport }
        | { mode: 'kev'; kev: CisaKevItem }
        | { mode: 'osv'; osv: { packageName: string; ecosystem: string; vuln: OsvVulnerability } }
        | { mode: 'supplychain'; supplychain: GitHubSupplyChainResponse },
    ) => {
      setActiveView('playbook');
      setPlaybookLoading(true);
      setPlaybookError(null);
      try {
        const res = await fetch('/api/ai/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || 'AI remediation generation failed.');
        }
        setPlaybook(data as AIPlaybookResponse);
      } catch (err) {
        setPlaybookError(err instanceof Error ? err.message : 'AI request failed.');
      } finally {
        setPlaybookLoading(false);
      }
    },
    [],
  );

  const handleDockScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (dockDomainInput.trim()) {
      void runDomainScan(dockDomainInput.trim(), viewportMode === 'topology');
    }
  };

  const handleTopScanCta = () => {
    if (activeView === 'globe') {
      setDockCollapsed(false);
      window.setTimeout(() => dockInputRef.current?.focus(), 60);
    } else {
      setActiveView('recon');
    }
  };

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-[#05070B] text-[#E6EDF7]">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="z-40 flex h-14 shrink-0 items-center justify-between gap-8 border-b border-[#1C2638] bg-[#070A10] px-6">
        {/* Zone 1: Single-line Brand Wordmark */}
        <button
          type="button"
          onClick={() => setActiveView('globe')}
          className="font-display text-lg font-bold tracking-wide text-[#E6EDF7] whitespace-nowrap shrink-0 focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#06B6D4]"
        >
          Aegis3D
        </button>

        {/* Zone 2: 4 Concise Single-Line Text Navigation Links */}
        <nav className="flex items-center gap-6 overflow-x-auto text-sm font-medium">
          {(
            [
              { id: 'globe', label: 'Threat Globe' },
              { id: 'recon', label: 'Surface Recon' },
              { id: 'zeroday', label: 'Zero-Day Feed' },
              { id: 'playbook', label: 'AI Playbook' },
            ] as const
          ).map((navItem) => (
            <button
              key={navItem.id}
              type="button"
              onClick={() => setActiveView(navItem.id)}
              className={`relative py-4 transition-colors whitespace-nowrap shrink-0 ${
                activeView === navItem.id
                  ? 'text-[#22D3EE] after:absolute after:bottom-0 after:left-0 after:right-0 after:h-0.5 after:bg-[#06B6D4]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              {navItem.label}
            </button>
          ))}
        </nav>

        {/* Zone 3: 1 Primary Action Button */}
        <div className="shrink-0">
          <button
            type="button"
            onClick={handleTopScanCta}
            className="bg-[#06B6D4] px-4 py-2 text-xs font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE] whitespace-nowrap shrink-0"
          >
            Scan Target
          </button>
        </div>
      </header>

      {/* Main Workspace Stage (3D WebGL stays mounted at 100% beneath overlays) */}
      <main className="relative flex-1 overflow-hidden">
        <CyberViewport3D
          beacons={threatFeed?.beacons ?? []}
          reconReport={activeRecon}
          viewportMode={viewportMode}
          autoRotate={autoRotate}
          resetCounter={resetCounter}
          focusCoord={focusCoord}
          onSelectEntity={setSelectedEntity}
        />

        {/* 3D Viewport Minimal HUD Overlays (only visible in primary 3D view) */}
        {activeView === 'globe' && (
          <>
            {/* Discreet Top-Left Live Telemetry Summary (unboxed typography, zero occlusion) */}
            <div className="pointer-events-none absolute left-6 top-5 z-20 max-w-xl">
              <h1 className="text-xl font-semibold tracking-tight text-[#E6EDF7]">
                {viewportMode === 'globe'
                  ? 'Global Threat Intelligence'
                  : activeRecon
                    ? `${activeRecon.domain} Attack Surface`
                    : '3D Attack Surface Topology'}
              </h1>
              <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs text-[#94A3B8] tabular-nums">
                {feedLoading && !threatFeed ? (
                  <span>Syncing live CISA KEV &amp; malware C2 feeds...</span>
                ) : (
                  <>
                    <span className="text-[#F43F5E]">
                      {threatFeed?.beacons.length ?? 0} Live C2 Beacons
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{threatFeed?.kevTotalCount ?? 0} CISA KEV Exploits</span>
                    {activeRecon && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-[#22D3EE]">
                          Target {activeRecon.domain} (Grade {activeRecon.grade})
                        </span>
                      </>
                    )}
                  </>
                )}
              </div>
              {scanError && (
                <div className="pointer-events-auto mt-2 inline-block border border-[#EF4444]/40 bg-[#0B1018]/95 px-3 py-1.5 text-xs text-[#FCA5A5]">
                  {scanError}
                </div>
              )}
            </div>

            {/* Empty Topology Prompt (when switching to Topology before scanning a target) */}
            {viewportMode === 'topology' && !activeRecon && !scanning && (
              <div className="pointer-events-auto absolute left-1/2 top-1/2 z-20 w-[min(420px,90vw)] -translate-x-1/2 -translate-y-1/2 border border-[#1C2638] bg-[#0B1018]/95 p-6 text-center">
                <h2 className="text-base font-semibold text-[#E6EDF7]">
                  Scan a Live Domain to Populate 3D Topology
                </h2>
                <p className="mt-1.5 text-xs text-[#94A3B8]">
                  Enter any public domain in the command dock below to map its real TLS controls,
                  DNS servers, and Certificate Transparency subdomains into 3D orbital rings.
                </p>
                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  {['github.com', 'cloudflare.com', 'nasa.gov'].map((domain) => (
                    <button
                      key={domain}
                      type="button"
                      onClick={() => void runDomainScan(domain, true)}
                      className="border border-[#24324A] bg-[#111824] px-3 py-1.5 font-mono text-xs text-[#22D3EE] transition-colors hover:border-[#06B6D4]"
                    >
                      Scan {domain}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Contextual Selected 3D Node Inspector (only shown when user clicks a 3D beacon) */}
            {selectedEntity && (
              <aside className="absolute right-6 top-5 z-20 w-[min(340px,90vw)] border border-[#24324A] bg-[#0B1018]/95 p-4 shadow-xl">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div
                      className={`font-mono text-[11px] font-semibold ${
                        selectedEntity.severity === 'critical'
                          ? 'text-[#F43F5E]'
                          : selectedEntity.severity === 'warn'
                            ? 'text-[#F59E0B]'
                            : selectedEntity.severity === 'nominal'
                              ? 'text-[#10B981]'
                              : 'text-[#22D3EE]'
                      }`}
                    >
                      {selectedEntity.kind === 'threat'
                        ? 'LIVE THREAT BEACON'
                        : selectedEntity.kind === 'target-geo'
                          ? 'TARGET EDGE SERVER'
                          : 'TOPOLOGY NODE'}
                    </div>
                    <h2 className="mt-0.5 truncate font-mono text-sm font-semibold text-[#E6EDF7]">
                      {selectedEntity.title}
                    </h2>
                    <p className="mt-0.5 text-xs text-[#94A3B8]">{selectedEntity.subtitle}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedEntity(null)}
                    aria-label="Close inspector"
                    className="p-1 text-[#64748B] transition-colors hover:text-[#E6EDF7]"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <dl className="mt-3 divide-y divide-[#151F30] border-t border-[#151F30] text-xs">
                  {selectedEntity.metrics.map((m) => (
                    <div key={m.label} className="flex justify-between gap-3 py-2">
                      <dt className="text-[#64748B] shrink-0">{m.label}</dt>
                      <dd className="break-all text-right font-mono text-[#CBD5E1] tabular-nums">
                        {m.value}
                      </dd>
                    </div>
                  ))}
                </dl>

                {selectedEntity.kind === 'target-geo' && activeRecon && (
                  <div className="mt-3 flex gap-2 border-t border-[#151F30] pt-3">
                    <button
                      type="button"
                      onClick={() => setActiveView('recon')}
                      className="flex-1 border border-[#24324A] bg-[#111824] py-1.5 text-xs font-medium text-[#E6EDF7] hover:border-[#06B6D4]"
                    >
                      Full Recon Audit
                    </button>
                    <button
                      type="button"
                      onClick={() => void requestAIPlaybook({ mode: 'recon', recon: activeRecon })}
                      className="flex flex-1 items-center justify-center gap-1.5 bg-[#06B6D4] py-1.5 text-xs font-semibold text-[#041016] hover:bg-[#22D3EE]"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      AI Playbook
                    </button>
                  </div>
                )}
              </aside>
            )}

            {/* Unified Collapsible Bottom Tactical Command Dock (Zero Viewport Occlusion) */}
            <div
              className={`absolute bottom-5 left-1/2 z-20 w-[min(940px,94vw)] -translate-x-1/2 transition-transform duration-200 ${
                dockCollapsed ? 'translate-y-[calc(100%-20px)]' : 'translate-y-0'
              }`}
            >
              {/* Collapse / Expand Handle */}
              <div className="flex justify-center">
                <button
                  type="button"
                  onClick={() => setDockCollapsed((prev) => !prev)}
                  className="flex items-center gap-1.5 border border-b-0 border-[#1C2638] bg-[#0B1018]/95 px-3.5 py-1 text-[11px] font-medium text-[#94A3B8] transition-colors hover:text-[#E6EDF7]"
                >
                  {dockCollapsed ? (
                    <>
                      <ChevronUp className="h-3.5 w-3.5" />
                      Show Controls (H)
                    </>
                  ) : (
                    <>
                      <ChevronDown className="h-3.5 w-3.5" />
                      Hide Controls (H)
                    </>
                  )}
                </button>
              </div>

              {/* Main Compact Command Bar */}
              <div className="flex flex-col gap-3 border border-[#1C2638] bg-[#0B1018]/95 px-4 py-3 md:flex-row md:items-center md:justify-between">
                {/* 3D Mode Switcher */}
                <div className="flex items-center gap-1 border border-[#1C2638] bg-[#060910] p-0.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedEntity(null);
                      setViewportMode('globe');
                    }}
                    className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      viewportMode === 'globe'
                        ? 'bg-[#06B6D4] text-[#041016]'
                        : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                    }`}
                  >
                    <Globe className="h-3.5 w-3.5" />
                    Threat Globe
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedEntity(null);
                      setViewportMode('topology');
                    }}
                    className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      viewportMode === 'topology'
                        ? 'bg-[#06B6D4] text-[#041016]'
                        : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                    }`}
                  >
                    <Network className="h-3.5 w-3.5" />
                    3D Topology
                  </button>
                </div>

                {/* Inline Live Target Scanner */}
                <form onSubmit={handleDockScanSubmit} className="flex flex-1 items-center gap-2">
                  <div className="relative flex-1">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
                    <input
                      ref={dockInputRef}
                      type="text"
                      value={dockDomainInput}
                      onChange={(e) => setDockDomainInput(e.target.value)}
                      placeholder="Live scan domain (e.g. github.com, nasa.gov)..."
                      disabled={scanning}
                      className="h-9 w-full border border-[#24324A] bg-[#060910] pl-8 pr-3 font-mono text-xs text-[#E6EDF7] placeholder-[#64748B] focus:border-[#06B6D4] focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={scanning || !dockDomainInput.trim()}
                    className="h-9 bg-[#06B6D4] px-3.5 text-xs font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE] disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    {scanning ? 'Probing...' : 'Scan'}
                  </button>
                </form>

                {/* Camera & Feed Controls */}
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => setAutoRotate((r) => !r)}
                    title={autoRotate ? 'Pause orbit rotation' : 'Resume orbit rotation'}
                    className="flex h-9 items-center gap-1.5 border border-[#24324A] bg-[#060910] px-2.5 text-xs text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
                  >
                    {autoRotate ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                    {autoRotate ? 'Pause' : 'Orbit'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setResetCounter((c) => c + 1)}
                    title="Reset camera framing"
                    className="flex h-9 items-center gap-1.5 border border-[#24324A] bg-[#060910] px-2.5 text-xs text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Reset
                  </button>
                  <button
                    type="button"
                    disabled={feedLoading}
                    onClick={() => void fetchLiveFeeds(true)}
                    title="Refresh live threat feeds"
                    className="flex h-9 items-center gap-1.5 border border-[#24324A] bg-[#060910] px-2.5 text-xs text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE] disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${feedLoading ? 'animate-spin' : ''}`} />
                    Sync
                  </button>
                </div>
              </div>
            </div>
          </>
        )}

        {/* Contextual Analytical Panels Layered Cleanly Over Stage */}
        {activeView === 'recon' && (
          <div className="absolute inset-0 z-30">
            <SurfaceReconPanel
              report={activeRecon}
              history={reconHistory}
              scanning={scanning}
              scanError={scanError}
              onScanDomain={(d) => void runDomainScan(d, false)}
              onSelectHistory={(r) => {
                setActiveRecon(r);
                setDockDomainInput(r.domain);
              }}
              onOpenTopology={() => {
                setViewportMode('topology');
                setActiveView('globe');
              }}
              onFocusGeoOnGlobe={(lat, lon) => {
                setViewportMode('globe');
                setActiveView('globe');
                setFocusCoord({ lat, lon, seq: Date.now() });
              }}
              onGenerateAI={(r) => void requestAIPlaybook({ mode: 'recon', recon: r })}
            />
          </div>
        )}

        {activeView === 'zeroday' && (
          <div className="absolute inset-0 z-30">
            <ZeroDayPanel
              feed={threatFeed}
              feedLoading={feedLoading}
              feedError={feedError}
              onRefreshFeed={() => void fetchLiveFeeds(true)}
              onAnalyzeKev={(kev) => void requestAIPlaybook({ mode: 'kev', kev })}
              onAnalyzeOsv={(packageName, ecosystem, vuln) =>
                void requestAIPlaybook({ mode: 'osv', osv: { packageName, ecosystem, vuln } })
              }
              onAnalyzeSupplyChain={(supplychain) =>
                void requestAIPlaybook({ mode: 'supplychain', supplychain })
              }
            />
          </div>
        )}

        {activeView === 'playbook' && (
          <div className="absolute inset-0 z-30">
            <AIPlaybookPanel
              playbook={playbook}
              loading={playbookLoading}
              error={playbookError}
              activeRecon={activeRecon}
              onGenerateFromRecon={(r) => void requestAIPlaybook({ mode: 'recon', recon: r })}
              onOpenRecon={() => setActiveView('recon')}
            />
          </div>
        )}
      </main>
    </div>
  );
}
