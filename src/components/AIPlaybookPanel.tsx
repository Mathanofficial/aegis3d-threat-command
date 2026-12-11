import { useState } from 'react';
import { Check, Copy, Sparkles } from 'lucide-react';
import type { AIPlaybookResponse, TargetReconReport } from '../types/security';

interface AIPlaybookPanelProps {
  playbook: AIPlaybookResponse | null;
  loading: boolean;
  error: string | null;
  activeRecon: TargetReconReport | null;
  onGenerateFromRecon: (report: TargetReconReport) => void;
  onOpenRecon: () => void;
}

export function AIPlaybookPanel({
  playbook,
  loading,
  error,
  activeRecon,
  onGenerateFromRecon,
  onOpenRecon,
}: AIPlaybookPanelProps) {
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const handleCopy = async (text: string, idx: number) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedIdx(idx);
      window.setTimeout(() => setCopiedIdx(null), 1800);
    } catch {
      // Ignore clipboard permission errors in restricted iframes
    }
  };

  return (
    <div className="h-full w-full overflow-y-auto bg-[#05070B]/96 px-6 py-6 md:px-10">
      <div className="mx-auto max-w-5xl space-y-6 pb-20">
        <div className="flex flex-col gap-4 border-b border-[#1C2638] pb-5 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#E6EDF7]">
              AI Security Analyst &amp; Remediation Playbook
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Synthesizes live domain reconnaissance or active CVE telemetry into prioritized attack paths and deployable fixes.
            </p>
          </div>

          {activeRecon && (
            <button
              type="button"
              disabled={loading}
              onClick={() => onGenerateFromRecon(activeRecon)}
              className="flex h-10 items-center gap-2 bg-[#06B6D4] px-4 text-xs font-semibold text-[#041016] transition-colors hover:bg-[#22D3EE] disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {loading ? 'Synthesizing...' : `Analyze ${activeRecon.domain}`}
            </button>
          )}
        </div>

        {error && (
          <div className="border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
            {error}
          </div>
        )}

        {loading && (
          <div className="space-y-4 border border-[#1C2638] bg-[#0B1018] p-6">
            <div className="font-mono text-sm text-[#22D3EE]">
              Analyzing live telemetry on server and compiling production remediation snippets...
            </div>
            <div className="h-20 animate-pulse bg-[#111824]" />
            <div className="h-32 animate-pulse bg-[#111824]" />
          </div>
        )}

        {!loading && !playbook && (
          <div className="border border-[#1C2638] bg-[#0B1018] p-10 text-center">
            <h2 className="text-lg font-semibold text-[#E6EDF7]">Ready for Live Security Synthesis</h2>
            <p className="mx-auto mt-2 max-w-xl text-sm text-[#94A3B8]">
              Run a live domain scan in Surface Recon or select any CISA KEV / OSV vulnerability in
              the Zero-Day Feed to generate an actionable executive risk brief and copy-paste hardening playbook.
            </p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              {activeRecon ? (
                <button
                  type="button"
                  onClick={() => onGenerateFromRecon(activeRecon)}
                  className="bg-[#06B6D4] px-5 py-2.5 text-sm font-semibold text-[#041016] hover:bg-[#22D3EE]"
                >
                  Generate Playbook for {activeRecon.domain}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onOpenRecon}
                  className="bg-[#06B6D4] px-5 py-2.5 text-sm font-semibold text-[#041016] hover:bg-[#22D3EE]"
                >
                  Scan a Live Target First
                </button>
              )}
            </div>
          </div>
        )}

        {!loading && playbook && (
          <div className="space-y-6">
            {/* Executive Risk Brief */}
            <div className="border border-[#1C2638] bg-[#0B1018] p-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs text-[#64748B]">Target Assessment</div>
                  <h2 className="mt-0.5 font-mono text-xl font-semibold text-[#E6EDF7]">
                    {playbook.targetLabel}
                  </h2>
                </div>
                <div className="text-right">
                  <div className="text-xs text-[#64748B]">Assessed Risk Level</div>
                  <div
                    className={`mt-0.5 font-display text-lg font-bold ${
                      playbook.riskLevel === 'Critical'
                        ? 'text-[#F43F5E]'
                        : playbook.riskLevel === 'High'
                          ? 'text-[#F59E0B]'
                          : playbook.riskLevel === 'Moderate'
                            ? 'text-[#22D3EE]'
                            : 'text-[#10B981]'
                    }`}
                  >
                    {playbook.riskLevel} Risk
                  </div>
                </div>
              </div>

              <p className="mt-4 max-w-3xl text-sm leading-relaxed text-[#CBD5E1]">
                {playbook.executiveSummary}
              </p>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#151F30] pt-3 text-xs text-[#64748B] tabular-nums">
                <span>Generated {new Date(playbook.generatedAt).toLocaleTimeString()}</span>
                <span aria-hidden="true">·</span>
                <span>Grounded strictly in live telemetry</span>
              </div>
            </div>

            {/* Attack Paths */}
            {playbook.attackPaths.length > 0 && (
              <div className="space-y-3">
                <h3 className="text-base font-semibold text-[#E6EDF7]">
                  01. Identified Attack Paths
                </h3>
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  {playbook.attackPaths.map((path, idx) => (
                    <div key={idx} className="border border-[#1C2638] bg-[#0B1018] p-5">
                      <div className="font-medium text-[#E6EDF7]">{path.title}</div>
                      <div className="mt-1 flex items-center gap-2 font-mono text-xs text-[#94A3B8]">
                        <span>Likelihood: {path.likelihood}</span>
                        <span aria-hidden="true">·</span>
                        <span>Impact: {path.impact}</span>
                      </div>
                      <p className="mt-3 text-xs leading-relaxed text-[#CBD5E1]">
                        {path.description}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Remediation Steps */}
            <div className="space-y-3">
              <h3 className="text-base font-semibold text-[#E6EDF7]">
                02. Prioritized Remediation Playbook
              </h3>
              <div className="space-y-4">
                {playbook.remediationSteps.map((step, idx) => (
                  <div key={idx} className="border border-[#1C2638] bg-[#0B1018] p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-3">
                        <span
                          className={`font-mono text-xs font-bold ${
                            step.priority === 'P0'
                              ? 'text-[#F43F5E]'
                              : step.priority === 'P1'
                                ? 'text-[#F59E0B]'
                                : 'text-[#22D3EE]'
                          }`}
                        >
                          {step.priority}
                        </span>
                        <h4 className="text-sm font-semibold text-[#E6EDF7]">{step.title}</h4>
                      </div>

                      {step.codeSnippet && (
                        <button
                          type="button"
                          onClick={() => void handleCopy(step.codeSnippet, idx)}
                          className="flex items-center gap-1.5 border border-[#24324A] bg-[#111824] px-2.5 py-1 text-xs text-[#CBD5E1] transition-colors hover:border-[#06B6D4] hover:text-[#22D3EE]"
                        >
                          {copiedIdx === idx ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-[#10B981]" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5" />
                              Copy Snippet
                            </>
                          )}
                        </button>
                      )}
                    </div>

                    <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">{step.rationale}</p>

                    {step.codeSnippet && (
                      <pre className="mt-3 overflow-x-auto border border-[#151F30] bg-[#060910] p-3.5 font-mono text-xs leading-relaxed text-[#E2E8F0]">
                        <code>{step.codeSnippet}</code>
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
