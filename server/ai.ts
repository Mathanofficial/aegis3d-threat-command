import { GoogleGenAI, Type } from '@google/genai';
import type {
  AIPlaybookResponse,
  CisaKevItem,
  GitHubSupplyChainResponse,
  OsvVulnerability,
  TargetReconReport,
} from '../src/types/security.ts';

const MODEL_NAME = 'gemini-4-hydrogen';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error(
      'GEMINI_API_KEY is not configured on the server. Add your Gemini API key in Settings > Secrets to generate AI remediation playbooks.',
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export async function generateRemediationPlaybook(payload: {
  mode: 'recon' | 'kev' | 'osv' | 'supplychain';
  recon?: TargetReconReport;
  kev?: CisaKevItem;
  osv?: { packageName: string; ecosystem: string; vuln: OsvVulnerability };
  supplychain?: GitHubSupplyChainResponse;
}): Promise<AIPlaybookResponse> {
  const ai = getGeminiClient();

  let targetLabel = 'Security Target';
  let telemetryContext = '';

  if (payload.mode === 'recon' && payload.recon) {
    const r = payload.recon;
    targetLabel = r.domain;
    const summaryData = {
      domain: r.domain,
      score: r.score,
      grade: r.grade,
      tls: {
        reachable: r.tls.reachable,
        protocol: r.tls.protocol,
        cipher: r.tls.cipher,
        issuer: r.tls.issuer,
        daysRemaining: r.tls.daysRemaining,
        error: r.tls.error,
      },
      http: {
        statusCode: r.http.statusCode,
        httpRedirectsToHttps: r.http.httpRedirectsToHttps,
        serverBanner: r.http.serverBanner,
        poweredBy: r.http.poweredBy,
        headers: r.http.headers,
      },
      openPorts: (r.ports ?? []).filter((p) => p.state === 'open'),
      rdap: r.rdap
        ? {
            registrar: r.rdap.registrar,
            ageYears: r.rdap.ageYears,
            transferLocked: r.rdap.transferLocked,
          }
        : undefined,
      dns: {
        aCount: r.dns.a.length,
        mxCount: r.dns.mx.length,
        spf: r.dns.spf,
        dmarc: r.dns.dmarc,
        caa: r.dns.caa,
      },
      subdomainsDiscovered: r.subdomains.totalDiscovered,
      sampleSubdomains: r.subdomains.items.slice(0, 12),
      failedOrWarnChecks: r.checks
        .filter((c) => c.status !== 'pass')
        .map((c) => ({ label: c.label, status: c.status, value: c.value, detail: c.detail })),
    };
    telemetryContext = `Analyze this LIVE attack-surface reconnaissance scan and produce a concrete, engineer-ready remediation playbook:\n${JSON.stringify(summaryData, null, 2)}`;
  } else if (payload.mode === 'kev' && payload.kev) {
    targetLabel = `${payload.kev.cveID} (${payload.kev.vendorProject} ${payload.kev.product})`;
    telemetryContext = `Analyze this LIVE CISA Known Exploited Vulnerability (KEV) and build an urgent incident-response and remediation playbook:\n${JSON.stringify(payload.kev, null, 2)}`;
  } else if (payload.mode === 'osv' && payload.osv) {
    targetLabel = `${payload.osv.vuln.id} (${payload.osv.ecosystem}:${payload.osv.packageName})`;
    telemetryContext = `Analyze this LIVE OSV.dev open-source package vulnerability and build an upgrade & mitigation playbook:\n${JSON.stringify(payload.osv, null, 2)}`;
  } else if (payload.mode === 'supplychain' && payload.supplychain) {
    const sc = payload.supplychain;
    targetLabel = `GitHub ${sc.repo} (${sc.manifestPath})`;
    telemetryContext = `Analyze this LIVE GitHub repository dependency supply-chain audit from OSV.dev and generate prioritized upgrade commands and lockfile hardening steps:\n${JSON.stringify(
      {
        repo: sc.repo,
        ecosystem: sc.ecosystem,
        manifestPath: sc.manifestPath,
        totalDependencies: sc.totalDependencies,
        vulnerableDependencies: sc.vulnerableDependencies,
        vulnerablePackages: sc.dependencies.filter((d) => d.vulnCount > 0).slice(0, 15),
      },
      null,
      2,
    )}`;
  } else {
    throw new Error('Missing live telemetry context for AI analysis.');
  }

  const response = await ai.models.generateContent({
    model: MODEL_NAME,
    contents: telemetryContext,
    config: {
      systemInstruction:
        'You are a Principal Cloud & Application Security Architect. Base your analysis strictly on the live telemetry provided—never invent unverified findings. Write concise, authoritative, production-ready remediation playbooks with realistic copy-paste configuration snippets (Nginx, Cloudflare, DNS TXT records, CLI commands, or package upgrades). Provide 2 to 3 concrete attack paths and 3 to 5 prioritized remediation steps.',
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          riskLevel: {
            type: Type.STRING,
            description: 'One of: Critical, High, Moderate, Low',
          },
          executiveSummary: {
            type: Type.STRING,
            description: '2-3 crisp sentences summarizing real exposure and immediate business impact.',
          },
          attackPaths: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                title: { type: Type.STRING },
                likelihood: { type: Type.STRING },
                impact: { type: Type.STRING },
                description: { type: Type.STRING },
              },
              required: ['title', 'likelihood', 'impact', 'description'],
            },
          },
          remediationSteps: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                priority: {
                  type: Type.STRING,
                  description: 'One of: P0, P1, P2',
                },
                title: { type: Type.STRING },
                rationale: { type: Type.STRING },
                snippetLanguage: {
                  type: Type.STRING,
                  description: 'e.g. nginx, dns, bash, json, yaml',
                },
                codeSnippet: {
                  type: Type.STRING,
                  description: 'Actionable copy-paste configuration or patch snippet.',
                },
              },
              required: ['priority', 'title', 'rationale', 'snippetLanguage', 'codeSnippet'],
            },
          },
        },
        required: ['riskLevel', 'executiveSummary', 'attackPaths', 'remediationSteps'],
      },
    },
  });

  const rawText = (response.text ?? '').trim();
  if (!rawText) {
    throw new Error('Gemini returned an empty response.');
  }

  const parsed = JSON.parse(rawText) as {
    riskLevel?: string;
    executiveSummary?: string;
    attackPaths?: AIPlaybookResponse['attackPaths'];
    remediationSteps?: AIPlaybookResponse['remediationSteps'];
  };

  const validRisk =
    parsed.riskLevel === 'Critical' ||
    parsed.riskLevel === 'High' ||
    parsed.riskLevel === 'Moderate' ||
    parsed.riskLevel === 'Low'
      ? parsed.riskLevel
      : 'Moderate';

  const normalizedSteps = (parsed.remediationSteps ?? []).map((step) => ({
    priority:
      step.priority === 'P0' || step.priority === 'P1' || step.priority === 'P2'
        ? step.priority
        : ('P1' as const),
    title: step.title || 'Apply Security Hardening',
    rationale: step.rationale || '',
    snippetLanguage: step.snippetLanguage || 'text',
    codeSnippet: step.codeSnippet || '',
  }));

  return {
    generatedAt: new Date().toISOString(),
    model: MODEL_NAME,
    targetLabel,
    riskLevel: validRisk,
    executiveSummary: parsed.executiveSummary || 'Live telemetry analysis complete.',
    attackPaths: Array.isArray(parsed.attackPaths) ? parsed.attackPaths : [],
    remediationSteps: normalizedSteps,
  };
}
