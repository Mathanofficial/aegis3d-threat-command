export interface ThreatBeacon {
  id: string;
  ip: string;
  port: number | null;
  malware: string;
  country: string;
  countryCode: string;
  city: string;
  lat: number;
  lon: number;
  asn: string;
  isp: string;
  firstSeen: string;
  lastOnline: string | null;
  status: string;
  source: string;
}

export interface CisaKevItem {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  cwes: string[];
}

export interface FeedSourceStatus {
  name: string;
  status: 'live' | 'degraded' | 'unavailable';
  count: number;
  error?: string;
}

export interface LiveThreatFeedResponse {
  fetchedAt: string;
  cached: boolean;
  sources: FeedSourceStatus[];
  beacons: ThreatBeacon[];
  kevCatalog: CisaKevItem[];
  kevTotalCount: number;
  ransomwareCount: number;
}

export type CheckStatus = 'pass' | 'warn' | 'fail';

export interface SecurityCheckItem {
  id: string;
  category: 'TLS' | 'HTTP' | 'DNS' | 'Exposure' | 'Domain';
  label: string;
  status: CheckStatus;
  value: string;
  detail: string;
  weight: number;
  earned: number;
}

export interface TargetGeoLocation {
  ip: string;
  lat: number;
  lon: number;
  city: string;
  country: string;
  countryCode: string;
  isp: string;
  asn: string;
}

export interface PortProbeResult {
  port: number;
  service: string;
  state: 'open' | 'closed' | 'filtered';
  latencyMs: number;
}

export interface RdapDomainInfo {
  available: boolean;
  registrar: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  ageYears: number | null;
  statuses: string[];
  transferLocked: boolean;
  error?: string;
}

export interface TargetReconReport {
  domain: string;
  scannedAt: string;
  durationMs: number;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  checks: SecurityCheckItem[];
  dns: {
    a: string[];
    aaaa: string[];
    mx: { exchange: string; priority: number }[];
    ns: string[];
    txt: string[];
    caa: string[];
    spf: string | null;
    dmarc: string | null;
  };
  tls: {
    reachable: boolean;
    protocol: string | null;
    cipher: string | null;
    subject: string | null;
    issuer: string | null;
    validFrom: string | null;
    validTo: string | null;
    daysRemaining: number | null;
    serialNumber: string | null;
    fingerprint256: string | null;
    sans: string[];
    error?: string;
  };
  http: {
    reachable: boolean;
    finalUrl: string | null;
    statusCode: number | null;
    responseTimeMs: number | null;
    httpRedirectsToHttps: boolean | null;
    serverBanner: string | null;
    poweredBy: string | null;
    headers: {
      strictTransportSecurity: string | null;
      contentSecurityPolicy: string | null;
      xFrameOptions: string | null;
      xContentTypeOptions: string | null;
      referrerPolicy: string | null;
      permissionsPolicy: string | null;
      crossOriginOpenerPolicy: string | null;
    };
    error?: string;
  };
  ports: PortProbeResult[];
  rdap: RdapDomainInfo;
  subdomains: {
    source: 'crt.sh' | 'tls-san' | 'combined';
    items: string[];
    totalDiscovered: number;
    note?: string;
  };
  geoLocations: TargetGeoLocation[];
}

export interface OsvVulnerability {
  id: string;
  summary: string;
  details: string;
  published: string | null;
  modified: string | null;
  severityLabel: 'Critical' | 'High' | 'Medium' | 'Low' | 'Unknown';
  aliases: string[];
  affectedVersions: string[];
  referenceUrl: string | null;
}

export interface OsvQueryResponse {
  packageName: string;
  ecosystem: string;
  queriedAt: string;
  vulnerabilities: OsvVulnerability[];
}

export interface SupplyChainDependencyAudit {
  name: string;
  declaredVersion: string;
  cleanedVersion: string | null;
  ecosystem: 'npm' | 'PyPI';
  vulnCount: number;
  vulnIds: string[];
  topSummary: string | null;
}

export interface GitHubSupplyChainResponse {
  repo: string;
  branch: string;
  manifestPath: string;
  ecosystem: 'npm' | 'PyPI';
  scannedAt: string;
  durationMs: number;
  totalDependencies: number;
  vulnerableDependencies: number;
  totalVulnerabilities: number;
  dependencies: SupplyChainDependencyAudit[];
}

export interface AIPlaybookResponse {
  generatedAt: string;
  model: string;
  targetLabel: string;
  riskLevel: 'Critical' | 'High' | 'Moderate' | 'Low';
  executiveSummary: string;
  attackPaths: {
    title: string;
    likelihood: string;
    impact: string;
    description: string;
  }[];
  remediationSteps: {
    priority: 'P0' | 'P1' | 'P2';
    title: string;
    rationale: string;
    snippetLanguage: string;
    codeSnippet: string;
  }[];
}

export type ActiveNavView = 'globe' | 'recon' | 'zeroday' | 'playbook';
export type ViewportMode = 'globe' | 'topology';

export interface Selected3DEntity {
  kind: 'threat' | 'target-geo' | 'topology-node';
  id: string;
  title: string;
  subtitle: string;
  severity: 'critical' | 'warn' | 'nominal' | 'info';
  metrics: { label: string; value: string }[];
  rawThreat?: ThreatBeacon;
}
