import type {
  CisaKevItem,
  FeedSourceStatus,
  LiveThreatFeedResponse,
  OsvQueryResponse,
  OsvVulnerability,
  ThreatBeacon,
} from '../src/types/security.ts';
import { isPrivateOrReservedIp, validatePackageQuery } from './security.ts';

const CACHE_TTL_MS = 5 * 60 * 1000;
let cachedThreatFeed: { timestamp: number; payload: LiveThreatFeedResponse } | null = null;

interface RawC2Entry {
  ip: string;
  port: number | null;
  malware: string;
  status: string;
  firstSeen: string;
  lastOnline: string | null;
  countryHint: string;
  asnHint: string;
  source: string;
}

async function fetchCisaKev(): Promise<{
  items: CisaKevItem[];
  totalCount: number;
  ransomwareCount: number;
  status: FeedSourceStatus;
}> {
  try {
    const res = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      {
        signal: AbortSignal.timeout(9000),
        headers: {
          Accept: 'application/json',
          'User-Agent': 'Aegis3D-ThreatIntel/1.0',
        },
      },
    );
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      vulnerabilities?: Array<{
        cveID?: string;
        vendorProject?: string;
        product?: string;
        vulnerabilityName?: string;
        dateAdded?: string;
        shortDescription?: string;
        requiredAction?: string;
        dueDate?: string;
        knownRansomwareCampaignUse?: string;
        cwes?: string[];
      }>;
    };

    const all = (data.vulnerabilities ?? []).map((v) => ({
      cveID: v.cveID ?? 'UNKNOWN',
      vendorProject: v.vendorProject ?? 'Unknown Vendor',
      product: v.product ?? 'Unknown Product',
      vulnerabilityName: v.vulnerabilityName ?? 'Known Exploited Vulnerability',
      dateAdded: v.dateAdded ?? '',
      shortDescription: v.shortDescription ?? '',
      requiredAction: v.requiredAction ?? '',
      dueDate: v.dueDate ?? '',
      knownRansomwareCampaignUse: v.knownRansomwareCampaignUse ?? 'Unknown',
      cwes: Array.isArray(v.cwes) ? v.cwes : [],
    }));

    all.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));
    const ransomwareCount = all.filter(
      (item) => item.knownRansomwareCampaignUse.toLowerCase() === 'known',
    ).length;

    return {
      items: all.slice(0, 120),
      totalCount: all.length,
      ransomwareCount,
      status: {
        name: 'CISA KEV Catalog',
        status: 'live',
        count: all.length,
      },
    };
  } catch (err) {
    return {
      items: [],
      totalCount: 0,
      ransomwareCount: 0,
      status: {
        name: 'CISA KEV Catalog',
        status: 'unavailable',
        count: 0,
        error: err instanceof Error ? err.message : 'Feed fetch failed',
      },
    };
  }
}

async function fetchLiveMalwareC2Entries(): Promise<{
  entries: RawC2Entry[];
  sources: FeedSourceStatus[];
}> {
  const entries: RawC2Entry[] = [];
  const seenIps = new Set<string>();
  const sources: FeedSourceStatus[] = [];

  // Source 1: abuse.ch Feodo Tracker live Botnet C2 JSON
  try {
    const res = await fetch('https://feodotracker.abuse.ch/downloads/ipblocklist.json', {
      signal: AbortSignal.timeout(7000),
      headers: { 'User-Agent': 'Aegis3D-ThreatIntel/1.0' },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rows = (await res.json()) as Array<{
      ip_address?: string;
      port?: number;
      status?: string;
      as_number?: number;
      as_name?: string;
      country?: string;
      first_seen?: string;
      last_online?: string;
      malware?: string;
    }>;

    let added = 0;
    for (const row of rows) {
      if (!row.ip_address || seenIps.has(row.ip_address) || isPrivateOrReservedIp(row.ip_address)) {
        continue;
      }
      seenIps.add(row.ip_address);
      entries.push({
        ip: row.ip_address,
        port: typeof row.port === 'number' ? row.port : null,
        malware: row.malware || 'Botnet C2',
        status: row.status || 'active',
        firstSeen: row.first_seen || new Date().toISOString().slice(0, 10),
        lastOnline: row.last_online || null,
        countryHint: row.country || 'XX',
        asnHint: row.as_number ? `AS${row.as_number} ${row.as_name ?? ''}`.trim() : 'Unknown ASN',
        source: 'abuse.ch Feodo Tracker',
      });
      added++;
      if (added >= 24) break;
    }

    sources.push({
      name: 'Feodo Botnet C2',
      status: added > 0 ? 'live' : 'degraded',
      count: added,
    });
  } catch (err) {
    sources.push({
      name: 'Feodo Botnet C2',
      status: 'unavailable',
      count: 0,
      error: err instanceof Error ? err.message : 'Feed unavailable',
    });
  }

  // Source 2: abuse.ch SSL Blacklist (malicious SSL C2 servers)
  try {
    const res = await fetch('https://sslbl.abuse.ch/blacklist/sslipblacklist.csv', {
      signal: AbortSignal.timeout(7000),
      headers: { 'User-Agent': 'Aegis3D-ThreatIntel/1.0' },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const csv = await res.text();
    const lines = csv.split('\n');
    let added = 0;
    for (const line of lines) {
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(',').map((p) => p.trim());
      if (parts.length < 3) continue;
      const [firstSeen, ip, portStr] = parts;
      if (!ip || seenIps.has(ip) || isPrivateOrReservedIp(ip)) continue;
      seenIps.add(ip);
      entries.push({
        ip,
        port: Number.isFinite(Number(portStr)) ? Number(portStr) : null,
        malware: 'Malicious SSL C2',
        status: 'online',
        firstSeen: firstSeen || new Date().toISOString().slice(0, 10),
        lastOnline: null,
        countryHint: 'XX',
        asnHint: 'Unknown ASN',
        source: 'abuse.ch SSLBL',
      });
      added++;
      if (added >= 16) break;
    }
    sources.push({
      name: 'abuse.ch SSLBL',
      status: added > 0 ? 'live' : 'degraded',
      count: added,
    });
  } catch (err) {
    sources.push({
      name: 'abuse.ch SSLBL',
      status: 'unavailable',
      count: 0,
      error: err instanceof Error ? err.message : 'Feed unavailable',
    });
  }

  // Source 3: Emerging Threats Compromised IPs (supplement if fewer than 18 live IPs)
  if (entries.length < 18) {
    try {
      const res = await fetch(
        'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
        {
          signal: AbortSignal.timeout(6500),
          headers: { 'User-Agent': 'Aegis3D-ThreatIntel/1.0' },
        },
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      const lines = text.split('\n');
      let added = 0;
      for (const line of lines) {
        const ip = line.trim();
        if (!ip || ip.startsWith('#') || seenIps.has(ip) || isPrivateOrReservedIp(ip)) continue;
        seenIps.add(ip);
        entries.push({
          ip,
          port: null,
          malware: 'Compromised Host',
          status: 'active',
          firstSeen: new Date().toISOString().slice(0, 10),
          lastOnline: null,
          countryHint: 'XX',
          asnHint: 'Unknown ASN',
          source: 'Emerging Threats Feed',
        });
        added++;
        if (entries.length >= 32) break;
      }
      sources.push({
        name: 'Emerging Threats',
        status: added > 0 ? 'live' : 'degraded',
        count: added,
      });
    } catch (err) {
      sources.push({
        name: 'Emerging Threats',
        status: 'unavailable',
        count: 0,
        error: err instanceof Error ? err.message : 'Feed unavailable',
      });
    }
  }

  return { entries: entries.slice(0, 36), sources };
}

async function geolocateThreatEntries(entries: RawC2Entry[]): Promise<ThreatBeacon[]> {
  if (entries.length === 0) return [];
  const ips = entries.map((e) => e.ip);

  try {
    const res = await fetch(
      'http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,isp,as',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ips),
        signal: AbortSignal.timeout(7000),
      },
    );
    if (res.ok) {
      const geoRows = (await res.json()) as Array<{
        status?: string;
        query?: string;
        country?: string;
        countryCode?: string;
        city?: string;
        lat?: number;
        lon?: number;
        isp?: string;
        as?: string;
      }>;

      const geoMap = new Map<string, (typeof geoRows)[number]>();
      for (const row of geoRows) {
        if (row.status === 'success' && row.query && typeof row.lat === 'number' && typeof row.lon === 'number') {
          geoMap.set(row.query, row);
        }
      }

      const beacons: ThreatBeacon[] = [];
      for (const entry of entries) {
        const geo = geoMap.get(entry.ip);
        if (!geo || typeof geo.lat !== 'number' || typeof geo.lon !== 'number') continue;
        beacons.push({
          id: `threat-${entry.ip}`,
          ip: entry.ip,
          port: entry.port,
          malware: entry.malware,
          country: geo.country || entry.countryHint,
          countryCode: geo.countryCode || entry.countryHint,
          city: geo.city || 'Unknown Region',
          lat: geo.lat,
          lon: geo.lon,
          asn: geo.as || entry.asnHint,
          isp: geo.isp || 'Unknown Network',
          firstSeen: entry.firstSeen,
          lastOnline: entry.lastOnline,
          status: entry.status,
          source: entry.source,
        });
      }
      if (beacons.length > 0) return beacons;
    }
  } catch {
    // Fallback below
  }

  // Fallback: resolve first 10 live IPs via HTTPS ipwho.is
  const settled = await Promise.allSettled(
    entries.slice(0, 10).map(async (entry) => {
      const r = await fetch(`https://ipwho.is/${encodeURIComponent(entry.ip)}`, {
        signal: AbortSignal.timeout(5000),
      });
      if (!r.ok) return null;
      const d = (await r.json()) as {
        success?: boolean;
        latitude?: number;
        longitude?: number;
        city?: string;
        country?: string;
        country_code?: string;
        connection?: { isp?: string; asn?: number; org?: string };
      };
      if (!d.success || typeof d.latitude !== 'number' || typeof d.longitude !== 'number') {
        return null;
      }
      return {
        id: `threat-${entry.ip}`,
        ip: entry.ip,
        port: entry.port,
        malware: entry.malware,
        country: d.country || entry.countryHint,
        countryCode: d.country_code || entry.countryHint,
        city: d.city || 'Unknown Region',
        lat: d.latitude,
        lon: d.longitude,
        asn: d.connection?.asn ? `AS${d.connection.asn}` : entry.asnHint,
        isp: d.connection?.isp || d.connection?.org || 'Unknown Network',
        firstSeen: entry.firstSeen,
        lastOnline: entry.lastOnline,
        status: entry.status,
        source: entry.source,
      } satisfies ThreatBeacon;
    }),
  );

  return settled
    .filter(
      (r): r is PromiseFulfilledResult<ThreatBeacon | null> =>
        r.status === 'fulfilled' && r.value !== null,
    )
    .map((r) => r.value as ThreatBeacon);
}

export async function getLiveThreatIntelligence(forceRefresh = false): Promise<LiveThreatFeedResponse> {
  if (!forceRefresh && cachedThreatFeed && Date.now() - cachedThreatFeed.timestamp < CACHE_TTL_MS) {
    return { ...cachedThreatFeed.payload, cached: true };
  }

  const [kevResult, c2Result] = await Promise.all([
    fetchCisaKev(),
    fetchLiveMalwareC2Entries(),
  ]);

  const beacons = await geolocateThreatEntries(c2Result.entries);

  const payload: LiveThreatFeedResponse = {
    fetchedAt: new Date().toISOString(),
    cached: false,
    sources: [kevResult.status, ...c2Result.sources],
    beacons,
    kevCatalog: kevResult.items,
    kevTotalCount: kevResult.totalCount,
    ransomwareCount: kevResult.ransomwareCount,
  };

  cachedThreatFeed = { timestamp: Date.now(), payload };
  return payload;
}

function classifyOsvSeverity(raw: {
  database_specific?: { severity?: string };
  severity?: Array<{ type?: string; score?: string }>;
}): OsvVulnerability['severityLabel'] {
  const dbSev = raw.database_specific?.severity?.toUpperCase();
  if (dbSev === 'CRITICAL') return 'Critical';
  if (dbSev === 'HIGH') return 'High';
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return 'Medium';
  if (dbSev === 'LOW') return 'Low';

  const cvss = raw.severity?.find((s) => s.score)?.score;
  if (cvss) {
    const numeric = Number.parseFloat(cvss);
    if (!Number.isNaN(numeric)) {
      if (numeric >= 9.0) return 'Critical';
      if (numeric >= 7.0) return 'High';
      if (numeric >= 4.0) return 'Medium';
      return 'Low';
    }
    if (cvss.includes('/C:H/I:H/A:H')) return 'Critical';
  }
  return 'Unknown';
}

export async function queryOsvLive(
  rawPackageName: string,
  rawEcosystem: string,
): Promise<OsvQueryResponse> {
  const { packageName, ecosystem } = validatePackageQuery(rawPackageName, rawEcosystem);

  const res = await fetch('https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'Aegis3D-OSV-Query/1.0',
    },
    body: JSON.stringify({
      package: {
        name: packageName,
        ecosystem,
      },
    }),
    signal: AbortSignal.timeout(9000),
  });

  if (!res.ok) {
    throw new Error(`OSV.dev API returned HTTP ${res.status}.`);
  }

  const data = (await res.json()) as {
    vulns?: Array<{
      id?: string;
      summary?: string;
      details?: string;
      published?: string;
      modified?: string;
      aliases?: string[];
      database_specific?: { severity?: string };
      severity?: Array<{ type?: string; score?: string }>;
      affected?: Array<{ versions?: string[] }>;
      references?: Array<{ type?: string; url?: string }>;
    }>;
  };

  const vulns: OsvVulnerability[] = (data.vulns ?? [])
    .sort((a, b) => (b.published ?? '').localeCompare(a.published ?? ''))
    .slice(0, 40)
    .map((v) => {
      const safeRef =
        v.references?.find((r) => r.url && /^https?:\/\//i.test(r.url))?.url ?? null;
      const versions = Array.from(
        new Set((v.affected ?? []).flatMap((a) => a.versions ?? [])),
      ).slice(0, 12);

      return {
        id: v.id ?? 'OSV-UNKNOWN',
        summary: v.summary || v.details?.slice(0, 140) || 'Security advisory recorded in OSV.',
        details: (v.details ?? '').slice(0, 600),
        published: v.published ?? null,
        modified: v.modified ?? null,
        severityLabel: classifyOsvSeverity(v),
        aliases: Array.isArray(v.aliases) ? v.aliases.slice(0, 6) : [],
        affectedVersions: versions,
        referenceUrl: safeRef,
      };
    });

  return {
    packageName,
    ecosystem,
    queriedAt: new Date().toISOString(),
    vulnerabilities: vulns,
  };
}
