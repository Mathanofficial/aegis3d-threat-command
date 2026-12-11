import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type {
  PortProbeResult,
  RdapDomainInfo,
  SecurityCheckItem,
  TargetGeoLocation,
  TargetReconReport,
} from '../src/types/security.ts';
import {
  isPrivateOrReservedIp,
  parseAndValidateDomain,
  resolvePublicAddresses,
} from './security.ts';

const SAFE_PORT_TARGETS: ReadonlyArray<{ port: number; service: string }> = [
  { port: 443, service: 'HTTPS' },
  { port: 80, service: 'HTTP' },
  { port: 22, service: 'SSH' },
  { port: 25, service: 'SMTP' },
  { port: 587, service: 'SMTP-TLS' },
  { port: 8443, service: 'HTTPS-Alt' },
];

function extractRegistrableDomain(domain: string): string {
  const parts = domain.split('.');
  if (parts.length <= 2) return domain;
  const lastTwo = parts.slice(-2).join('.');
  // Handle common two-level public suffixes like co.uk, com.au, org.in, ac.in, edu.au
  if (/^(co|com|org|net|gov|edu|ac)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

async function probeSingleTcpPort(
  ip: string,
  port: number,
  service: string,
): Promise<PortProbeResult> {
  if (isPrivateOrReservedIp(ip)) {
    return { port, service, state: 'filtered', latencyMs: 0 };
  }

  const started = Date.now();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (state: PortProbeResult['state']) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ port, service, state, latencyMs: Date.now() - started });
    };

    const socket = net.createConnection({ host: ip, port, timeout: 2000 }, () => {
      finish('open');
    });

    socket.on('timeout', () => finish('filtered'));
    socket.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'ECONNREFUSED') finish('closed');
      else finish('filtered');
    });
  });
}

async function probePublicServicePorts(ip: string): Promise<PortProbeResult[]> {
  return Promise.all(
    SAFE_PORT_TARGETS.map((target) => probeSingleTcpPort(ip, target.port, target.service)),
  );
}

function getRdapEndpointForDomain(rootDomain: string): string {
  const tld = rootDomain.split('.').pop()?.toLowerCase() ?? '';
  const encoded = encodeURIComponent(rootDomain);
  switch (tld) {
    case 'com':
      return `https://rdap.verisign.com/com/v1/domain/${encoded}`;
    case 'net':
      return `https://rdap.verisign.com/net/v1/domain/${encoded}`;
    case 'org':
      return `https://rdap.publicinterestregistry.org/rdap/domain/${encoded}`;
    case 'gov':
      return `https://rdap.nic.gov/domain/${encoded}`;
    case 'dev':
    case 'app':
    case 'page':
      return `https://pubapi.registry.google/rdap/domain/${encoded}`;
    case 'io':
      return `https://rdap.nic.io/domain/${encoded}`;
    default:
      return `https://rdap.org/domain/${encoded}`;
  }
}

async function probeRdapRegistration(domain: string): Promise<RdapDomainInfo> {
  const rootDomain = extractRegistrableDomain(domain);
  const endpoint = getRdapEndpointForDomain(rootDomain);
  try {
    const res = await fetch(endpoint, {
      signal: AbortSignal.timeout(5500),
      headers: {
        Accept: 'application/rdap+json, application/json',
      },
    });
    if (!res.ok) {
      return {
        available: false,
        registrar: null,
        createdAt: null,
        expiresAt: null,
        ageYears: null,
        statuses: [],
        transferLocked: false,
        error: `RDAP registry returned HTTP ${res.status}`,
      };
    }

    const data = (await res.json()) as {
      status?: string[];
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{
        roles?: string[];
        vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
      }>;
    };

    const events = Array.isArray(data.events) ? data.events : [];
    const createdAt =
      events.find((e) => e.eventAction === 'registration')?.eventDate ?? null;
    const expiresAt =
      events.find((e) => e.eventAction === 'expiration')?.eventDate ?? null;

    let ageYears: number | null = null;
    if (createdAt) {
      const createdMs = Date.parse(createdAt);
      if (!Number.isNaN(createdMs)) {
        ageYears = Math.max(
          0,
          Number(((Date.now() - createdMs) / (1000 * 60 * 60 * 24 * 365.25)).toFixed(1)),
        );
      }
    }

    let registrar: string | null = null;
    const registrarEntity = (data.entities ?? []).find((ent) =>
      Array.isArray(ent.roles) ? ent.roles.includes('registrar') : false,
    );
    if (registrarEntity?.vcardArray && Array.isArray(registrarEntity.vcardArray[1])) {
      const fnEntry = registrarEntity.vcardArray[1].find((item) => item[0] === 'fn');
      if (fnEntry && typeof fnEntry[3] === 'string') {
        registrar = fnEntry[3];
      }
    }

    const statuses = Array.isArray(data.status) ? data.status.slice(0, 8) : [];
    const transferLocked = statuses.some((s) =>
      /transfer\s*prohibited/i.test(s),
    );

    return {
      available: true,
      registrar,
      createdAt,
      expiresAt,
      ageYears,
      statuses,
      transferLocked,
    };
  } catch (err) {
    return {
      available: false,
      registrar: null,
      createdAt: null,
      expiresAt: null,
      ageYears: null,
      statuses: [],
      transferLocked: false,
      error: err instanceof Error ? err.message : 'RDAP lookup timed out',
    };
  }
}

async function probeHttpToHttpsRedirect(domain: string): Promise<boolean | null> {
  try {
    const res = await fetch(`http://${domain}/`, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(4000),
      headers: { 'User-Agent': 'Aegis3D-SecurityScanner/1.0' },
    });
    try {
      await res.body?.cancel();
    } catch {
      // Ignore cancel error
    }
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location') ?? '';
      return /^https:\/\//i.test(loc);
    }
    return false;
  } catch {
    return null;
  }
}

async function probeTlsCertificate(domain: string, targetIp: string): Promise<TargetReconReport['tls']> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: targetIp,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() ?? null;
          const cipherInfo = socket.getCipher();
          const cipher = cipherInfo?.name ?? null;

          if (!cert || Object.keys(cert).length === 0) {
            socket.end();
            resolve({
              reachable: true,
              protocol,
              cipher,
              subject: null,
              issuer: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              serialNumber: null,
              fingerprint256: null,
              sans: [],
              error: 'No peer certificate presented.',
            });
            return;
          }

          const validFrom = cert.valid_from ?? null;
          const validTo = cert.valid_to ?? null;
          let daysRemaining: number | null = null;
          if (validTo) {
            const expiryMs = Date.parse(validTo);
            if (!Number.isNaN(expiryMs)) {
              daysRemaining = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
            }
          }

          const rawSan = cert.subjectaltname || '';
          const sans = rawSan
            .split(',')
            .map((entry) => entry.trim())
            .filter((entry) => entry.startsWith('DNS:'))
            .map((entry) => entry.slice(4).toLowerCase())
            .slice(0, 60);

          const issuerOrg = Array.isArray(cert.issuer?.O) ? cert.issuer.O[0] : cert.issuer?.O;
          const issuerCn = Array.isArray(cert.issuer?.CN) ? cert.issuer.CN[0] : cert.issuer?.CN;
          const subjectCn = Array.isArray(cert.subject?.CN) ? cert.subject.CN[0] : cert.subject?.CN;

          socket.end();
          resolve({
            reachable: true,
            protocol,
            cipher,
            subject: subjectCn ?? domain,
            issuer: [issuerOrg, issuerCn].filter(Boolean).join(' — ') || null,
            validFrom,
            validTo,
            daysRemaining,
            serialNumber: cert.serialNumber ?? null,
            fingerprint256: cert.fingerprint256 ?? null,
            sans,
          });
        } catch (err) {
          socket.destroy();
          resolve({
            reachable: false,
            protocol: null,
            cipher: null,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            serialNumber: null,
            fingerprint256: null,
            sans: [],
            error: err instanceof Error ? err.message : 'TLS inspection failed.',
          });
        }
      },
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        reachable: false,
        protocol: null,
        cipher: null,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        serialNumber: null,
        fingerprint256: null,
        sans: [],
        error: 'TLS handshake timed out on port 443.',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      resolve({
        reachable: false,
        protocol: null,
        cipher: null,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        serialNumber: null,
        fingerprint256: null,
        sans: [],
        error: err.message,
      });
    });
  });
}

async function probeHttpHeaders(domain: string): Promise<TargetReconReport['http']> {
  const start = Date.now();
  let currentUrl = `https://${domain}/`;

  const redirectPromise = probeHttpToHttpsRedirect(domain);

  try {
    let response: Response | null = null;
    for (let hop = 0; hop < 4; hop++) {
      const parsed = new URL(currentUrl);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        throw new Error('Blocked unsupported redirect protocol.');
      }
      const checkedHost = parseAndValidateDomain(parsed.hostname);
      await resolvePublicAddresses(checkedHost);

      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(6000),
        headers: {
          'User-Agent': 'Aegis3D-SecurityScanner/1.0 (+public-header-audit)',
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
        },
      });

      try {
        await res.body?.cancel();
      } catch {
        // Ignore stream cancellation noise
      }

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (location) {
          currentUrl = new URL(location, currentUrl).toString();
          continue;
        }
      }

      response = res;
      break;
    }

    if (!response) {
      throw new Error('Too many HTTP redirects while probing target.');
    }

    const headers = response.headers;
    const httpRedirectsToHttps = await redirectPromise;

    return {
      reachable: true,
      finalUrl: currentUrl,
      statusCode: response.status,
      responseTimeMs: Date.now() - start,
      httpRedirectsToHttps,
      serverBanner: headers.get('server'),
      poweredBy: headers.get('x-powered-by'),
      headers: {
        strictTransportSecurity: headers.get('strict-transport-security'),
        contentSecurityPolicy: headers.get('content-security-policy'),
        xFrameOptions: headers.get('x-frame-options'),
        xContentTypeOptions: headers.get('x-content-type-options'),
        referrerPolicy: headers.get('referrer-policy'),
        permissionsPolicy: headers.get('permissions-policy'),
        crossOriginOpenerPolicy: headers.get('cross-origin-opener-policy'),
      },
    };
  } catch (err) {
    const httpRedirectsToHttps = await redirectPromise;
    return {
      reachable: false,
      finalUrl: currentUrl,
      statusCode: null,
      responseTimeMs: Date.now() - start,
      httpRedirectsToHttps,
      serverBanner: null,
      poweredBy: null,
      headers: {
        strictTransportSecurity: null,
        contentSecurityPolicy: null,
        xFrameOptions: null,
        xContentTypeOptions: null,
        referrerPolicy: null,
        permissionsPolicy: null,
        crossOriginOpenerPolicy: null,
      },
      error: err instanceof Error ? err.message : 'HTTPS request failed.',
    };
  }
}

async function discoverCtSubdomains(
  domain: string,
  tlsSans: string[],
): Promise<TargetReconReport['subdomains']> {
  const unique = new Set<string>();
  const suffix = `.${domain}`;

  for (const san of tlsSans) {
    const cleaned = san.replace(/^\*\./, '').toLowerCase();
    if (cleaned === domain || cleaned.endsWith(suffix)) {
      unique.add(cleaned);
    }
  }

  let crtHit = false;
  let note: string | undefined;

  try {
    const res = await fetch(`https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`, {
      signal: AbortSignal.timeout(6500),
      headers: {
        Accept: 'application/json',
        'User-Agent': 'Aegis3D-CT-Discovery/1.0',
      },
    });

    if (res.ok) {
      const text = await res.text();
      if (text.length < 4_500_000 && text.trim().startsWith('[')) {
        const entries = JSON.parse(text) as Array<{ name_value?: string; common_name?: string }>;
        crtHit = true;
        for (const entry of entries) {
          const rawNames = `${entry.name_value ?? ''}\n${entry.common_name ?? ''}`.split('\n');
          for (const raw of rawNames) {
            const host = raw.trim().toLowerCase().replace(/^\*\./, '');
            if (
              host &&
              host !== domain &&
              host.endsWith(suffix) &&
              /^[a-z0-9.-]+$/.test(host) &&
              !host.includes('..')
            ) {
              unique.add(host);
            }
          }
          if (unique.size >= 90) break;
        }
      }
    } else {
      note = `crt.sh returned HTTP ${res.status}; showing verified TLS SAN entries.`;
    }
  } catch {
    note = 'crt.sh Certificate Transparency API timed out; showing verified TLS SAN entries.';
  }

  const sorted = Array.from(unique)
    .filter((h) => h !== domain)
    .sort((a, b) => a.length - b.length || a.localeCompare(b));

  return {
    source: crtHit ? (tlsSans.length > 0 ? 'combined' : 'crt.sh') : 'tls-san',
    items: sorted.slice(0, 60),
    totalDiscovered: sorted.length,
    note,
  };
}

async function resolveTargetGeo(ips: string[]): Promise<TargetGeoLocation[]> {
  const uniqueIps = Array.from(new Set(ips)).filter((ip) => !isPrivateOrReservedIp(ip)).slice(0, 6);
  if (uniqueIps.length === 0) return [];

  try {
    const res = await fetch(
      'http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,isp,as',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(uniqueIps),
        signal: AbortSignal.timeout(4800),
      },
    );
    if (res.ok) {
      const rows = (await res.json()) as Array<{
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

      const locations: TargetGeoLocation[] = [];
      for (const row of rows) {
        if (row.status === 'success' && typeof row.lat === 'number' && typeof row.lon === 'number' && row.query) {
          locations.push({
            ip: row.query,
            lat: row.lat,
            lon: row.lon,
            city: row.city || 'Unknown City',
            country: row.country || 'Unknown',
            countryCode: row.countryCode || 'XX',
            isp: row.isp || 'Unknown ISP',
            asn: row.as || 'Unknown ASN',
          });
        }
      }
      if (locations.length > 0) return locations;
    }
  } catch {
    // Fallback below
  }

  const fallbackResults = await Promise.allSettled(
    uniqueIps.slice(0, 3).map(async (ip) => {
      const r = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
        signal: AbortSignal.timeout(4500),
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
        ip,
        lat: d.latitude,
        lon: d.longitude,
        city: d.city || 'Unknown City',
        country: d.country || 'Unknown',
        countryCode: d.country_code || 'XX',
        isp: d.connection?.isp || d.connection?.org || 'Unknown ISP',
        asn: d.connection?.asn ? `AS${d.connection.asn}` : 'Unknown ASN',
      } satisfies TargetGeoLocation;
    }),
  );

  return fallbackResults
    .filter(
      (r): r is PromiseFulfilledResult<TargetGeoLocation | null> =>
        r.status === 'fulfilled' && r.value !== null,
    )
    .map((r) => r.value as TargetGeoLocation);
}

function buildPrecisionChecks(
  tlsInfo: TargetReconReport['tls'],
  httpInfo: TargetReconReport['http'],
  dnsInfo: TargetReconReport['dns'],
  ports: PortProbeResult[],
  rdap: RdapDomainInfo,
): { checks: SecurityCheckItem[]; score: number; grade: TargetReconReport['grade'] } {
  const checks: SecurityCheckItem[] = [];

  // 1. TLS Transport Protocol & Cipher (14 pts)
  const tlsModern = tlsInfo.protocol === 'TLSv1.3';
  const tlsAcceptable = tlsInfo.protocol === 'TLSv1.2';
  checks.push({
    id: 'tls-protocol',
    category: 'TLS',
    label: 'TLS Transport Protocol & Cipher',
    status: !tlsInfo.reachable ? 'fail' : tlsModern ? 'pass' : tlsAcceptable ? 'warn' : 'fail',
    value: tlsInfo.protocol ? `${tlsInfo.protocol} · ${tlsInfo.cipher ?? ''}`.trim() : 'Unavailable',
    detail: !tlsInfo.reachable
      ? tlsInfo.error || 'Port 443 TLS handshake failed.'
      : tlsModern
        ? `Negotiated ${tlsInfo.protocol} with modern forward-secret cipher ${tlsInfo.cipher ?? ''}.`
        : `Negotiated ${tlsInfo.protocol}. Enable TLSv1.3 to eliminate legacy key-exchange overhead.`,
    weight: 14,
    earned: !tlsInfo.reachable ? 0 : tlsModern ? 14 : tlsAcceptable ? 10 : 3,
  });

  // 2. X.509 Certificate Validity (10 pts)
  const days = tlsInfo.daysRemaining;
  const certValid = typeof days === 'number' && days > 21;
  const certSoon = typeof days === 'number' && days > 0 && days <= 21;
  checks.push({
    id: 'tls-expiry',
    category: 'TLS',
    label: 'X.509 Certificate Validity',
    status: certValid ? 'pass' : certSoon ? 'warn' : 'fail',
    value: typeof days === 'number' ? `${days} days remaining` : 'Not verified',
    detail:
      typeof days === 'number'
        ? `Issued by ${tlsInfo.issuer ?? 'Unknown CA'} · Expires ${tlsInfo.validTo ?? 'Unknown'}.`
        : 'Could not read peer X.509 certificate validity window.',
    weight: 10,
    earned: certValid ? 10 : certSoon ? 5 : 0,
  });

  // 3. HTTP -> HTTPS Automatic Redirect Enforcement (8 pts)
  const port80Open = ports.find((p) => p.port === 80)?.state === 'open';
  const redirectOk = httpInfo.httpRedirectsToHttps === true || !port80Open;
  checks.push({
    id: 'http-redirect',
    category: 'HTTP',
    label: 'HTTPS Transport Enforcement',
    status: redirectOk ? 'pass' : httpInfo.httpRedirectsToHttps === false ? 'fail' : 'warn',
    value:
      httpInfo.httpRedirectsToHttps === true
        ? 'HTTP 301/308 → HTTPS'
        : !port80Open
          ? 'Port 80 Closed (HTTPS-only)'
          : httpInfo.httpRedirectsToHttps === false
            ? 'Cleartext HTTP Allowed'
            : 'Unverified',
    detail:
      httpInfo.httpRedirectsToHttps === true
        ? 'Cleartext port 80 requests automatically redirect to encrypted HTTPS.'
        : !port80Open
          ? 'Cleartext HTTP port 80 is not exposed; traffic is restricted to HTTPS.'
          : 'Port 80 responds without forcing an immediate HTTPS redirect.',
    weight: 8,
    earned: redirectOk ? 8 : httpInfo.httpRedirectsToHttps === false ? 0 : 4,
  });

  // 4. HSTS Precision Check (12 pts)
  const hsts = httpInfo.headers.strictTransportSecurity;
  const maxAgeMatch = hsts?.match(/max-age=(\d+)/i);
  const maxAgeSec = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : 0;
  const hasIncludeSub = Boolean(hsts && /includeSubDomains/i.test(hsts));
  const hstsStrong = maxAgeSec >= 15_552_000; // >= 180 days
  checks.push({
    id: 'http-hsts',
    category: 'HTTP',
    label: 'Strict-Transport-Security (HSTS)',
    status: hstsStrong && hasIncludeSub ? 'pass' : hsts ? 'warn' : 'fail',
    value: hsts
      ? `max-age=${maxAgeSec}s${hasIncludeSub ? ' · includeSubDomains' : ''}`
      : 'Missing',
    detail:
      hsts ?? 'No HSTS header observed; first-visit browser sessions remain exposed to SSL stripping.',
    weight: 12,
    earned: hstsStrong && hasIncludeSub ? 12 : hstsStrong ? 10 : hsts ? 6 : 0,
  });

  // 5. Content-Security-Policy Strength (12 pts)
  const csp = httpInfo.headers.contentSecurityPolicy;
  const cspWeak = Boolean(csp && /'unsafe-eval'|'unsafe-inline'/i.test(csp));
  checks.push({
    id: 'http-csp',
    category: 'HTTP',
    label: 'Content-Security-Policy (CSP)',
    status: csp && !cspWeak ? 'pass' : csp ? 'warn' : 'fail',
    value: !csp ? 'Missing' : cspWeak ? 'Present (Relaxed Directives)' : 'Strict Policy Active',
    detail: csp
      ? `${cspWeak ? 'Contains unsafe-inline/unsafe-eval. ' : ''}${csp.slice(0, 110)}${csp.length > 110 ? '…' : ''}`
      : 'No CSP header detected; script injection and XSS blast radius are unrestricted.',
    weight: 12,
    earned: csp && !cspWeak ? 12 : csp ? 8 : 0,
  });

  // 6. Clickjacking & MIME Guard (8 pts)
  const xfo = httpInfo.headers.xFrameOptions;
  const xcto = httpInfo.headers.xContentTypeOptions;
  const hasFrameProtection = Boolean(xfo || (csp && /frame-ancestors/i.test(csp)));
  const hasNoSniff = xcto?.toLowerCase() === 'nosniff';
  checks.push({
    id: 'http-frame-nosniff',
    category: 'HTTP',
    label: 'Clickjacking & MIME Sniffing Guard',
    status: hasFrameProtection && hasNoSniff ? 'pass' : hasFrameProtection || hasNoSniff ? 'warn' : 'fail',
    value: `${hasFrameProtection ? 'Frame Guard' : 'No Frame Guard'} · ${hasNoSniff ? 'nosniff' : 'Sniff Open'}`,
    detail: `X-Frame-Options: ${xfo ?? 'none'} | X-Content-Type-Options: ${xcto ?? 'none'}`,
    weight: 8,
    earned: (hasFrameProtection ? 4 : 0) + (hasNoSniff ? 4 : 0),
  });

  // 7. Browser Isolation & Privacy Headers (8 pts)
  const refPol = httpInfo.headers.referrerPolicy;
  const permPol = httpInfo.headers.permissionsPolicy;
  const coop = httpInfo.headers.crossOriginOpenerPolicy;
  const privacyHits = [refPol, permPol, coop].filter(Boolean).length;
  checks.push({
    id: 'http-privacy',
    category: 'HTTP',
    label: 'Isolation & Privacy Headers',
    status: privacyHits >= 2 ? 'pass' : privacyHits === 1 ? 'warn' : 'fail',
    value: `${privacyHits}/3 configured`,
    detail: `Referrer-Policy: ${refPol ?? 'none'} | Permissions-Policy: ${permPol ? 'set' : 'none'} | COOP: ${coop ?? 'none'}`,
    weight: 8,
    earned: privacyHits === 3 ? 8 : privacyHits === 2 ? 7 : privacyHits === 1 ? 4 : 0,
  });

  // 8. Email Spoofing Controls: SPF Strictness + DMARC Policy (10 pts)
  const hasSpf = Boolean(dnsInfo.spf);
  const spfStrict = Boolean(dnsInfo.spf && /[-~]all\b/i.test(dnsInfo.spf));
  const hasDmarc = Boolean(dnsInfo.dmarc);
  const dmarcEnforced = Boolean(dnsInfo.dmarc && /p=(reject|quarantine)/i.test(dnsInfo.dmarc));
  checks.push({
    id: 'dns-email-auth',
    category: 'DNS',
    label: 'Email Spoofing Controls (SPF & DMARC)',
    status: spfStrict && dmarcEnforced ? 'pass' : hasSpf || hasDmarc ? 'warn' : 'fail',
    value: `${hasSpf ? (spfStrict ? 'SPF Strict' : 'SPF Weak') : 'No SPF'} · ${hasDmarc ? (dmarcEnforced ? 'DMARC Enforced' : 'DMARC p=none') : 'No DMARC'}`,
    detail: dnsInfo.dmarc ?? dnsInfo.spf ?? 'Neither SPF nor DMARC TXT records were found.',
    weight: 10,
    earned: (spfStrict ? 4 : hasSpf ? 2 : 0) + (dmarcEnforced ? 6 : hasDmarc ? 3 : 0),
  });

  // 9. Certificate Authority Authorization (6 pts)
  const hasCaa = dnsInfo.caa.length > 0;
  checks.push({
    id: 'dns-caa',
    category: 'DNS',
    label: 'Certificate Authority Authorization (CAA)',
    status: hasCaa ? 'pass' : 'warn',
    value: hasCaa ? `${dnsInfo.caa.length} CA policy record${dnsInfo.caa.length > 1 ? 's' : ''}` : 'Unrestricted',
    detail: hasCaa
      ? dnsInfo.caa.slice(0, 3).join(', ')
      : 'No CAA records found; any public Certificate Authority can issue certificates for this domain.',
    weight: 6,
    earned: hasCaa ? 6 : 2,
  });

  // 10. Domain Hijack Lock & Registration Standing via Live RDAP (6 pts)
  checks.push({
    id: 'rdap-lock',
    category: 'Domain',
    label: 'Registrar Transfer Lock (RDAP)',
    status: !rdap.available ? 'warn' : rdap.transferLocked ? 'pass' : 'warn',
    value: !rdap.available
      ? 'RDAP Unavailable'
      : rdap.transferLocked
        ? `Transfer Locked · ${rdap.ageYears !== null ? `${rdap.ageYears}y old` : 'Verified'}`
        : 'Unlocked / Unverified',
    detail: rdap.available
      ? `Registrar: ${rdap.registrar ?? 'Undisclosed'} · Statuses: ${rdap.statuses.slice(0, 3).join(', ') || 'None'}`
      : rdap.error || 'TLD registry did not return RDAP status flags.',
    weight: 6,
    earned: !rdap.available ? 4 : rdap.transferLocked ? 6 : 2,
  });

  // 11. Exposed Edge Ports & Server Fingerprinting Hygiene (6 pts)
  const sshOpen = ports.find((p) => p.port === 22)?.state === 'open';
  const leaksPoweredBy = Boolean(httpInfo.poweredBy);
  const leaksVersion = Boolean(httpInfo.serverBanner && /\d+\.\d+/.test(httpInfo.serverBanner));
  const openCount = ports.filter((p) => p.state === 'open').length;
  checks.push({
    id: 'exposure-hygiene',
    category: 'Exposure',
    label: 'Edge Port & Banner Hygiene',
    status: !sshOpen && !leaksPoweredBy && !leaksVersion ? 'pass' : sshOpen ? 'fail' : 'warn',
    value: `${openCount} open probed port${openCount === 1 ? '' : 's'}${sshOpen ? ' · SSH Exposed' : ''}`,
    detail: sshOpen
      ? 'SSH port 22 is reachable on the public web edge IP alongside HTTP/HTTPS.'
      : !leaksPoweredBy && !leaksVersion
        ? 'No SSH exposure on web edge and no software version strings leaked in HTTP headers.'
        : `Banner discloses stack details (${httpInfo.serverBanner ?? ''} ${httpInfo.poweredBy ?? ''}).`.trim(),
    weight: 6,
    earned: !sshOpen && !leaksPoweredBy && !leaksVersion ? 6 : sshOpen ? 1 : 3,
  });

  const score = Math.min(
    100,
    Math.max(
      0,
      checks.reduce((sum, item) => sum + item.earned, 0),
    ),
  );

  const grade: TargetReconReport['grade'] =
    score >= 92
      ? 'A+'
      : score >= 82
        ? 'A'
        : score >= 70
          ? 'B'
          : score >= 56
            ? 'C'
            : score >= 40
              ? 'D'
              : 'F';

  return { checks, score, grade };
}

export async function runLiveDomainRecon(rawDomain: string): Promise<TargetReconReport> {
  const start = Date.now();
  const domain = parseAndValidateDomain(rawDomain);
  const { ipv4, ipv6 } = await resolvePublicAddresses(domain);

  const primaryIp = ipv4[0] ?? ipv6[0];

  const [mxRes, nsRes, txtRes, dmarcRes, caaRes, tlsInfo, httpInfo, geoLocations, ports, rdap] =
    await Promise.all([
      dns.resolveMx(domain).catch(() => []),
      dns.resolveNs(domain).catch(() => []),
      dns.resolveTxt(domain).catch(() => []),
      dns.resolveTxt(`_dmarc.${domain}`).catch(() => []),
      dns.resolveCaa(domain).catch(() => []),
      probeTlsCertificate(domain, primaryIp),
      probeHttpHeaders(domain),
      resolveTargetGeo(ipv4),
      probePublicServicePorts(primaryIp),
      probeRdapRegistration(domain),
    ]);

  const txtFlat = txtRes.map((chunks) => chunks.join('')).slice(0, 24);
  const dmarcFlat = dmarcRes.map((chunks) => chunks.join(''));
  const spf = txtFlat.find((record) => record.toLowerCase().startsWith('v=spf1')) ?? null;
  const dmarc = dmarcFlat.find((record) => record.toLowerCase().startsWith('v=dmarc1')) ?? null;

  const caaStrings = caaRes
    .map((entry) => {
      const value = entry.issue || entry.issuewild || entry.iodef || '';
      return value ? `${entry.critical ? 'critical ' : ''}${value}` : '';
    })
    .filter(Boolean);

  const dnsInfo: TargetReconReport['dns'] = {
    a: ipv4.slice(0, 12),
    aaaa: ipv6.slice(0, 8),
    mx: mxRes
      .map((m) => ({ exchange: m.exchange, priority: m.priority }))
      .sort((a, b) => a.priority - b.priority)
      .slice(0, 8),
    ns: nsRes.slice(0, 8),
    txt: txtFlat,
    caa: caaStrings.slice(0, 8),
    spf,
    dmarc,
  };

  const subdomains = await discoverCtSubdomains(domain, tlsInfo.sans);
  const { checks, score, grade } = buildPrecisionChecks(tlsInfo, httpInfo, dnsInfo, ports, rdap);

  return {
    domain,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - start,
    score,
    grade,
    checks,
    dns: dnsInfo,
    tls: tlsInfo,
    http: httpInfo,
    ports,
    rdap,
    subdomains,
    geoLocations,
  };
}
