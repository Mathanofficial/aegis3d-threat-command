import dns from 'node:dns/promises';
import net from 'node:net';

const DOMAIN_REGEX =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const GITHUB_SEGMENT_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;

const BLOCKED_SUFFIXES = [
  '.local',
  '.internal',
  '.localhost',
  '.arpa',
  '.lan',
  '.home',
  '.localdomain',
];

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback,
 * link-local, multicast, or cloud-metadata network block.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  const version = net.isIP(trimmed);
  if (version === 0) return true;

  if (version === 4) {
    const parts = trimmed.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b, c] = parts;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true;
    return false;
  }

  if (trimmed === '::' || trimmed === '::1') return true;
  if (trimmed.startsWith('::ffff:')) {
    const mapped = trimmed.slice('::ffff:'.length);
    if (net.isIP(mapped) === 4) {
      return isPrivateOrReservedIp(mapped);
    }
    return true;
  }
  const firstSegment = trimmed.split(':')[0] || '0';
  const firstVal = Number.parseInt(firstSegment, 16);
  if (Number.isNaN(firstVal)) return true;
  if ((firstVal & 0xfe00) === 0xfc00) return true;
  if ((firstVal & 0xffc0) === 0xfe80) return true;
  if ((firstVal & 0xff00) === 0xff00) return true;
  if (trimmed.startsWith('2001:db8:')) return true;
  return false;
}

/**
 * Normalizes and validates a user-supplied domain or URL string into a
 * verified public FQDN safe for outbound reconnaissance probes.
 */
export function parseAndValidateDomain(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 260) {
    throw new Error('Please enter a valid public domain name (e.g. github.com).');
  }

  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    let parsed: URL;
    try {
      parsed = new URL(candidate);
    } catch {
      throw new Error('Invalid URL syntax. Enter a public domain like cloudflare.com.');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Only HTTP/HTTPS hostnames are supported.');
    }
    candidate = parsed.hostname;
  } else {
    candidate = candidate.split('/')[0].split(':')[0];
  }

  candidate = candidate.toLowerCase().replace(/\.$/, '');

  if (!candidate || candidate === 'localhost' || net.isIP(candidate) !== 0) {
    throw new Error('Enter a public domain name (raw IP addresses and localhost are blocked).');
  }

  if (BLOCKED_SUFFIXES.some((suffix) => candidate.endsWith(suffix))) {
    throw new Error('Private or local network domains cannot be scanned.');
  }

  if (candidate.length > 253 || !DOMAIN_REGEX.test(candidate)) {
    throw new Error('Invalid domain format. Use a standard hostname such as nasa.gov.');
  }

  return candidate;
}

/**
 * Resolves a validated domain and verifies that every returned address is a
 * public routable IP, preventing private-network access and DNS rebinding.
 */
export async function resolvePublicAddresses(domain: string): Promise<{
  ipv4: string[];
  ipv6: string[];
}> {
  const [v4Result, v6Result] = await Promise.allSettled([
    dns.resolve4(domain),
    dns.resolve6(domain),
  ]);

  const ipv4 = v4Result.status === 'fulfilled' ? v4Result.value : [];
  const ipv6 = v6Result.status === 'fulfilled' ? v6Result.value : [];

  if (ipv4.length === 0 && ipv6.length === 0) {
    throw new Error(`DNS resolution returned no A or AAAA records for ${domain}.`);
  }

  for (const ip of [...ipv4, ...ipv6]) {
    if (isPrivateOrReservedIp(ip)) {
      throw new Error(`Target ${domain} resolves to a restricted private or loopback network address.`);
    }
  }

  return { ipv4, ipv6 };
}

/**
 * Sanitizes free-text identifiers like package names for OSV queries.
 */
export function validatePackageQuery(packageName: string, ecosystem: string): {
  packageName: string;
  ecosystem: string;
} {
  const cleanPkg = packageName.trim();
  if (!cleanPkg || cleanPkg.length > 140 || !/^[a-zA-Z0-9@._/:-]+$/.test(cleanPkg)) {
    throw new Error('Enter a valid package name (e.g. express, lodash, django, openssl).');
  }

  const allowedEcosystems = new Set(['npm', 'PyPI', 'Go', 'Maven', 'NuGet', 'crates.io', 'Packagist']);
  if (!allowedEcosystems.has(ecosystem)) {
    throw new Error('Unsupported package ecosystem selected.');
  }

  return { packageName: cleanPkg, ecosystem };
}

/**
 * Safely parses a GitHub repository specifier ("owner/repo" or "https://github.com/owner/repo")
 * into strictly validated owner and repo path segments.
 */
export function parseGitHubRepoInput(rawInput: string): { owner: string; repo: string } {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 260) {
    throw new Error('Enter a public GitHub repository (e.g. expressjs/express).');
  }

  let pathStr = trimmed;
  if (/^https?:\/\//i.test(pathStr)) {
    let parsed: URL;
    try {
      parsed = new URL(pathStr);
    } catch {
      throw new Error('Invalid GitHub repository URL.');
    }
    if (parsed.hostname.toLowerCase() !== 'github.com' && parsed.hostname.toLowerCase() !== 'www.github.com') {
      throw new Error('Only public github.com repositories are supported.');
    }
    pathStr = parsed.pathname.replace(/^\/+/, '');
  }

  const segments = pathStr.replace(/\.git$/i, '').split('/').filter(Boolean);
  if (segments.length < 2) {
    throw new Error('Use owner/repo format (for example: expressjs/express or pallets/flask).');
  }

  const [owner, repo] = segments;
  if (
    !GITHUB_SEGMENT_REGEX.test(owner) ||
    !GITHUB_SEGMENT_REGEX.test(repo) ||
    owner.includes('..') ||
    repo.includes('..')
  ) {
    throw new Error('Repository owner or name contains invalid characters.');
  }

  return { owner, repo };
}
