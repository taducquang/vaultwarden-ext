import { UriMatchType, type DecryptedLogin } from './types';

const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob', 'mil']);

export interface ParsedUrl {
  href: string;
  protocol: string;
  hostname: string;
  host: string;
  isIp: boolean;
}

export function parseUrl(raw: string): ParsedUrl | null {
  let s = raw.trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s) || /^[^/]+:\d+(\/|$)/.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const hostname = u.hostname.toLowerCase();
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':');
    return { href: u.href, protocol: u.protocol, hostname, host: u.host.toLowerCase(), isIp };
  } catch {
    return null;
  }
}

export function baseDomain(hostname: string): string {
  if (hostname === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) return hostname;
  const parts = hostname.split('.');
  if (parts.length <= 2) return hostname;
  const tld = parts[parts.length - 1];
  const sld = parts[parts.length - 2];
  if (tld.length === 2 && SECOND_LEVEL.has(sld)) return parts.slice(-3).join('.');
  return parts.slice(-2).join('.');
}

// Lower number = better match
const RANK: Record<number, number> = {
  [UriMatchType.Exact]: 0,
  [UriMatchType.Host]: 1,
  [UriMatchType.StartsWith]: 2,
  [UriMatchType.BaseDomain]: 3,
  [UriMatchType.RegEx]: 4,
};

/** Returns the match rank for a single URI against a tab URL, or null if no match. */
export function matchUri(loginUri: string, matchType: UriMatchType | null, tabUrl: string): number | null {
  const type = matchType ?? UriMatchType.BaseDomain;
  if (type === UriMatchType.Never) return null;
  const tab = parseUrl(tabUrl);
  if (!tab) return null;

  if (type === UriMatchType.RegEx) {
    try {
      return new RegExp(loginUri, 'i').test(tab.href) ? RANK[type] : null;
    } catch {
      return null;
    }
  }
  if (type === UriMatchType.StartsWith) {
    return tab.href.toLowerCase().startsWith(loginUri.trim().toLowerCase()) ? RANK[type] : null;
  }
  const lu = parseUrl(loginUri);
  if (!lu) return null;
  if (type === UriMatchType.Exact) {
    return lu.href.replace(/\/$/, '') === tab.href.replace(/\/$/, '') ? RANK[type] : null;
  }
  if (type === UriMatchType.Host) {
    return lu.host === tab.host ? RANK[type] : null;
  }
  // BaseDomain
  return baseDomain(lu.hostname) === baseDomain(tab.hostname) ? RANK[type] : null;
}

export function matchLogins(logins: DecryptedLogin[], tabUrl: string): DecryptedLogin[] {
  const scored: Array<{ login: DecryptedLogin; rank: number }> = [];
  for (const login of logins) {
    let best: number | null = null;
    for (const u of login.uris) {
      const r = matchUri(u.uri, u.match, tabUrl);
      if (r !== null && (best === null || r < best)) best = r;
    }
    if (best !== null) scored.push({ login, rank: best });
  }
  scored.sort((a, b) => {
    if (a.rank !== b.rank) return a.rank - b.rank;
    if (a.login.favorite !== b.login.favorite) return a.login.favorite ? -1 : 1;
    return a.login.name.localeCompare(b.login.name);
  });
  return scored.map((s) => s.login);
}
