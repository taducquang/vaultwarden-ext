import { UriMatchType, type DecryptedLogin } from './types';

const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob', 'mil']);

export interface ParsedUrl {
  href: string;
  protocol: string;
  hostname: string;
  host: string;
  pathname: string;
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
    return {
      href: u.href,
      protocol: u.protocol,
      hostname,
      host: u.host.toLowerCase(),
      pathname: u.pathname,
      isIp,
    };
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

function trimSlash(s: string): string {
  return s.replace(/\/+$/, '');
}

function stripWww(hostname: string): string {
  return hostname.startsWith('www.') ? hostname.slice(4) : hostname;
}

/**
 * Specificity offset in [0..16] (lower = closer match to the tab URL).
 * Ensures e.g. https://vw.xn--yia.net/ outranks https://other.xn--yia.net/
 * even when both use the default BaseDomain match mode.
 */
function urlSpecificity(lu: ParsedUrl, tab: ParsedUrl): number {
  if (trimSlash(lu.href).toLowerCase() === trimSlash(tab.href).toLowerCase()) return 0;
  if (lu.host === tab.host) {
    const protoPenalty = lu.protocol === tab.protocol ? 0 : 1;
    const lp = trimSlash(lu.pathname).toLowerCase();
    const tp = trimSlash(tab.pathname).toLowerCase();
    if (lp) {
      if (tp === lp) return 2 + protoPenalty;
      if (tp.startsWith(lp + '/')) return 4 + protoPenalty;
      return 8 + protoPenalty;
    }
    return 6 + protoPenalty;
  }
  if (lu.hostname === tab.hostname) return 10;
  if (stripWww(lu.hostname) === stripWww(tab.hostname)) return 12;
  return 16;
}

// Base tier per configured match type (non-overlapping ranges so explicit rules stay ordered)
const TIER: Record<number, number> = {
  [UriMatchType.Exact]: 0,
  [UriMatchType.Host]: 10,
  [UriMatchType.StartsWith]: 20,
  [UriMatchType.BaseDomain]: 30,
  [UriMatchType.RegEx]: 60,
};

/** Returns the match rank for a single URI against a tab URL, or null if no match. */
export function matchUri(loginUri: string, matchType: UriMatchType | null, tabUrl: string): number | null {
  const type = matchType ?? UriMatchType.BaseDomain;
  if (type === UriMatchType.Never) return null;
  const tab = parseUrl(tabUrl);
  if (!tab) return null;

  if (type === UriMatchType.RegEx) {
    try {
      return new RegExp(loginUri, 'i').test(tab.href) ? TIER[type] : null;
    } catch {
      return null;
    }
  }
  if (type === UriMatchType.StartsWith) {
    const rawLower = loginUri.trim().toLowerCase();
    if (!rawLower) return null;
    const lu = parseUrl(loginUri);
    const tabLower = tab.href.toLowerCase();
    let ok = tabLower.startsWith(rawLower);
    if (!ok && lu) {
      const norm = rawLower.endsWith('/') ? lu.href : trimSlash(lu.href);
      ok = tabLower.startsWith(norm.toLowerCase());
    }
    return ok ? TIER[type] + (lu ? Math.min(urlSpecificity(lu, tab), 9) : 6) : null;
  }
  const lu = parseUrl(loginUri);
  if (!lu) return null;
  if (type === UriMatchType.Exact) {
    return trimSlash(lu.href).toLowerCase() === trimSlash(tab.href).toLowerCase() ? TIER[type] : null;
  }
  if (type === UriMatchType.Host) {
    return lu.host === tab.host ? TIER[type] + urlSpecificity(lu, tab) : null;
  }
  // BaseDomain
  return baseDomain(lu.hostname) === baseDomain(tab.hostname) ? TIER[type] + urlSpecificity(lu, tab) : null;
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
