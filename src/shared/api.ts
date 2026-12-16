import { b64urlEncodeString } from './crypto';
import type { KdfConfig, RawCipher, RawFolder } from './types';
import { KdfType } from './types';

/** Server explicitly rejected credentials / token (HTTP 401, invalid_grant, invalid_token). */
export class VaultAuthError extends Error {
  constructor(message: string, public status = 401) {
    super(message);
    this.name = 'VaultAuthError';
  }
}

export class VaultTwoFactorRequiredError extends Error {
  constructor(public providers: number[]) {
    super('Two-factor authentication required');
    this.name = 'VaultTwoFactorRequiredError';
  }
}

/** Offline, DNS failure, timeout, HTTP 5xx. Never invalidates the session. */
export class VaultNetworkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultNetworkError';
  }
}

/** Any other API error (4xx other than auth). */
export class VaultApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
    this.name = 'VaultApiError';
  }
}

// ---------- JSON casing helpers ----------
export function normalizeKeys<T = unknown>(value: unknown): T {
  if (Array.isArray(value)) return value.map((v) => normalizeKeys(v)) as T;
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const nk = k.length > 0 ? k[0].toLowerCase() + k.slice(1) : k;
      out[nk] = normalizeKeys(v);
    }
    return out as T;
  }
  return value as T;
}

export function pick<T = unknown>(obj: Record<string, unknown> | null | undefined, pascal: string, camel: string): T | undefined {
  if (!obj) return undefined;
  if (pascal in obj) return obj[pascal] as T;
  return obj[camel] as T | undefined;
}

// ---------- low-level fetch ----------
export const fetchImpl = { fn: (...args: Parameters<typeof fetch>) => fetch(...args) };

const TIMEOUT_MS = 20000;

export function cleanServerUrl(url: string): string {
  let s = url.trim();
  if (!s) return '';
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    // Strip hash fragments (e.g. https://vw.xn--yia.net/#/login) and query params
    let pathname = u.pathname.replace(/\/+$/, '');
    pathname = pathname.replace(/\/(login|lock|vault|register)$/i, '');
    return `${u.origin}${pathname}`;
  } catch {
    return s.replace(/[#?].*$/, '').replace(/\/+$/, '');
  }
}

async function request(url: string, init: RequestInit): Promise<Response> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetchImpl.fn(url, { ...init, signal: ctrl.signal });
    return res;
  } catch (e) {
    throw new VaultNetworkError(e instanceof Error ? e.message : 'Network error');
  } finally {
    clearTimeout(timer);
  }
}

function isHtmlText(text: string): boolean {
  return /^\s*<!doctype\s+html\b|^\s*<html\b/i.test(text);
}

async function readJson(res: Response): Promise<{ json: Record<string, unknown>; isHtml: boolean }> {
  const text = await res.text();
  if (!text) return { json: {}, isHtml: false };
  try {
    const parsed = JSON.parse(text);
    return {
      json: parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {},
      isHtml: false,
    };
  } catch {
    if (isHtmlText(text)) {
      return {
        json: {
          message: `Server returned an HTML page instead of Vaultwarden JSON (HTTP ${res.status}). Check that Server URL is your Vaultwarden root URL (e.g. https://vault.example.com) and is not blocked by a reverse-proxy login or firewall.`,
        },
        isHtml: true,
      };
    }
    return { json: { message: text.slice(0, 200) }, isHtml: false };
  }
}

function errMessage(body: Record<string, unknown>, fallback: string): string {
  const model = (body.ErrorModel ?? body.errorModel) as Record<string, unknown> | undefined;
  const validation = (model?.ValidationErrors ?? model?.validationErrors) as Record<string, unknown> | undefined;
  if (validation && typeof validation === 'object') {
    const first = Object.values(validation).flat().find((v) => typeof v === 'string' && v.trim()) as string | undefined;
    if (first) return first;
  }
  const modelMsg = (model?.Message as string) ?? (model?.message as string);
  if (modelMsg) return modelMsg;
  const desc = (body.error_description ?? body.ErrorDescription ?? body.message ?? body.Message) as string | undefined;
  if (desc) return desc;
  const errObj = body.error && typeof body.error === 'object' ? (body.error as Record<string, unknown>) : undefined;
  const rocketMsg = (errObj?.description as string) ?? (errObj?.reason as string);
  return rocketMsg || fallback;
}

function authHeaders(accessToken: string, json = false): Record<string, string> {
  const h: Record<string, string> = { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' };
  if (json) h['Content-Type'] = 'application/json';
  return h;
}

async function authedJson(
  serverUrl: string,
  path: string,
  accessToken: string,
  method: string,
  body?: unknown,
): Promise<Record<string, unknown>> {
  const res = await request(`${cleanServerUrl(serverUrl)}${path}`, {
    method,
    headers: authHeaders(accessToken, body !== undefined),
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) throw new VaultAuthError('Access token rejected', 401);
  if (res.status >= 500) throw new VaultNetworkError(`Server error ${res.status}`);
  const { json, isHtml } = await readJson(res);
  if (isHtml) throw new VaultNetworkError(errMessage(json, `Unexpected HTML response (${res.status})`));
  if (!res.ok) throw new VaultApiError(errMessage(json, `Request failed (${res.status})`), res.status);
  return json;
}

// ---------- API ----------
export async function prelogin(serverUrl: string, email: string): Promise<KdfConfig> {
  const base = cleanServerUrl(serverUrl);
  const body = JSON.stringify({ email });
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  let res = await request(`${base}/identity/accounts/prelogin`, { method: 'POST', headers, body });
  if (res.status === 404) res = await request(`${base}/api/accounts/prelogin`, { method: 'POST', headers, body });
  if (res.status >= 500) throw new VaultNetworkError(`Server error ${res.status}`);
  const { json, isHtml } = await readJson(res);
  if (!res.ok || isHtml) throw new VaultApiError(errMessage(json, `Prelogin failed (${res.status})`), res.status);
  const kdf = Number(pick(json, 'Kdf', 'kdf') ?? KdfType.PBKDF2) as KdfType;
  return {
    kdf,
    iterations: Number(pick(json, 'KdfIterations', 'kdfIterations') ?? 600000),
    memory: pick<number | null>(json, 'KdfMemory', 'kdfMemory') ?? undefined,
    parallelism: pick<number | null>(json, 'KdfParallelism', 'kdfParallelism') ?? undefined,
  };
}

export async function sendEmailTwoFactor(
  serverUrl: string,
  email: string,
  masterPasswordHash: string,
): Promise<void> {
  const base = cleanServerUrl(serverUrl);
  const res = await request(`${base}/api/two-factor/send-email-login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ email, masterPasswordHash }),
  });
  if (res.status >= 500) throw new VaultNetworkError(`Server error ${res.status}`);
  if (!res.ok) {
    const { json } = await readJson(res);
    throw new VaultApiError(errMessage(json, `Could not send email verification code (${res.status})`), res.status);
  }
}

export interface TokenResponse {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  /** Encrypted user symmetric key (only present on password login) */
  key?: string;
  privateKey?: string;
}

function parseToken(json: Record<string, unknown>): TokenResponse {
  return {
    accessToken: String(json.access_token),
    refreshToken: String(json.refresh_token ?? ''),
    expiresIn: Number(json.expires_in ?? 3600),
    key: (pick<string>(json, 'Key', 'key') as string | undefined) ?? undefined,
    privateKey: (pick<string>(json, 'PrivateKey', 'privateKey') as string | undefined) ?? undefined,
  };
}

export interface LoginParams {
  serverUrl: string;
  email: string;
  masterPasswordHash: string;
  deviceIdentifier: string;
  deviceName: string;
  deviceType: number;
  twoFactorToken?: string;
  twoFactorProvider?: number;
}

export async function loginWithPassword(p: LoginParams): Promise<TokenResponse> {
  const form = new URLSearchParams({
    grant_type: 'password',
    username: p.email,
    password: p.masterPasswordHash,
    scope: 'api offline_access',
    client_id: 'browser',
    deviceType: String(p.deviceType),
    deviceIdentifier: p.deviceIdentifier,
    deviceName: p.deviceName,
    devicePushToken: '',
  });
  if (p.twoFactorToken) {
    form.set('twoFactorToken', p.twoFactorToken);
    form.set('twoFactorProvider', String(p.twoFactorProvider ?? 0));
    form.set('twoFactorRemember', '1');
  }
  const res = await request(`${cleanServerUrl(p.serverUrl)}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      'Auth-Email': b64urlEncodeString(p.email),
      'Device-Type': String(p.deviceType),
    },
    body: form.toString(),
  });
  if (res.status >= 500) throw new VaultNetworkError(`Server error ${res.status}`);
  const { json, isHtml } = await readJson(res);
  if (isHtml) throw new VaultApiError(errMessage(json, `Unexpected HTML response (${res.status})`), res.status);
  if (!res.ok) {
    const rawProviders = pick<unknown>(json, 'TwoFactorProviders', 'twoFactorProviders');
    const providers2 = pick<Record<string, unknown>>(json, 'TwoFactorProviders2', 'twoFactorProviders2');
    const list = Array.isArray(rawProviders)
      ? rawProviders.map((x) => Number(x))
      : providers2 && typeof providers2 === 'object'
        ? Object.keys(providers2).map((x) => Number(x))
        : [];
    const valid = list.filter((n) => Number.isFinite(n));
    if (valid.length > 0) {
      throw new VaultTwoFactorRequiredError(valid);
    }
    throw new VaultAuthError(errMessage(json, 'Login failed. Check your email and master password.'), res.status);
  }
  return parseToken(json);
}

export async function refreshAccessToken(serverUrl: string, refreshToken: string): Promise<TokenResponse> {
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: 'browser',
    refresh_token: refreshToken,
  });
  const res = await request(`${cleanServerUrl(serverUrl)}/identity/connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: form.toString(),
  });
  if (res.status >= 500) throw new VaultNetworkError(`Server error ${res.status}`);
  const { json, isHtml } = await readJson(res);
  // HTML on refresh (e.g. captive portal / reverse-proxy login) is a network issue, never wipe vault!
  if (isHtml) throw new VaultNetworkError(errMessage(json, `Unexpected HTML response (${res.status})`));
  if (!res.ok) {
    // 400 invalid_grant / 401: the server told us the session is gone.
    if (res.status === 400 || res.status === 401 || res.status === 403) {
      throw new VaultAuthError(errMessage(json, 'Session rejected by server'), res.status);
    }
    throw new VaultApiError(errMessage(json, `Token refresh failed (${res.status})`), res.status);
  }
  const t = parseToken(json);
  // Some servers omit a new refresh token; keep the old one.
  if (!t.refreshToken) t.refreshToken = refreshToken;
  return t;
}

export interface SyncResponse {
  profile: {
    id?: string;
    key?: string;
    privateKey?: string;
    organizations: Array<{ id: string; key: string }>;
  };
  ciphers: RawCipher[];
  folders: RawFolder[];
}

export async function syncVault(serverUrl: string, accessToken: string): Promise<SyncResponse> {
  const json = await authedJson(serverUrl, '/api/sync?excludeDomains=true', accessToken, 'GET');
  const n = normalizeKeys<{
    profile?: { id?: string; key?: string; privateKey?: string; organizations?: Array<{ id: string; key: string }> };
    ciphers?: RawCipher[];
    folders?: RawFolder[];
  }>(json);
  return {
    profile: {
      id: n.profile?.id,
      key: n.profile?.key,
      privateKey: n.profile?.privateKey,
      organizations: n.profile?.organizations ?? [],
    },
    ciphers: n.ciphers ?? [],
    folders: n.folders ?? [],
  };
}

export async function createCipher(serverUrl: string, accessToken: string, payload: Record<string, unknown>): Promise<RawCipher> {
  const json = await authedJson(serverUrl, '/api/ciphers', accessToken, 'POST', payload);
  return normalizeKeys<RawCipher>(json);
}

export async function updateCipher(serverUrl: string, accessToken: string, id: string, payload: Record<string, unknown>): Promise<RawCipher> {
  const json = await authedJson(serverUrl, `/api/ciphers/${encodeURIComponent(id)}`, accessToken, 'PUT', payload);
  return normalizeKeys<RawCipher>(json);
}

/** Soft-delete (moves to trash). */
export async function deleteCipher(serverUrl: string, accessToken: string, id: string): Promise<void> {
  await authedJson(serverUrl, `/api/ciphers/${encodeURIComponent(id)}/delete`, accessToken, 'PUT');
}

export const api = {
  prelogin,
  sendEmailTwoFactor,
  loginWithPassword,
  refreshAccessToken,
  syncVault,
  createCipher,
  updateCipher,
  deleteCipher,
};
export type VaultApi = typeof api;
