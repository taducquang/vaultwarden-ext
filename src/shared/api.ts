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
  let u = url.trim().replace(/\/+$/, '');
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  return u;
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

async function readJson(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return { message: text.slice(0, 200) };
  }
}

function errMessage(body: Record<string, unknown>, fallback: string): string {
  const desc = (body.error_description ?? body.ErrorDescription ?? body.message ?? body.Message) as string | undefined;
  const model = (body.ErrorModel ?? body.errorModel) as Record<string, unknown> | undefined;
  return (model?.Message as string) ?? (model?.message as string) ?? desc ?? fallback;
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
  const json = await readJson(res);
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
  const json = await readJson(res);
  if (!res.ok) throw new VaultApiError(errMessage(json, `Prelogin failed (${res.status})`), res.status);
  const kdf = Number(pick(json, 'Kdf', 'kdf') ?? KdfType.PBKDF2) as KdfType;
  return {
    kdf,
    iterations: Number(pick(json, 'KdfIterations', 'kdfIterations') ?? 600000),
    memory: pick<number | null>(json, 'KdfMemory', 'kdfMemory') ?? undefined,
    parallelism: pick<number | null>(json, 'KdfParallelism', 'kdfParallelism') ?? undefined,
  };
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
  const json = await readJson(res);
  if (!res.ok) {
    const providers = (pick<unknown>(json, 'TwoFactorProviders', 'twoFactorProviders') ?? null) as unknown;
    if (Array.isArray(providers) && providers.length > 0) {
      throw new VaultTwoFactorRequiredError(providers.map((x) => Number(x)));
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
  const json = await readJson(res);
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
    profile?: { key?: string; privateKey?: string; organizations?: Array<{ id: string; key: string }> };
    ciphers?: RawCipher[];
    folders?: RawFolder[];
  }>(json);
  return {
    profile: {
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
  loginWithPassword,
  refreshAccessToken,
  syncVault,
  createCipher,
  updateCipher,
  deleteCipher,
};
export type VaultApi = typeof api;
