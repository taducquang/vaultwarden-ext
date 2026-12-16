import { webcrypto } from 'node:crypto';
import {
  b64encode,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptBytes,
  encryptString,
  stretchMasterKey,
  symKeyFromBytes,
  symKeyToBytes,
  type SymKey,
} from '../../src/shared/crypto';
import { fetchImpl } from '../../src/shared/api';
import { KdfType, type KdfConfig } from '../../src/shared/types';

export function pascalize(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(pascalize);
  if (v && typeof v === 'object') {
    const o: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) o[k[0].toUpperCase() + k.slice(1)] = pascalize(val);
    return o;
  }
  return v;
}

export type FailMode = 'none' | 'network' | '503';

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** In-memory Vaultwarden speaking the real wire format (PascalCase), used through the real api.ts. */
export class FakeVaultwarden {
  readonly url = 'https://vault.test';
  userId = '11111111-2222-3333-4444-555555555555';
  userKey: SymKey = symKeyFromBytes(webcrypto.getRandomValues(new Uint8Array(64)));
  protectedKey = '';
  expectedHash = '';
  validAccess = new Set<string>();
  refreshToken = '';
  counter = 0;
  ciphers: Record<string, unknown>[] = [];
  folders: Record<string, unknown>[] = [];
  failMode: FailMode = 'none';
  refreshRejectsWith: 400 | 401 | null = null;
  twoFactorCode: string | null = null;
  expiresIn = 3600;
  calls = { refresh: 0, sync: 0, token: 0, create: 0, update: 0, del: 0 };
  lastBodies: Record<string, unknown> = {};
  extraProfile: Record<string, unknown> = {};

  constructor(public email: string, public password: string, public kdf: KdfConfig) {}

  static async create(opts: { email?: string; password?: string; kdf?: KdfConfig } = {}) {
    const kdf = opts.kdf ?? { kdf: KdfType.PBKDF2, iterations: 1000 };
    const s = new FakeVaultwarden(opts.email ?? 'User@Example.com', opts.password ?? 'correct horse', kdf);
    const mk = await deriveMasterKey(s.password, s.email, kdf);
    s.expectedHash = await deriveMasterPasswordHash(mk, s.password);
    s.protectedKey = await encryptBytes(symKeyToBytes(s.userKey), stretchMasterKey(mk));
    return s;
  }

  async addLogin(o: { id: string; name: string; username?: string; password?: string; totp?: string; uri?: string; match?: number | null; folderId?: string | null; extra?: Record<string, unknown> }) {
    const k = this.userKey;
    const encName = await encryptString(o.name, k);
    const login = {
      username: o.username ? await encryptString(o.username, k) : null,
      password: o.password ? await encryptString(o.password, k) : null,
      totp: o.totp ? await encryptString(o.totp, k) : null,
      uris: o.uri ? [{ uri: await encryptString(o.uri, k), match: o.match ?? null }] : [],
      passwordRevisionDate: '2024-01-01T00:00:00Z',
    };
    this.ciphers.push({
      id: o.id,
      type: 1,
      organizationId: null,
      folderId: o.folderId ?? null,
      favorite: false,
      name: encName,
      notes: null,
      login,
      // Real Vaultwarden Cipher::to_json includes a legacy `data` object in sync responses.
      data: { ...login, name: encName, notes: null, fields: [], passwordHistory: [] },
      deletedDate: null,
      ...(o.extra ?? {}),
    });
  }

  newAccess() {
    const t = `access-${++this.counter}`;
    this.validAccess.add(t);
    return t;
  }

  /** Server forgets access tokens only (refresh still works). */
  expireAccessTokens() {
    this.validAccess.clear();
  }

  /** Server revokes the whole session. */
  revokeSession(status: 400 | 401 = 400) {
    this.validAccess.clear();
    this.refreshToken = 'revoked';
    this.refreshRejectsWith = status;
  }

  install() {
    fetchImpl.fn = (input, init) => this.handle(String(input), init ?? {});
  }

  async handle(url: string, init: RequestInit): Promise<Response> {
    if (this.failMode === 'network') throw new TypeError('Failed to fetch');
    if (this.failMode === '503') return json(503, { message: 'unavailable' });
    const u = new URL(url);
    const path = u.pathname;
    const method = (init.method ?? 'GET').toUpperCase();
    const auth = (init.headers as Record<string, string> | undefined)?.Authorization;
    const authed = () => !!auth && this.validAccess.has(auth.replace('Bearer ', ''));

    if (path === '/identity/accounts/prelogin') {
      return json(200, { Kdf: this.kdf.kdf, KdfIterations: this.kdf.iterations, KdfMemory: this.kdf.memory ?? null, KdfParallelism: this.kdf.parallelism ?? null });
    }
    if (path === '/identity/connect/token') {
      const form = new URLSearchParams(String(init.body));
      this.lastBodies.token = Object.fromEntries(form);
      if (form.get('grant_type') === 'password') {
        this.calls.token++;
        const headers = init.headers as Record<string, string>;
        if (headers['Auth-Email'] !== Buffer.from(form.get('username')!).toString('base64url')) return json(400, { error: 'bad Auth-Email' });
        if (form.get('password') !== this.expectedHash) {
          return json(400, { error: 'invalid_grant', error_description: 'invalid_username_or_password', ErrorModel: { Message: 'Username or password is incorrect. Try again.' } });
        }
        if (this.twoFactorCode && form.get('twoFactorToken') !== this.twoFactorCode) {
          return json(400, { error: 'invalid_grant', error_description: 'Two factor required.', TwoFactorProviders: [0, 1], TwoFactorProviders2: { 0: null, 1: { Email: 'u***@example.com' } } });
        }
        this.refreshToken = `refresh-${++this.counter}`;
        return json(200, {
          access_token: this.newAccess(), expires_in: this.expiresIn, token_type: 'Bearer', refresh_token: this.refreshToken,
          Key: this.protectedKey, PrivateKey: null, Kdf: this.kdf.kdf, KdfIterations: this.kdf.iterations,
        });
      }
      if (form.get('grant_type') === 'refresh_token') {
        this.calls.refresh++;
        if (this.refreshRejectsWith) return json(this.refreshRejectsWith, { error: 'invalid_grant', error_description: 'Invalid refresh token' });
        if (form.get('refresh_token') !== this.refreshToken) return json(400, { error: 'invalid_grant' });
        this.refreshToken = `refresh-${++this.counter}`;
        return json(200, { access_token: this.newAccess(), expires_in: this.expiresIn, token_type: 'Bearer', refresh_token: this.refreshToken });
      }
    }
    if (path === '/api/sync') {
      this.calls.sync++;
      if (!authed()) return json(401, {});
      return json(200, pascalize({ profile: { id: this.userId, key: this.protectedKey, privateKey: null, organizations: [], ...this.extraProfile }, ciphers: this.ciphers, folders: this.folders }));
    }
    const validateCipherBody = (body: Record<string, unknown>): Response | null => {
      // Vaultwarden 1.37+ requires `encryptedFor` matching the acting user UUID (Rocket returns 422 if missing/invalid).
      if (body.encryptedFor !== this.userId) {
        return json(422, {
          error: {
            code: 422,
            reason: 'Unprocessable Entity',
            description: 'The request was well-formed but was unable to be followed due to semantic errors.',
          },
        });
      }
      // Vaultwarden 1.38+/main defines CipherData.data as Option<String>; an object fails Rocket deserialization with 422.
      if (body.data !== undefined && body.data !== null && typeof body.data !== 'string') {
        return json(422, {
          error: {
            code: 422,
            reason: 'Unprocessable Entity',
            description: 'The request was well-formed but was unable to be followed due to semantic errors.',
          },
        });
      }
      return null;
    };
    if (path === '/api/ciphers' && method === 'POST') {
      this.calls.create++;
      if (!authed()) return json(401, {});
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      this.lastBodies.create = body;
      const err = validateCipherBody(body);
      if (err) return err;
      const saved = { ...body, id: `new-${++this.counter}`, object: 'cipher' };
      this.ciphers.push(saved);
      return json(200, pascalize(saved));
    }
    const m = /^\/api\/ciphers\/([^/]+)(\/delete)?$/.exec(path);
    if (m && method === 'PUT') {
      if (!authed()) return json(401, {});
      const idx = this.ciphers.findIndex((c) => c.id === m[1]);
      if (idx < 0) return json(404, { message: 'not found' });
      if (m[2]) {
        this.calls.del++;
        this.ciphers.splice(idx, 1);
        return json(200, {});
      }
      this.calls.update++;
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      this.lastBodies.update = body;
      const err = validateCipherBody(body);
      if (err) return err;
      this.ciphers[idx] = { ...body, id: m[1] };
      return json(200, pascalize(this.ciphers[idx]));
    }
    return json(404, { message: `no route ${method} ${path}` });
  }
}

export { b64encode };
