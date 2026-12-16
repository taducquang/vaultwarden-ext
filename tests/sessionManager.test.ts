import { beforeEach, describe, expect, it } from 'vitest';
import { SessionManager } from '../src/background/sessionManager';
import { api, VaultTwoFactorRequiredError, VaultAuthError } from '../src/shared/api';
import { b64urlEncodeString, decryptString, symKeyFromB64, encryptString } from '../src/shared/crypto';
import { MemoryKvStore, Storage } from '../src/shared/storage';
import { KdfType, type LoginInput, type RawCipher } from '../src/shared/types';
import { FakeVaultwarden } from './helpers/fakeServer';

let server: FakeVaultwarden;
let kv: MemoryKvStore;
let clock: number;

const makeManager = () => new SessionManager({ api, storage: new Storage(kv), now: () => clock, deviceType: 2, deviceName: 'test' });
const login = (sm: SessionManager, password = server.password) =>
  sm.login({ serverUrl: server.url + '/', email: ' User@example.com ', masterPassword: password });

beforeEach(async () => {
  clock = 1_000_000;
  kv = new MemoryKvStore();
  server = await FakeVaultwarden.create();
  await server.addLogin({ id: 'a', name: 'GitHub', username: 'octo', password: 'pw1', uri: 'https://github.com', totp: 'JBSWY3DPEHPK3PXP' });
  await server.addLogin({ id: 'b', name: 'Google', username: 'g@x.io', password: 'pw2', uri: 'https://accounts.google.com' });
  server.folders.push({ id: 'f1', name: await encryptString('Work', server.userKey) });
  server.install();
});

describe('login', () => {
  it('derives keys, signs in, decrypts and caches the vault', async () => {
    const sm = makeManager();
    await login(sm);
    const st = await sm.getPublicState();
    expect(st).toMatchObject({ status: 'unlocked', email: 'user@example.com', serverUrl: server.url, loginCount: 2, offline: false });
    expect(sm.getLogin('a')).toMatchObject({ name: 'GitHub', username: 'octo', password: 'pw1', totp: 'JBSWY3DPEHPK3PXP' });
    expect(sm.getVault().folders).toEqual([{ id: 'f1', name: 'Work' }]);
    const body = server.lastBodies.token as Record<string, string>;
    expect(body).toMatchObject({ grant_type: 'password', client_id: 'browser', scope: 'api offline_access', username: 'user@example.com', deviceType: '2' });
    expect(body.deviceIdentifier).toMatch(/^[0-9a-f-]{36}$/);
    expect(body.password).toBe(server.expectedHash); // hash, never the raw password
    expect(JSON.stringify([...kv.data.entries()])).not.toContain(server.password);
  });

  it('works with Argon2id accounts', async () => {
    server = await FakeVaultwarden.create({ kdf: { kdf: KdfType.Argon2id, iterations: 2, memory: 8, parallelism: 1 } });
    await server.addLogin({ id: 'z', name: 'Z', uri: 'https://z.io' });
    server.install();
    const sm = makeManager();
    await login(sm);
    expect(sm.getLogin('z')?.name).toBe('Z');
  });

  it('rejects a wrong master password without creating a session', async () => {
    const sm = makeManager();
    await expect(login(sm, 'wrong')).rejects.toBeInstanceOf(VaultAuthError);
    expect((await sm.getPublicState()).status).toBe('logged_out');
    expect(await new Storage(kv).getSession()).toBeNull();
  });

  it('asks for a 2FA code, then signs in with it', async () => {
    server.twoFactorCode = '123456';
    const sm = makeManager();
    const err = await login(sm).catch((e) => e);
    expect(err).toBeInstanceOf(VaultTwoFactorRequiredError);
    expect(err.providers).toEqual([0, 1]);
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password, twoFactorCode: '123456', twoFactorProvider: 0 });
    expect((await sm.getPublicState()).status).toBe('unlocked');
    expect(server.lastBodies.token).toMatchObject({ twoFactorToken: '123456', twoFactorProvider: '0' });
  });

  it('keeps the same device identifier across logins', async () => {
    const sm = makeManager();
    await login(sm);
    const first = (server.lastBodies.token as Record<string, string>).deviceIdentifier;
    await sm.logout();
    await login(sm);
    expect((server.lastBodies.token as Record<string, string>).deviceIdentifier).toBe(first);
  });
});

describe('persistent session (no more password prompts)', () => {
  it('stays unlocked after a service-worker restart without asking for the password', async () => {
    await login(makeManager());
    const restarted = makeManager(); // fresh instance, same storage
    await restarted.hydrate();
    expect(restarted.isUnlocked()).toBe(true);
    expect(restarted.getLogin('b')?.password).toBe('pw2');
    expect(await restarted.sync()).toBe(true);
    expect(server.calls.token).toBe(1); // password flow ran exactly once
  });

  it('transparently refreshes an expired access token', async () => {
    await login(makeManager());
    clock += 3600 * 1000 + 5000; // past expiry
    const sm = makeManager();
    expect(await sm.sync()).toBe(true);
    expect(server.calls.refresh).toBe(1);
    expect(sm.isUnlocked()).toBe(true);
    expect((await sm.getPublicState()).tokenExpiresAt).toBeGreaterThan(clock);
  });

  it('refreshes proactively shortly before expiry', async () => {
    await login(makeManager());
    clock += 3600 * 1000 - 30_000; // 30 s left (< 60 s skew)
    const sm = makeManager();
    await sm.sync();
    expect(server.calls.refresh).toBe(1);
  });

  it('refreshes and retries when the server answers 401', async () => {
    const sm = makeManager();
    await login(sm);
    server.expireAccessTokens();
    expect(await sm.sync()).toBe(true);
    expect(server.calls.refresh).toBe(1);
    expect(server.calls.sync).toBe(3); // login sync + rejected + retried
    expect(sm.isUnlocked()).toBe(true);
  });

  it('single-flights concurrent 401s into ONE refresh', async () => {
    const sm = makeManager();
    await login(sm);
    server.expireAccessTokens();
    const results = await Promise.all([sm.sync(), sm.sync(), sm.sync(), sm.sync()]);
    expect(results).toEqual([true, true, true, true]);
    expect(server.calls.refresh).toBe(1);
    expect(sm.isUnlocked()).toBe(true);
  });

  it('locks ONLY when the server rejects the refresh token (400 invalid_grant)', async () => {
    const sm = makeManager();
    await login(sm);
    server.revokeSession(400);
    await expect(sm.sync()).rejects.toBeInstanceOf(VaultAuthError);
    const st = await sm.getPublicState();
    expect(st.status).toBe('server_rejected');
    expect(st.statusReason).toMatch(/revoked/i);
    expect(st.email).toBe('user@example.com'); // so the UI can pre-fill it
    const session = await new Storage(kv).getSession();
    expect(session).toMatchObject({ accessToken: '', refreshToken: '', userSymKeyB64: '' });
    expect(sm.getLogins()).toEqual([]);
    expect((await new Storage(kv).getVault()).logins).toEqual([]);
    // survives a restart too
    const again = makeManager();
    await again.hydrate();
    expect(again.isUnlocked()).toBe(false);
  });

  it('also locks on 401 from the token endpoint', async () => {
    const sm = makeManager();
    await login(sm);
    server.revokeSession(401);
    await expect(sm.sync()).rejects.toBeInstanceOf(VaultAuthError);
    expect((await sm.getPublicState()).status).toBe('server_rejected');
  });

  it.each(['network', '503'] as const)('stays unlocked with the cached vault when the server is unreachable (%s)', async (mode) => {
    const sm = makeManager();
    await login(sm);
    clock += 3600 * 1000 + 5000; // even with an expired token
    server.failMode = mode;
    expect(await sm.sync()).toBe(false);
    const st = await sm.getPublicState();
    expect(st.status).toBe('unlocked');
    expect(st.offline).toBe(true);
    expect(sm.getLogin('a')?.password).toBe('pw1');
    // and recovers when the server is back
    server.failMode = 'none';
    expect(await sm.sync()).toBe(true);
    expect((await sm.getPublicState()).offline).toBe(false);
  });

  it('does not wipe anything on a mere refresh outage', async () => {
    const sm = makeManager();
    await login(sm);
    clock += 3600 * 1000 + 5000;
    server.failMode = '503';
    await sm.sync();
    const session = await new Storage(kv).getSession();
    expect(session!.refreshToken).not.toBe('');
    expect(session!.userSymKeyB64).not.toBe('');
  });

  it('logout wipes everything', async () => {
    const sm = makeManager();
    await login(sm);
    await sm.logout();
    expect((await sm.getPublicState()).status).toBe('logged_out');
    expect(await new Storage(kv).getSession()).toBeNull();
    expect(sm.getLogins()).toEqual([]);
  });
});

describe('add / edit / delete', () => {
  const input = (over: Partial<LoginInput> = {}): LoginInput => ({
    name: 'New', username: 'me', password: 'secret', totp: '', notes: 'hello', uris: [{ uri: 'https://new.example', match: null }], folderId: 'f1', favorite: false, ...over,
  });

  it('creates an encrypted item the server cannot read', async () => {
    const sm = makeManager();
    await login(sm);
    const saved = await sm.saveLogin(input());
    expect(saved.id).toMatch(/^new-/);
    expect(sm.getLogin(saved.id)).toMatchObject({ name: 'New', username: 'me', password: 'secret', folderId: 'f1' });
    expect((server.lastBodies.create as Record<string, unknown>).encryptedFor).toBe(server.userId);
    const sent = JSON.stringify(server.lastBodies.create);
    expect(sent).not.toContain('secret');
    expect(sent).not.toContain('new.example');
    const key = symKeyFromB64((await new Storage(kv).getSession())!.userSymKeyB64);
    const stored = server.ciphers.find((c) => c.id === saved.id) as RawCipher;
    expect(await decryptString(stored.login!.password!, key)).toBe('secret');
  });

  it('edits in place and preserves fields the UI does not know about', async () => {
    await server.addLogin({ id: 'x', name: 'Keep', username: 'u', password: 'p', uri: 'https://keep.io', extra: { fields: [{ name: 'k', value: 'v', type: 0 }], reprompt: 1 } });
    server.install();
    const sm = makeManager();
    await login(sm);
    const before = sm.getLogin('x')!;
    await sm.saveLogin({ ...before, password: 'changed' });
    expect(server.calls.update).toBe(1);
    const sent = server.lastBodies.update as Record<string, unknown>;
    expect(sent.fields).toEqual([{ name: 'k', value: 'v', type: 0 }]);
    expect(sent.reprompt).toBe(1);
    expect((sent.login as Record<string, unknown>).passwordRevisionDate).toBe('2024-01-01T00:00:00Z');
    expect(sm.getLogin('x')).toMatchObject({ password: 'changed', username: 'u' });
    expect(sm.getLogins().filter((l) => l.id === 'x')).toHaveLength(1);
  });

  it('deletes (moves to trash) and drops the item locally', async () => {
    const sm = makeManager();
    await login(sm);
    await sm.deleteLogin('a');
    expect(server.calls.del).toBe(1);
    expect(sm.getLogin('a')).toBeUndefined();
    expect((await new Storage(kv).getVault()).rawCiphers.a).toBeUndefined();
  });

  it('saving after an expired token still works (refresh + retry)', async () => {
    const sm = makeManager();
    await login(sm);
    server.expireAccessTokens();
    await sm.saveLogin(input());
    expect(server.calls.refresh).toBe(1);
    expect(server.calls.create).toBe(2); // rejected, then retried
  });

  it('recovers userId for legacy persisted sessions without forcing re-login (JWT sub or sync fallback)', async () => {
    const sm = makeManager();
    await login(sm);

    // 1. Legacy session without userId, with a JWT access token containing `sub`
    const storage = new Storage(kv);
    const stored = (await storage.getSession())!;
    const jwt = `${b64urlEncodeString('{"alg":"RS256"}')}.${b64urlEncodeString(JSON.stringify({ sub: server.userId }))}.sig`;
    server.validAccess.add(jwt);
    await storage.setSession({ ...stored, userId: undefined, accessToken: jwt });

    const fromJwt = makeManager();
    const saved1 = await fromJwt.saveLogin(input({ name: 'Via JWT' }));
    expect(saved1.name).toBe('Via JWT');
    expect((await storage.getSession())!.userId).toBe(server.userId);

    // 2. Legacy session without userId and non-JWT token -> falls back to syncing profile.id
    const stored2 = (await storage.getSession())!;
    await storage.setSession({ ...stored2, userId: undefined, accessToken: stored.accessToken });
    const syncsBefore = server.calls.sync;
    const fromSync = makeManager();
    const saved2 = await fromSync.saveLogin(input({ name: 'Via Sync' }));
    expect(saved2.name).toBe('Via Sync');
    expect(server.calls.sync).toBe(syncsBefore + 1);
    expect((await storage.getSession())!.userId).toBe(server.userId);
  });

  it('refuses to operate while locked', async () => {
    const sm = makeManager();
    await expect(sm.saveLogin(input())).rejects.toThrow(/locked/);
  });
});
