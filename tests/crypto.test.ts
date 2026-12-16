import * as nodeCrypto from 'node:crypto';
import { createCipheriv, createHash, createHmac, generateKeyPairSync, pbkdf2Sync, publicEncrypt, constants, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  b64decode,
  b64encode,
  b64urlEncodeString,
  decryptCipher,
  decryptProtectedSymmetricKey,
  decryptRsaKey,
  decryptString,
  decryptToBytes,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptBytes,
  encryptLoginPayload,
  encryptString,
  extractUserIdFromJwt,
  stretchMasterKey,
  symKeyFromBytes,
  symKeyToBytes,
  type SymKey,
} from '../src/shared/crypto';
import { CipherType, KdfType, type RawCipher } from '../src/shared/types';

const randKey = (): SymKey => symKeyFromBytes(new Uint8Array(randomBytes(64)));

describe('master key derivation', () => {
  it('PBKDF2: salt is the trimmed, lower-cased email', async () => {
    const mk = await deriveMasterKey('pässword', '  Foo@Example.COM ', { kdf: KdfType.PBKDF2, iterations: 5000 });
    const expected = pbkdf2Sync(Buffer.from('pässword'), Buffer.from('foo@example.com'), 5000, 32, 'sha256');
    expect(Buffer.from(mk).equals(expected)).toBe(true);
  });

  it('master password hash = PBKDF2(masterKey as password, master password as salt, 1 iteration)', async () => {
    const mk = await deriveMasterKey('hunter2', 'a@b.c', { kdf: KdfType.PBKDF2, iterations: 1000 });
    const hash = await deriveMasterPasswordHash(mk, 'hunter2');
    const expected = pbkdf2Sync(Buffer.from(mk), Buffer.from('hunter2'), 1, 32, 'sha256').toString('base64');
    expect(hash).toBe(expected);
  });

  // node:crypto.argon2Sync needs Node >= 24.7; it is our independent reference implementation.
  const argon2Sync = (nodeCrypto as unknown as { argon2Sync?: (alg: string, p: Record<string, unknown>) => Buffer }).argon2Sync;
  it.skipIf(!argon2Sync)('Argon2id: salt is SHA-256(email), memory is MiB', async () => {
    const kdf = { kdf: KdfType.Argon2id, iterations: 2, memory: 8, parallelism: 2 };
    const mk = await deriveMasterKey('secret', 'Foo@Example.com', kdf);
    const emailSalt = createHash('sha256').update('foo@example.com').digest();
    const expected = argon2Sync!('argon2id', {
      message: Buffer.from('secret'),
      nonce: emailSalt,
      parallelism: 2,
      tagLength: 32,
      memory: 8 * 1024,
      passes: 2,
    });
    expect(Buffer.from(mk).equals(expected)).toBe(true);
  });
});

describe('key stretching', () => {
  it('uses HKDF-expand only: HMAC(masterKey, info || 0x01)', () => {
    const mk = new Uint8Array(randomBytes(32));
    const k = stretchMasterKey(mk);
    const exp = (info: string) => createHmac('sha256', mk).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest();
    expect(Buffer.from(k.enc).equals(exp('enc'))).toBe(true);
    expect(Buffer.from(k.mac!).equals(exp('mac'))).toBe(true);
  });
});

describe('EncString', () => {
  it('type 2 round-trips and has the 2.iv|ct|mac format', async () => {
    const key = randKey();
    const s = await encryptString('héllo wörld 🔐', key);
    expect(s).toMatch(/^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/);
    expect(await decryptString(s, key)).toBe('héllo wörld 🔐');
  });

  it('uses a fresh IV for every encryption', async () => {
    const key = randKey();
    expect(await encryptString('same', key)).not.toBe(await encryptString('same', key));
  });

  it('rejects tampered ciphertext and wrong keys (MAC check)', async () => {
    const key = randKey();
    const s = await encryptString('secret', key);
    const [iv, ct, mac] = s.slice(2).split('|');
    const flipped = b64decode(ct);
    flipped[0] ^= 1;
    await expect(decryptString(`2.${iv}|${b64encode(flipped)}|${mac}`, key)).rejects.toThrow(/MAC/);
    await expect(decryptString(s, randKey())).rejects.toThrow(/MAC/);
  });

  it('decrypts legacy type 0 (AES-CBC, no MAC)', async () => {
    const key = randKey();
    const iv = randomBytes(16);
    const c = createCipheriv('aes-256-cbc', Buffer.from(key.enc), iv);
    const ct = Buffer.concat([c.update('legacy'), c.final()]);
    expect(await decryptString(`0.${iv.toString('base64')}|${ct.toString('base64')}`, key)).toBe('legacy');
  });

  it('unwraps the protected user key with the stretched master key', async () => {
    const mk = await deriveMasterKey('pw', 'a@b.c', { kdf: KdfType.PBKDF2, iterations: 1000 });
    const stretched = stretchMasterKey(mk);
    const userKey = randKey();
    const protectedKey = await encryptBytes(symKeyToBytes(userKey), stretched);
    const out = await decryptProtectedSymmetricKey(protectedKey, stretched);
    expect(Buffer.from(symKeyToBytes(out)).equals(Buffer.from(symKeyToBytes(userKey)))).toBe(true);
  });
});

describe('RSA organisation keys', () => {
  it('unwraps an org key encrypted with RSA-OAEP (SHA-1, type 4)', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pkcs8 = new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' }));
    const orgKey = randKey();
    const enc = publicEncrypt({ key: publicKey, oaepHash: 'sha1', padding: constants.RSA_PKCS1_OAEP_PADDING }, Buffer.from(symKeyToBytes(orgKey)));
    const out = await decryptRsaKey(`4.${enc.toString('base64')}`, pkcs8);
    expect(Buffer.from(symKeyToBytes(out)).equals(Buffer.from(symKeyToBytes(orgKey)))).toBe(true);
  });
});

describe('cipher (de)serialisation', () => {
  const login = async (key: SymKey, extra: Partial<RawCipher> = {}): Promise<RawCipher> => ({
    id: 'c1',
    type: CipherType.Login,
    name: await encryptString('GitHub', key),
    notes: await encryptString('n', key),
    login: {
      username: await encryptString('octo', key),
      password: await encryptString('p@ss', key),
      totp: await encryptString('JBSWY3DPEHPK3PXP', key),
      uris: [{ uri: await encryptString('https://github.com', key), match: 1 }],
    },
    ...extra,
  });

  it('decrypts a login', async () => {
    const key = randKey();
    const d = await decryptCipher(await login(key), key);
    expect(d).toMatchObject({ id: 'c1', name: 'GitHub', username: 'octo', password: 'p@ss', totp: 'JBSWY3DPEHPK3PXP', notes: 'n' });
    expect(d!.uris).toEqual([{ uri: 'https://github.com', match: 1 }]);
  });

  it('skips trashed items and non-login types', async () => {
    const key = randKey();
    expect(await decryptCipher(await login(key, { deletedDate: '2024-01-01' }), key)).toBeNull();
    expect(await decryptCipher(await login(key, { type: 2 }), key)).toBeNull();
  });

  it('decrypts with a per-item cipher key', async () => {
    const userKey = randKey();
    const itemKey = randKey();
    const raw = await login(itemKey, { key: await encryptBytes(symKeyToBytes(itemKey), userKey) });
    expect((await decryptCipher(raw, userKey))!.password).toBe('p@ss');
  });

  it('decrypts organisation items with the org key, and skips them without it', async () => {
    const userKey = randKey();
    const orgKey = randKey();
    const raw = await login(orgKey, { organizationId: 'org1' });
    expect((await decryptCipher(raw, userKey, { org1: orgKey }))!.name).toBe('GitHub');
    expect(await decryptCipher(raw, userKey, {})).toBeNull();
  });

  it('encryptLoginPayload round-trips, includes encryptedFor, strips legacy sync data object, and preserves unknown fields on edit', async () => {
    const key = randKey();
    const existing = await login(key, {
      fields: [{ name: 'x' }],
      reprompt: 1,
      attachments: [{ id: 'att1', fileName: '2.a|b|c' }],
      data: { name: 'legacy-object', username: 'legacy' },
    });
    (existing.login as Record<string, unknown>).passwordRevisionDate = '2024-01-01';
    const payload = await encryptLoginPayload(
      { id: 'c1', name: 'GitHub 2', username: 'octo2', password: 'new', totp: '', notes: '', uris: [{ uri: ' https://gh.io ', match: null }], folderId: 'f1', favorite: true },
      existing,
      key,
      {},
      'user-uuid-123',
    );
    expect(payload.encryptedFor).toBe('user-uuid-123');
    expect(payload.data).toBeUndefined();
    expect(payload.attachments).toBeUndefined();
    expect(payload.fields).toEqual([{ name: 'x' }]);
    expect(payload.reprompt).toBe(1);
    expect((payload.login as Record<string, unknown>).passwordRevisionDate).toBe('2024-01-01');
    expect(payload.notes).toBeNull();
    const back = await decryptCipher(payload as unknown as RawCipher, key);
    expect(back).toMatchObject({ name: 'GitHub 2', username: 'octo2', password: 'new', totp: '', folderId: 'f1', favorite: true });
    expect(back!.uris[0].uri).toBe('https://gh.io');
  });

  it('extractUserIdFromJwt decodes unpadded base64url sub claims and rejects invalid tokens', () => {
    const header = b64urlEncodeString(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const payload = b64urlEncodeString(JSON.stringify({ sub: '11111111-2222-3333-4444-555555555555', email: 'u@x.io' }));
    expect(extractUserIdFromJwt(`${header}.${payload}.sig`)).toBe('11111111-2222-3333-4444-555555555555');
    expect(extractUserIdFromJwt('not-a-jwt')).toBeUndefined();
    expect(extractUserIdFromJwt('a.!!!.c')).toBeUndefined();
  });

  it('decryptToBytes rejects unsupported types', async () => {
    await expect(decryptToBytes('9.abc|def', randKey())).rejects.toThrow(/Unsupported/);
  });
});

