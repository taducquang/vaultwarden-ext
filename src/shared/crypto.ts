import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';
import { argon2id } from '@noble/hashes/argon2';
import {
  CipherType,
  KdfType,
  UriMatchType,
  type DecryptedFido2Credential,
  type DecryptedFolder,
  type DecryptedLogin,
  type KdfConfig,
  type LoginInput,
  type RawCipher,
  type RawFido2Credential,
  type RawFolder,
} from './types';

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

/** Coerce to a plain ArrayBuffer-backed view (satisfies strict WebCrypto typings). */
function bs(b: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(b) as Uint8Array<ArrayBuffer>;
}

export interface SymKey {
  enc: Uint8Array; // 32 bytes
  mac: Uint8Array | null; // 32 bytes (null = legacy AES-CBC only)
}

// ---------- base64 helpers ----------
export function b64encode(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function b64decode(str: string): Uint8Array {
  const clean = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = clean.padEnd(clean.length + ((4 - (clean.length % 4)) % 4), '=');
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Best-effort extraction of the user UUID (`sub` claim) from a Bitwarden/Vaultwarden JWT access token. */
export function extractUserIdFromJwt(token: string): string | undefined {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return undefined;
  try {
    const payload = JSON.parse(dec.decode(b64decode(parts[1]))) as Record<string, unknown>;
    return typeof payload.sub === 'string' && payload.sub.trim() ? payload.sub.trim() : undefined;
  } catch {
    return undefined;
  }
}

export function b64urlEncodeString(s: string): string {
  return b64encode(enc.encode(s)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function concat(...arrs: Uint8Array[]): Uint8Array {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------- key derivation ----------
export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

async function pbkdf2(password: Uint8Array, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', bs(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: bs(salt), iterations },
    key,
    256,
  );
  return new Uint8Array(bits);
}

export async function deriveMasterKey(password: string, email: string, kdf: KdfConfig): Promise<Uint8Array> {
  const emailBytes = enc.encode(normalizeEmail(email));
  const pw = enc.encode(password);
  if (kdf.kdf === KdfType.Argon2id) {
    const salt = sha256(emailBytes);
    return argon2id(pw, salt, {
      t: kdf.iterations,
      m: (kdf.memory ?? 64) * 1024,
      p: kdf.parallelism ?? 4,
      dkLen: 32,
    });
  }
  return pbkdf2(pw, emailBytes, kdf.iterations);
}

export async function deriveMasterPasswordHash(masterKey: Uint8Array, password: string): Promise<string> {
  const hash = await pbkdf2(masterKey, enc.encode(password), 1);
  return b64encode(hash);
}

/** Bitwarden "HKDF expand" only (no extract): HMAC(prk, info || 0x01). */
export function stretchMasterKey(masterKey: Uint8Array): SymKey {
  const expand = (info: string) => hmac(sha256, masterKey, concat(enc.encode(info), new Uint8Array([1])));
  return { enc: expand('enc'), mac: expand('mac') };
}

// ---------- symmetric key (de)serialisation ----------
export function symKeyFromBytes(bytes: Uint8Array): SymKey {
  if (bytes.length === 64) return { enc: bytes.slice(0, 32), mac: bytes.slice(32, 64) };
  if (bytes.length === 32) return { enc: bytes.slice(0, 32), mac: null };
  throw new Error(`Invalid symmetric key length: ${bytes.length}`);
}

export function symKeyToBytes(key: SymKey): Uint8Array {
  return key.mac ? concat(key.enc, key.mac) : key.enc;
}

export function symKeyToB64(key: SymKey): string {
  return b64encode(symKeyToBytes(key));
}

export function symKeyFromB64(b64: string): SymKey {
  return symKeyFromBytes(b64decode(b64));
}

// ---------- AES-CBC / HMAC (EncString types 0 and 2) ----------
async function aesCbc(mode: 'encrypt' | 'decrypt', keyBytes: Uint8Array, iv: Uint8Array, data: Uint8Array) {
  const key = await subtle.importKey('raw', bs(keyBytes), { name: 'AES-CBC' }, false, [mode]);
  const out = await subtle[mode]({ name: 'AES-CBC', iv: bs(iv) }, key, bs(data));
  return new Uint8Array(out);
}

export function parseEncString(s: string): { type: number; parts: string[] } {
  const m = /^(\d+)\.(.*)$/s.exec(s);
  if (!m) {
    // legacy: no prefix. Infer from number of parts.
    const parts = s.split('|');
    return { type: parts.length === 3 ? 2 : 0, parts };
  }
  return { type: Number(m[1]), parts: m[2].split('|') };
}

export async function decryptToBytes(encString: string, key: SymKey): Promise<Uint8Array> {
  const { type, parts } = parseEncString(encString);
  if (type === 2) {
    if (!key.mac) throw new Error('MAC key required for EncString type 2');
    if (parts.length !== 3) throw new Error('Malformed EncString');
    const iv = b64decode(parts[0]);
    const ct = b64decode(parts[1]);
    const mac = b64decode(parts[2]);
    const expected = hmac(sha256, key.mac, concat(iv, ct));
    if (!timingSafeEqual(expected, mac)) throw new Error('MAC verification failed');
    return aesCbc('decrypt', key.enc, iv, ct);
  }
  if (type === 0) {
    if (parts.length < 2) throw new Error('Malformed EncString');
    return aesCbc('decrypt', key.enc, b64decode(parts[0]), b64decode(parts[1]));
  }
  throw new Error(`Unsupported EncString type ${type}`);
}

export async function decryptString(encString: string, key: SymKey): Promise<string> {
  return dec.decode(await decryptToBytes(encString, key));
}

export async function encryptBytes(plain: Uint8Array, key: SymKey): Promise<string> {
  if (!key.mac) throw new Error('MAC key required to encrypt');
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const ct = await aesCbc('encrypt', key.enc, iv, plain);
  const mac = hmac(sha256, key.mac, concat(iv, ct));
  return `2.${b64encode(iv)}|${b64encode(ct)}|${b64encode(mac)}`;
}

export async function encryptString(plain: string, key: SymKey): Promise<string> {
  return encryptBytes(enc.encode(plain), key);
}

export async function decryptProtectedSymmetricKey(protectedKey: string, stretchedMasterKey: SymKey): Promise<SymKey> {
  const bytes = await decryptToBytes(protectedKey, stretchedMasterKey);
  return symKeyFromBytes(bytes);
}

// ---------- RSA (organisation keys) ----------
export async function decryptRsaKey(encString: string, privateKeyPkcs8: Uint8Array): Promise<SymKey> {
  const { type, parts } = parseEncString(encString);
  let hash: 'SHA-1' | 'SHA-256';
  if (type === 4 || type === 6) hash = 'SHA-1';
  else if (type === 3 || type === 5) hash = 'SHA-256';
  else throw new Error(`Unsupported RSA EncString type ${type}`);
  const priv = await subtle.importKey('pkcs8', bs(privateKeyPkcs8), { name: 'RSA-OAEP', hash }, false, ['decrypt']);
  const out = await subtle.decrypt({ name: 'RSA-OAEP' }, priv, bs(b64decode(parts[0])));
  return symKeyFromBytes(new Uint8Array(out));
}

// ---------- cipher (de)serialisation ----------
async function tryDecrypt(value: string | null | undefined, key: SymKey): Promise<string> {
  if (!value) return '';
  try {
    return await decryptString(value, key);
  } catch {
    return '';
  }
}

export async function decryptCipher(
  raw: RawCipher,
  userKey: SymKey,
  orgKeys: Record<string, SymKey> = {},
): Promise<DecryptedLogin | null> {
  if (raw.type !== CipherType.Login || raw.deletedDate) return null;
  let key = raw.organizationId ? orgKeys[raw.organizationId] : userKey;
  if (!key) return null;
  // Per-item cipher key (newer Bitwarden clients)
  const itemKey = (raw as { key?: string | null }).key;
  if (itemKey) {
    try {
      key = symKeyFromBytes(await decryptToBytes(itemKey, key));
    } catch {
      return null;
    }
  }
  const login = raw.login ?? {};
  const uris = await Promise.all(
    (login.uris ?? []).map(async (u) => ({
      uri: await tryDecrypt(u.uri, key!),
      match: (u.match ?? null) as UriMatchType | null,
    })),
  );
  const rawFido2 = Array.isArray(login.fido2Credentials) ? login.fido2Credentials : [];
  const fido2Credentials: DecryptedFido2Credential[] = (
    await Promise.all(
      rawFido2.map(async (c): Promise<DecryptedFido2Credential | null> => {
        const credentialId = await tryDecrypt(c.credentialId, key!);
        const keyValue = await tryDecrypt(c.keyValue, key!);
        const rpId = await tryDecrypt(c.rpId, key!);
        if (!credentialId || !keyValue || !rpId) return null;
        const counterStr = await tryDecrypt(c.counter, key!);
        const discoverableStr = await tryDecrypt(c.discoverable, key!);
        const parsedCounter = Number.parseInt(counterStr, 10);
        return {
          credentialId,
          keyType: (await tryDecrypt(c.keyType, key!)) || 'public-key',
          keyAlgorithm: (await tryDecrypt(c.keyAlgorithm, key!)) || 'ECDSA',
          keyCurve: (await tryDecrypt(c.keyCurve, key!)) || 'P-256',
          keyValue,
          rpId,
          rpName: await tryDecrypt(c.rpName, key!),
          userHandle: await tryDecrypt(c.userHandle, key!),
          userName: await tryDecrypt(c.userName, key!),
          userDisplayName: await tryDecrypt(c.userDisplayName, key!),
          counter: Number.isFinite(parsedCounter) ? parsedCounter : 0,
          discoverable: discoverableStr.toLowerCase() !== 'false',
          creationDate: typeof c.creationDate === 'string' && c.creationDate ? c.creationDate : new Date().toISOString(),
        };
      }),
    )
  ).filter((x): x is DecryptedFido2Credential => x !== null);
  return {
    id: raw.id,
    name: await tryDecrypt(raw.name, key),
    username: await tryDecrypt(login.username, key),
    password: await tryDecrypt(login.password, key),
    totp: await tryDecrypt(login.totp, key),
    notes: await tryDecrypt(raw.notes, key),
    uris: uris.filter((u) => u.uri),
    ...(fido2Credentials.length > 0 ? { fido2Credentials } : {}),
    folderId: raw.folderId ?? null,
    organizationId: raw.organizationId ?? null,
    favorite: !!raw.favorite,
  };
}

export async function decryptFolder(raw: RawFolder, userKey: SymKey): Promise<DecryptedFolder> {
  return { id: raw.id, name: await tryDecrypt(raw.name, userKey) };
}

/**
 * Build the request body for creating/updating a login cipher.
 * When `existingRaw` is provided, all untouched fields are preserved verbatim.
 */
export async function encryptLoginPayload(
  input: LoginInput,
  existingRaw: RawCipher | null,
  userKey: SymKey,
  orgKeys: Record<string, SymKey> = {},
  encryptedFor?: string,
): Promise<Record<string, unknown>> {
  let key: SymKey = existingRaw?.organizationId ? orgKeys[existingRaw.organizationId] ?? userKey : userKey;
  const itemKey = (existingRaw as { key?: string | null } | null)?.key;
  if (itemKey) key = symKeyFromBytes(await decryptToBytes(itemKey, key));

  const e = async (v: string) => (v ? encryptString(v, key) : null);
  const existingLogin = (existingRaw?.login ?? {}) as Record<string, unknown>;
  const uris = await Promise.all(
    input.uris
      .filter((u) => u.uri.trim())
      .map(async (u) => ({ uri: await encryptString(u.uri.trim(), key), match: u.match ?? null })),
  );
  const base: Record<string, unknown> = existingRaw ? { ...existingRaw } : {};
  // Sync responses include a legacy `data` object; Vaultwarden 1.38+/Bitwarden CipherRequest expects `data` to be a string (v2 blob) or absent.
  if (base.data !== undefined && typeof base.data !== 'string') delete base.data;
  // Sync responses return `attachments` as an array of attachment objects; omit it so servers expecting a map don't reject the update.
  if (Array.isArray(base.attachments)) delete base.attachments;
  if (base.organizationId === '') base.organizationId = null;
  if (base.id === '') delete base.id;

  const encryptedFido2: RawFido2Credential[] | undefined =
    input.fido2Credentials !== undefined
      ? await Promise.all(
          input.fido2Credentials.map(async (c) => ({
            credentialId: await encryptString(c.credentialId, key),
            keyType: await encryptString(c.keyType || 'public-key', key),
            keyAlgorithm: await encryptString(c.keyAlgorithm || 'ECDSA', key),
            keyCurve: await encryptString(c.keyCurve || 'P-256', key),
            keyValue: await encryptString(c.keyValue, key),
            rpId: await encryptString(c.rpId, key),
            userHandle: await e(c.userHandle),
            userName: await e(c.userName),
            counter: await encryptString(String(c.counter ?? 0), key),
            rpName: await e(c.rpName),
            userDisplayName: await e(c.userDisplayName),
            discoverable: await encryptString(c.discoverable ? 'true' : 'false', key),
            creationDate: c.creationDate || new Date().toISOString(),
          })),
        )
      : undefined;

  const loginPayload: Record<string, unknown> = {
    ...existingLogin,
    username: await e(input.username),
    password: await e(input.password),
    totp: await e(input.totp),
    uris,
  };
  if (encryptedFido2 !== undefined) {
    loginPayload.fido2Credentials = encryptedFido2;
  }

  const payload: Record<string, unknown> = {
    ...base,
    type: CipherType.Login,
    folderId: input.folderId || null,
    favorite: input.favorite,
    name: await encryptString(input.name.trim() || '(no name)', key),
    notes: await e(input.notes),
    login: loginPayload,
  };
  if (encryptedFor) payload.encryptedFor = encryptedFor;
  return payload;
}
