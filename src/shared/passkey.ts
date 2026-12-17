import { sha256 } from '@noble/hashes/sha256';
import { b64decode, b64encode } from './crypto';
import type {
  DecryptedFido2Credential,
  DecryptedLogin,
  SerializedPasskeyCreateOptions,
  SerializedPasskeyCreateResult,
  SerializedPasskeyGetOptions,
  SerializedPasskeyGetResult,
} from './types';

const enc = new TextEncoder();
const subtle = globalThis.crypto.subtle;

// Official Bitwarden passkey AAGUID (d548826e-79b4-db40-a3d8-11116f7e8349) so relying parties
// identify saved passkeys cleanly and remain interoperable with Bitwarden/Vaultwarden clients.
export const PASSKEY_AAGUID = new Uint8Array([
  0xd5, 0x48, 0x82, 0x6e, 0x79, 0xb4, 0xdb, 0x40, 0xa3, 0xd8, 0x11, 0x11, 0x6f, 0x7e, 0x83, 0x49,
]);

export const COSE_ALG_ES256 = -7;

function bs(b: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(b) as Uint8Array<ArrayBuffer>;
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

export function bytesToB64Url(bytes: Uint8Array): string {
  return b64encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64UrlToBytes(str: string): Uint8Array {
  return b64decode(str);
}

// ---------- Credential ID helpers (Bitwarden compatible) ----------

export function uuidToBytes(uuid: string): Uint8Array | null {
  const hex = uuid.trim().replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/i.test(hex)) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Decodes a Bitwarden `fido2Credential.credentialId` string to raw credential ID bytes.
 * Matches Bitwarden's `parseCredentialId`: `b64.<base64url>` or standard UUID string.
 */
export function parseCredentialId(encoded: string): Uint8Array | null {
  if (!encoded) return null;
  if (encoded.startsWith('b64.')) {
    try {
      return b64UrlToBytes(encoded.slice(4));
    } catch {
      return null;
    }
  }
  const uuidBytes = uuidToBytes(encoded);
  if (uuidBytes) return uuidBytes;
  try {
    return b64UrlToBytes(encoded);
  } catch {
    return null;
  }
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------- Canonical CBOR encoder (RFC 8949 / CTAP2) ----------

function cborHeader(majorType: number, value: number): Uint8Array {
  const mt = (majorType & 0x07) << 5;
  if (value < 24) return new Uint8Array([mt | value]);
  if (value < 0x100) return new Uint8Array([mt | 24, value]);
  if (value < 0x10000) return new Uint8Array([mt | 25, (value >> 8) & 0xff, value & 0xff]);
  if (value < 0x100000000) {
    return new Uint8Array([
      mt | 26,
      (value >>> 24) & 0xff,
      (value >>> 16) & 0xff,
      (value >>> 8) & 0xff,
      value & 0xff,
    ]);
  }
  throw new Error(`CBOR integer out of range: ${value}`);
}

export function cborEncode(value: unknown): Uint8Array {
  if (value === null) return new Uint8Array([0xf6]);
  if (value === undefined) return new Uint8Array([0xf7]);
  if (typeof value === 'boolean') return new Uint8Array([value ? 0xf5 : 0xf4]);
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('CBOR floats not supported');
    if (value >= 0) return cborHeader(0, value);
    return cborHeader(1, -1 - value);
  }
  if (typeof value === 'string') {
    const bytes = enc.encode(value);
    return concat(cborHeader(3, bytes.length), bytes);
  }
  if (value instanceof Uint8Array) {
    return concat(cborHeader(2, value.length), value);
  }
  if (Array.isArray(value)) {
    return concat(cborHeader(4, value.length), ...value.map((v) => cborEncode(v)));
  }
  if (value instanceof Map) {
    const entries = [...value.entries()].map(([k, v]) => ({
      kBytes: cborEncode(k),
      vBytes: cborEncode(v),
    }));
    // Canonical CTAP2/RFC 8949 deterministic map key ordering: shortest encoded key first, then bytewise lex.
    entries.sort((a, b) => {
      if (a.kBytes.length !== b.kBytes.length) return a.kBytes.length - b.kBytes.length;
      for (let i = 0; i < a.kBytes.length; i++) {
        if (a.kBytes[i] !== b.kBytes[i]) return a.kBytes[i] - b.kBytes[i];
      }
      return 0;
    });
    return concat(
      cborHeader(5, entries.length),
      ...entries.flatMap((e) => [e.kBytes, e.vBytes]),
    );
  }
  if (typeof value === 'object') {
    const map = new Map<string, unknown>();
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) map.set(k, v);
    }
    return cborEncode(map);
  }
  throw new Error(`Unsupported CBOR type: ${typeof value}`);
}

// ---------- ECDSA IEEE P1363 (r || s) -> ASN.1 DER ----------

function encodeDerInt(raw: Uint8Array): Uint8Array {
  let i = 0;
  while (i < raw.length - 1 && raw[i] === 0) i++;
  const trimmed = raw.subarray(i);
  const needsZero = (trimmed[0] & 0x80) !== 0;
  const len = trimmed.length + (needsZero ? 1 : 0);
  const out = new Uint8Array(2 + len);
  out[0] = 0x02;
  out[1] = len;
  if (needsZero) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

export function p1363ToDer(sig: Uint8Array): Uint8Array {
  if (sig.length === 0 || sig.length % 2 !== 0) {
    throw new Error(`Invalid ECDSA P1363 signature length: ${sig.length}`);
  }
  const half = sig.length / 2;
  const r = encodeDerInt(sig.subarray(0, half));
  const s = encodeDerInt(sig.subarray(half));
  const bodyLen = r.length + s.length;
  const lenBytes = bodyLen < 128 ? new Uint8Array([bodyLen]) : new Uint8Array([0x81, bodyLen]);
  return concat(new Uint8Array([0x30]), lenBytes, r, s);
}

// ---------- RP ID & Origin validation ----------

export function normalizeRpId(raw: string): string {
  const s = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (!s) return '';
  try {
    return new URL(`https://${s}`).hostname.toLowerCase();
  } catch {
    return s;
  }
}

function isIpLiteral(host: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[') || host.includes(':');
}

/**
 * Resolves and validates the WebAuthn RP ID against the calling origin.
 * Returns normalized ASCII/punycode rpId, or null if origin/rpId is invalid.
 */
export function resolveAndValidateRpId(origin: string, requestedRpId?: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return null;
  }
  const host = parsed.hostname.toLowerCase();
  const isLocalhost = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host.endsWith('.localhost');
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocalhost)) {
    return null;
  }
  if (!requestedRpId || !requestedRpId.trim()) return host;

  const rpId = normalizeRpId(requestedRpId);
  if (!rpId) return null;
  if (rpId === host) return rpId;
  if (isIpLiteral(host) || isIpLiteral(rpId)) return null;
  // Suffix match: e.g. rpId="example.com" for host="auth.example.com". Reject bare single-label TLDs.
  if (host.endsWith(`.${rpId}`) && rpId.includes('.')) {
    return rpId;
  }
  return null;
}

export function supportsEs256(pubKeyCredParams: Array<{ type: string; alg: number }> | undefined): boolean {
  if (!pubKeyCredParams || pubKeyCredParams.length === 0) return true;
  return pubKeyCredParams.some((p) => p.type === 'public-key' && p.alg === COSE_ALG_ES256);
}

// ---------- Matching stored passkeys ----------

export interface MatchedPasskey {
  login: DecryptedLogin;
  credential: DecryptedFido2Credential;
  rawId: Uint8Array;
}

export function findMatchingPasskeys(
  logins: DecryptedLogin[],
  rpId: string,
  allowCredentialIds: string[] = [],
): MatchedPasskey[] {
  const normRpId = normalizeRpId(rpId);
  if (!normRpId) return [];
  const allowBytes = allowCredentialIds
    .map((id) => {
      try {
        return b64UrlToBytes(id);
      } catch {
        return null;
      }
    })
    .filter((b): b is Uint8Array => b !== null);

  const matches: MatchedPasskey[] = [];
  for (const login of logins) {
    for (const cred of login.fido2Credentials ?? []) {
      if (normalizeRpId(cred.rpId) !== normRpId) continue;
      const rawId = parseCredentialId(cred.credentialId);
      if (!rawId) continue;
      if (allowBytes.length > 0) {
        if (!allowBytes.some((allowed) => equalBytes(allowed, rawId))) continue;
      } else if (!cred.discoverable) {
        continue;
      }
      matches.push({ login, credential: cred, rawId });
    }
  }
  return matches;
}

export function hasExcludedPasskey(
  logins: DecryptedLogin[],
  rpId: string,
  excludeCredentialIds: string[],
): boolean {
  if (!excludeCredentialIds.length) return false;
  return findMatchingPasskeys(logins, rpId, excludeCredentialIds).length > 0;
}

// ---------- Authenticator Data & COSE Public Key ----------

function padCoordinate(bytes: Uint8Array, size = 32): Uint8Array {
  if (bytes.length === size) return bytes;
  if (bytes.length > size) return bytes.subarray(bytes.length - size);
  const out = new Uint8Array(size);
  out.set(bytes, size - bytes.length);
  return out;
}

function buildAuthData(opts: {
  rpId: string;
  counter: number;
  attestedCredential?: { credentialId: Uint8Array; cosePublicKey: Uint8Array };
}): Uint8Array {
  const rpIdHash = sha256(enc.encode(opts.rpId));
  // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40 when creating)
  const flags = 0x01 | 0x04 | 0x08 | 0x10 | (opts.attestedCredential ? 0x40 : 0);
  const counterBuf = new Uint8Array(4);
  new DataView(counterBuf.buffer).setUint32(0, opts.counter >>> 0, false);

  if (!opts.attestedCredential) {
    return concat(rpIdHash, new Uint8Array([flags]), counterBuf);
  }
  const credId = opts.attestedCredential.credentialId;
  const lenBuf = new Uint8Array(2);
  new DataView(lenBuf.buffer).setUint16(0, credId.length, false);
  return concat(
    rpIdHash,
    new Uint8Array([flags]),
    counterBuf,
    PASSKEY_AAGUID,
    lenBuf,
    credId,
    opts.attestedCredential.cosePublicKey,
  );
}

// ---------- WebAuthn Create & Get ----------

export async function createPasskeyCredential(
  options: SerializedPasskeyCreateOptions,
  now = new Date(),
): Promise<{ credential: DecryptedFido2Credential; result: SerializedPasskeyCreateResult }> {
  const rpId = resolveAndValidateRpId(options.origin, options.rp.id);
  if (!rpId) throw new Error('Invalid relying party ID for origin');
  if (!supportsEs256(options.pubKeyCredParams)) {
    throw new Error('No supported passkey algorithm (ES256 required)');
  }

  const keyPair = (await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;

  const [pkcs8Buf, spkiBuf, jwk] = await Promise.all([
    subtle.exportKey('pkcs8', keyPair.privateKey),
    subtle.exportKey('spki', keyPair.publicKey),
    subtle.exportKey('jwk', keyPair.publicKey),
  ]);
  if (!jwk.x || !jwk.y) throw new Error('Could not export ECDSA public key coordinates');

  const x = padCoordinate(b64UrlToBytes(jwk.x), 32);
  const y = padCoordinate(b64UrlToBytes(jwk.y), 32);

  // COSE_Key (EC2, ES256, P-256)
  const coseKey = cborEncode(
    new Map<number, unknown>([
      [1, 2], // kty: EC2
      [3, COSE_ALG_ES256], // alg: ES256 (-7)
      [-1, 1], // crv: P-256
      [-2, x],
      [-3, y],
    ]),
  );

  const credentialUuid = globalThis.crypto.randomUUID();
  const credentialIdBytes = uuidToBytes(credentialUuid)!;
  const authData = buildAuthData({
    rpId,
    counter: 0,
    attestedCredential: { credentialId: credentialIdBytes, cosePublicKey: coseKey },
  });

  const attestationObject = cborEncode({
    fmt: 'none',
    attStmt: {},
    authData,
  });

  const clientDataObj = {
    type: 'webauthn.create',
    challenge: options.challenge,
    origin: options.origin,
    crossOrigin: !!options.crossOrigin,
  };
  const clientDataBytes = enc.encode(JSON.stringify(clientDataObj));
  const rawIdB64Url = bytesToB64Url(credentialIdBytes);

  const credential: DecryptedFido2Credential = {
    credentialId: credentialUuid,
    keyType: 'public-key',
    keyAlgorithm: 'ECDSA',
    keyCurve: 'P-256',
    keyValue: bytesToB64Url(new Uint8Array(pkcs8Buf)),
    rpId,
    rpName: options.rp.name || rpId,
    userHandle: options.user.id,
    userName: options.user.name || '',
    userDisplayName: options.user.displayName || options.user.name || '',
    counter: 0,
    discoverable: options.discoverable !== false,
    creationDate: now.toISOString(),
  };

  const result: SerializedPasskeyCreateResult = {
    id: rawIdB64Url,
    rawId: rawIdB64Url,
    authenticatorAttachment: 'platform',
    clientDataJSON: bytesToB64Url(clientDataBytes),
    attestationObject: bytesToB64Url(attestationObject),
    authenticatorData: bytesToB64Url(authData),
    publicKey: bytesToB64Url(new Uint8Array(spkiBuf)),
    publicKeyAlgorithm: COSE_ALG_ES256,
    transports: ['internal', 'hybrid'],
  };

  return { credential, result };
}

function hashForCurve(curve: string): 'SHA-256' | 'SHA-384' | 'SHA-512' {
  if (curve === 'P-384') return 'SHA-384';
  if (curve === 'P-521') return 'SHA-512';
  return 'SHA-256';
}

export async function assertPasskeyCredential(
  options: SerializedPasskeyGetOptions,
  cred: DecryptedFido2Credential,
): Promise<SerializedPasskeyGetResult> {
  const rpId = resolveAndValidateRpId(options.origin, options.rpId ?? cred.rpId);
  if (!rpId || rpId !== normalizeRpId(cred.rpId)) {
    throw new Error('Passkey RP ID does not match origin');
  }
  const rawId = parseCredentialId(cred.credentialId);
  if (!rawId) throw new Error('Invalid stored passkey credentialId');

  const curve = cred.keyCurve || 'P-256';
  const pkcs8 = b64UrlToBytes(cred.keyValue);
  const privateKey = await subtle.importKey(
    'pkcs8',
    bs(pkcs8),
    { name: cred.keyAlgorithm || 'ECDSA', namedCurve: curve },
    false,
    ['sign'],
  );

  const clientDataObj = {
    type: 'webauthn.get',
    challenge: options.challenge,
    origin: options.origin,
    crossOrigin: !!options.crossOrigin,
  };
  const clientDataBytes = enc.encode(JSON.stringify(clientDataObj));
  const clientDataHash = sha256(clientDataBytes);
  const authData = buildAuthData({ rpId, counter: cred.counter ?? 0 });
  const signedBytes = concat(authData, clientDataHash);

  const rawSig = new Uint8Array(
    await subtle.sign({ name: 'ECDSA', hash: hashForCurve(curve) }, privateKey, bs(signedBytes)),
  );
  const derSig = p1363ToDer(rawSig);
  const rawIdB64Url = bytesToB64Url(rawId);

  return {
    id: rawIdB64Url,
    rawId: rawIdB64Url,
    authenticatorAttachment: 'platform',
    clientDataJSON: bytesToB64Url(clientDataBytes),
    authenticatorData: bytesToB64Url(authData),
    signature: bytesToB64Url(derSig),
    userHandle: cred.userHandle ? cred.userHandle : null,
  };
}
