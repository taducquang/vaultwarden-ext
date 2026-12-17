import { createHash, createPublicKey, createVerify } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { PasskeyManager } from '../src/background/passkeyManager';
import { SessionManager } from '../src/background/sessionManager';
import { api } from '../src/shared/api';
import {
  PASSKEY_AAGUID,
  assertPasskeyCredential,
  b64UrlToBytes,
  bytesToB64Url,
  cborEncode,
  createPasskeyCredential,
  findMatchingPasskeys,
  p1363ToDer,
  parseCredentialId,
  resolveAndValidateRpId,
  supportsEs256,
} from '../src/shared/passkey';
import { MemoryKvStore, Storage } from '../src/shared/storage';
import { FakeVaultwarden } from './helpers/fakeServer';

describe('passkey primitives (CBOR, DER, RP ID, Bitwarden credential IDs)', () => {
  it('encodes canonical CBOR primitives and CTAP2 COSE map key order', () => {
    expect(Buffer.from(cborEncode(0)).toString('hex')).toBe('00');
    expect(Buffer.from(cborEncode(-7)).toString('hex')).toBe('26');
    expect(Buffer.from(cborEncode('none')).toString('hex')).toBe('646e6f6e65');
    // CTAP2 canonical order for COSE keys: 1 (0x01), 3 (0x03), -1 (0x20), -2 (0x21), -3 (0x22)
    const cose = cborEncode(
      new Map<number, unknown>([
        [-3, new Uint8Array([0xbb])],
        [3, -7],
        [-1, 1],
        [1, 2],
        [-2, new Uint8Array([0xaa])],
      ]),
    );
    expect(Buffer.from(cose).toString('hex')).toBe('a50102032620012141aa2241bb');
  });

  it('converts P1363 ECDSA signatures to strict ASN.1 DER (padding MSB>=0x80 and trimming leading zeros)', () => {
    const r = new Uint8Array(32);
    r[0] = 0x80; // needs leading 0x00 in DER INTEGER
    r[31] = 0x01;
    const s = new Uint8Array(32);
    s[0] = 0x00;
    s[1] = 0x00;
    s[2] = 0x7f; // leading zeros stripped, MSB < 0x80 so no pad
    s[31] = 0x02;
    const raw = new Uint8Array(64);
    raw.set(r, 0);
    raw.set(s, 32);

    const der = p1363ToDer(raw);
    expect(der[0]).toBe(0x30); // SEQUENCE
    expect(der[2]).toBe(0x02); // INTEGER r
    expect(der[3]).toBe(33); // 32 + 1 leading zero
    expect(der[4]).toBe(0x00);
    expect(der[5]).toBe(0x80);
    const sOffset = 4 + 33;
    expect(der[sOffset]).toBe(0x02); // INTEGER s
    expect(der[sOffset + 1]).toBe(30); // 2 leading zeros stripped
    expect(der[sOffset + 2]).toBe(0x7f);
  });

  it('validates RP IDs including IDN punycode domains like auth.ư.net and rejects spoofing', () => {
    expect(resolveAndValidateRpId('https://auth.xn--yia.net', 'auth.ư.net')).toBe('auth.xn--yia.net');
    expect(resolveAndValidateRpId('https://auth.xn--yia.net', 'xn--yia.net')).toBe('xn--yia.net');
    expect(resolveAndValidateRpId('https://auth.xn--yia.net')).toBe('auth.xn--yia.net');
    expect(resolveAndValidateRpId('http://localhost:8080', 'localhost')).toBe('localhost');
    // Reject insecure non-localhost, mismatched domains, and bare TLDs
    expect(resolveAndValidateRpId('http://auth.xn--yia.net', 'auth.xn--yia.net')).toBeNull();
    expect(resolveAndValidateRpId('https://evil.com', 'auth.xn--yia.net')).toBeNull();
    expect(resolveAndValidateRpId('https://auth.xn--yia.net', 'net')).toBeNull();
  });

  it('parses Bitwarden UUID and b64.-prefixed credential IDs', () => {
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    expect(Buffer.from(parseCredentialId(uuid)!).toString('hex')).toBe('550e8400e29b41d4a716446655440000');
    const b64 = 'b64.' + bytesToB64Url(new Uint8Array([1, 2, 3, 4]));
    expect([...parseCredentialId(b64)!]).toEqual([1, 2, 3, 4]);
    expect(supportsEs256([{ type: 'public-key', alg: -7 }])).toBe(true);
    expect(supportsEs256([])).toBe(true);
    expect(supportsEs256([{ type: 'public-key', alg: -257 }])).toBe(false);
  });
});

describe('end-to-end WebAuthn create -> Vaultwarden sync -> WebAuthn get (OpenSSL verified)', () => {
  it('generates a WebAuthn passkey, syncs via Bitwarden fido2Credentials, and produces an OpenSSL-verifiable DER assertion', async () => {
    const server = await FakeVaultwarden.create();
    server.install();
    await server.addLogin({
      id: 'authgate-1',
      name: 'AuthGate ID',
      username: 'admin',
      password: 'initial-password',
      uri: 'https://auth.xn--yia.net/security',
    });

    const storage = new Storage(new MemoryKvStore());
    const sm = new SessionManager({ api, storage });
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const createChallenge = bytesToB64Url(new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]));
    const userHandle = bytesToB64Url(new TextEncoder().encode('user-admin-001'));

    const { credential, result: createRes } = await createPasskeyCredential({
      origin: 'https://auth.xn--yia.net',
      crossOrigin: false,
      rp: { id: 'auth.ư.net', name: 'AuthGate ID' },
      user: { id: userHandle, name: 'admin', displayName: 'Administrator' },
      challenge: createChallenge,
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      excludeCredentialIds: [],
      discoverable: true,
    });

    // Verify clientDataJSON
    const createClientData = JSON.parse(new TextDecoder().decode(b64UrlToBytes(createRes.clientDataJSON)));
    expect(createClientData).toEqual({
      type: 'webauthn.create',
      challenge: createChallenge,
      origin: 'https://auth.xn--yia.net',
      crossOrigin: false,
    });

    // Verify authData structure: rpIdHash (32) + flags (1) + counter (4) + AAGUID (16) + credIdLen (2) + credId (16) + COSE
    const authData = b64UrlToBytes(createRes.authenticatorData);
    const expectedRpHash = createHash('sha256').update('auth.xn--yia.net').digest();
    expect(Buffer.from(authData.subarray(0, 32)).equals(expectedRpHash)).toBe(true);
    expect(authData[32]).toBe(0x5d); // UP | UV | BE | BS | AT
    expect(Buffer.from(authData.subarray(37, 53)).equals(Buffer.from(PASSKEY_AAGUID))).toBe(true);
    const credIdLen = new DataView(authData.buffer, authData.byteOffset + 53, 2).getUint16(0, false);
    expect(credIdLen).toBe(16);
    expect(bytesToB64Url(authData.subarray(55, 55 + credIdLen))).toBe(createRes.id);

    // Save passkey onto existing login and sync into a brand-new SessionManager
    const existing = sm.getLogin('authgate-1')!;
    await sm.saveLogin({ ...existing, fido2Credentials: [credential] });

    // Edit the login's password WITHOUT specifying fido2Credentials -> passkey must be preserved!
    const afterPasskey = sm.getLogin('authgate-1')!;
    await sm.saveLogin({
      id: afterPasskey.id,
      name: afterPasskey.name,
      username: afterPasskey.username,
      password: 'rotated-password',
      totp: afterPasskey.totp,
      notes: afterPasskey.notes,
      uris: afterPasskey.uris,
      folderId: afterPasskey.folderId,
      favorite: afterPasskey.favorite,
    });

    const sm2 = new SessionManager({ api, storage: new Storage(new MemoryKvStore()) });
    await sm2.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });
    const matches = findMatchingPasskeys(sm2.getLogins(), 'auth.ư.net');
    expect(matches).toHaveLength(1);
    expect(matches[0].login.password).toBe('rotated-password');
    expect(matches[0].credential.userName).toBe('admin');

    // Perform WebAuthn assertion (navigator.credentials.get)
    const getChallenge = bytesToB64Url(new Uint8Array([99, 88, 77, 66, 55, 44, 33, 22]));
    const getRes = await assertPasskeyCredential(
      {
        origin: 'https://auth.xn--yia.net',
        crossOrigin: false,
        rpId: 'auth.ư.net',
        challenge: getChallenge,
        allowCredentialIds: [createRes.id],
      },
      matches[0].credential,
    );

    // Independently verify DER signature against the SPKI public key using Node's OpenSSL verifier
    const spkiDer = Buffer.from(b64UrlToBytes(createRes.publicKey));
    const pubKey = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    const getAuthData = Buffer.from(b64UrlToBytes(getRes.authenticatorData));
    const getClientDataHash = createHash('sha256').update(Buffer.from(b64UrlToBytes(getRes.clientDataJSON))).digest();
    const derSig = Buffer.from(b64UrlToBytes(getRes.signature));

    const verifier = createVerify('SHA256');
    verifier.update(getAuthData);
    verifier.update(getClientDataHash);
    expect(verifier.verify(pubKey, derSig)).toBe(true);
    expect(getRes.userHandle).toBe(userHandle);
  });
});

describe('PasskeyManager popup coordination & security', () => {
  it('opens popup on create/get, enforces sender.url origin, handles excluded credentials, fallback, and window close', async () => {
    const server = await FakeVaultwarden.create();
    server.install();
    const sm = new SessionManager({ api, storage: new Storage(new MemoryKvStore()) });

    const openPopup = vi.fn(async () => true);
    const closePopup = vi.fn(async () => undefined);
    const mgr = new PasskeyManager({ sm, openPopup, closePopup });

    // 1. Vault locked -> silent fallback to native browser dialog
    const lockedReply = await mgr.handleCreate('req-locked', {
      origin: 'https://auth.xn--yia.net',
      crossOrigin: false,
      rp: { id: 'auth.xn--yia.net', name: 'AuthGate' },
      user: { id: bytesToB64Url(new Uint8Array([1, 2])), name: 'admin', displayName: 'Admin' },
      challenge: bytesToB64Url(new Uint8Array([3, 4])),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      excludeCredentialIds: [],
      discoverable: true,
    });
    expect(lockedReply).toEqual({ action: 'fallback' });
    expect(openPopup).not.toHaveBeenCalled();

    // Unlock vault
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    // 2. Spoofed options.origin is overridden by sender.url -> invalid rpId falls back cleanly
    const spoofed = await mgr.handleCreate(
      'req-spoof',
      {
        origin: 'https://auth.xn--yia.net',
        crossOrigin: false,
        rp: { id: 'auth.xn--yia.net', name: 'AuthGate' },
        user: { id: bytesToB64Url(new Uint8Array([1, 2])), name: 'admin', displayName: 'Admin' },
        challenge: bytesToB64Url(new Uint8Array([3, 4])),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        excludeCredentialIds: [],
        discoverable: true,
      },
      { url: 'https://evil.example/phish' },
    );
    expect(spoofed).toEqual({ action: 'fallback' });

    // 3. Real create request -> opens popup, user approves -> saves to Vaultwarden & resolves
    const createPromise = mgr.handleCreate(
      'req-create-1',
      {
        origin: 'https://auth.xn--yia.net',
        crossOrigin: false,
        rp: { id: 'auth.ư.net', name: 'AuthGate ID' },
        user: { id: bytesToB64Url(new Uint8Array([7, 8, 9])), name: 'admin', displayName: 'Administrator' },
        challenge: bytesToB64Url(new Uint8Array([1, 2, 3, 4])),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        excludeCredentialIds: [],
        discoverable: true,
      },
      { url: 'https://auth.xn--yia.net/account', tab: { id: 5, windowId: 10 } },
    );

    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('req-create-1'));
    expect(openPopup).toHaveBeenCalledWith('req-create-1', 10);

    const decisionRes = await mgr.resolveDecision({
      requestId: 'req-create-1',
      decision: 'approve',
      loginId: null,
      loginName: 'AuthGate ID',
    });
    expect(decisionRes.ok).toBe(true);
    const createReply = await createPromise;
    expect(createReply.action).toBe('resolved');
    if (createReply.action !== 'resolved' || createReply.kind !== 'create') throw new Error('expected create');
    const createdId = createReply.data.id;

    // 4. Re-registering with excludeCredentials rejects with InvalidStateError
    const dupReply = await mgr.handleCreate(
      'req-dup',
      {
        origin: 'https://auth.xn--yia.net',
        crossOrigin: false,
        rp: { id: 'auth.xn--yia.net', name: 'AuthGate ID' },
        user: { id: bytesToB64Url(new Uint8Array([7, 8, 9])), name: 'admin', displayName: 'Administrator' },
        challenge: bytesToB64Url(new Uint8Array([5, 6])),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        excludeCredentialIds: [createdId],
        discoverable: true,
      },
      { url: 'https://auth.xn--yia.net/account' },
    );
    expect(dupReply).toMatchObject({ action: 'error', name: 'InvalidStateError' });

    // 5. Get request -> opens popup with matching candidate -> user approves -> returns assertion
    const getPromise = mgr.handleGet(
      'req-get-1',
      {
        origin: 'https://auth.xn--yia.net',
        crossOrigin: false,
        rpId: 'auth.xn--yia.net',
        challenge: bytesToB64Url(new Uint8Array([11, 22, 33])),
        allowCredentialIds: [],
      },
      { url: 'https://auth.xn--yia.net/login', tab: { id: 5, windowId: 10 } },
    );
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('req-get-1'));
    expect(mgr.getPendingPrompt()?.candidates).toHaveLength(1);

    await mgr.resolveDecision({ requestId: 'req-get-1', decision: 'approve' });
    const getReply = await getPromise;
    expect(getReply.action).toBe('resolved');

    // 6. User clicks "Use browser / security key" -> fallback
    const fallbackPromise = mgr.handleGet(
      'req-get-fallback',
      {
        origin: 'https://auth.xn--yia.net',
        crossOrigin: false,
        rpId: 'auth.xn--yia.net',
        challenge: bytesToB64Url(new Uint8Array([44, 55])),
        allowCredentialIds: [],
      },
      { url: 'https://auth.xn--yia.net/login' },
    );
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('req-get-fallback'));
    await mgr.resolveDecision({ requestId: 'req-get-fallback', decision: 'fallback' });
    expect(await fallbackPromise).toEqual({ action: 'fallback' });

    // 7. User closes popup window with X -> NotAllowedError
    const closedPromise = mgr.handleGet(
      'req-get-close',
      {
        origin: 'https://auth.xn--yia.net',
        crossOrigin: false,
        rpId: 'auth.xn--yia.net',
        challenge: bytesToB64Url(new Uint8Array([66, 77])),
        allowCredentialIds: [],
      },
      { url: 'https://auth.xn--yia.net/login' },
    );
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('req-get-close'));
    await mgr.handlePopupWindowClosed();
    expect(await closedPromise).toMatchObject({ action: 'error', name: 'NotAllowedError' });
  });
});
