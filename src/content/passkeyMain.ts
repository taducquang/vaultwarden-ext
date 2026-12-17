// Runs in the page's MAIN world at document_start (manifest content_scripts world: "MAIN").
// Zero DOM manipulation: only wraps navigator.credentials.create/get and relays via window.postMessage.
import type {
  PasskeyBridgeReply,
  SerializedPasskeyCreateOptions,
  SerializedPasskeyCreateResult,
  SerializedPasskeyGetOptions,
  SerializedPasskeyGetResult,
} from '../shared/types';

const CHANNEL_REQ = 'VW_EXT_PASSKEY_REQ_V1';
const CHANNEL_ACK = 'VW_EXT_PASSKEY_ACK_V1';
const CHANNEL_RES = 'VW_EXT_PASSKEY_RES_V1';
const CHANNEL_ABORT = 'VW_EXT_PASSKEY_ABORT_V1';

const GUARD = '__vwExtPasskeyMainLoaded';

function toUint8Array(buf: BufferSource): Uint8Array {
  if (buf instanceof ArrayBuffer) return new Uint8Array(buf);
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function bytesToB64Url(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlToArrayBuffer(str: string): ArrayBuffer {
  const clean = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = clean.padEnd(clean.length + ((4 - (clean.length % 4)) % 4), '=');
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function isCrossOriginFrame(): boolean {
  try {
    return window.top !== window && window.top?.location.origin !== window.location.origin;
  } catch {
    return true;
  }
}

function makeCreateCredentialObject(data: SerializedPasskeyCreateResult): PublicKeyCredential {
  const rawId = b64UrlToArrayBuffer(data.rawId);
  const clientDataJSON = b64UrlToArrayBuffer(data.clientDataJSON);
  const attestationObject = b64UrlToArrayBuffer(data.attestationObject);
  const authenticatorData = b64UrlToArrayBuffer(data.authenticatorData);
  const publicKey = b64UrlToArrayBuffer(data.publicKey);
  const transports = [...data.transports];

  const respProto =
    typeof AuthenticatorAttestationResponse !== 'undefined' ? AuthenticatorAttestationResponse.prototype : Object.prototype;
  const response = Object.create(respProto);
  Object.defineProperties(response, {
    clientDataJSON: { value: clientDataJSON, enumerable: true },
    attestationObject: { value: attestationObject, enumerable: true },
    getTransports: { value: () => [...transports] },
    getAuthenticatorData: { value: () => authenticatorData.slice(0) },
    getPublicKey: { value: () => publicKey.slice(0) },
    getPublicKeyAlgorithm: { value: () => data.publicKeyAlgorithm },
  });

  const credProto = typeof PublicKeyCredential !== 'undefined' ? PublicKeyCredential.prototype : Object.prototype;
  const cred = Object.create(credProto);
  Object.defineProperties(cred, {
    id: { value: data.id, enumerable: true },
    rawId: { value: rawId, enumerable: true },
    type: { value: 'public-key', enumerable: true },
    authenticatorAttachment: { value: data.authenticatorAttachment, enumerable: true },
    response: { value: response, enumerable: true },
    getClientExtensionResults: { value: () => ({}) },
    toJSON: {
      value: () => ({
        id: data.id,
        rawId: data.rawId,
        type: 'public-key',
        authenticatorAttachment: data.authenticatorAttachment,
        clientExtensionResults: {},
        response: {
          clientDataJSON: data.clientDataJSON,
          attestationObject: data.attestationObject,
          authenticatorData: data.authenticatorData,
          publicKey: data.publicKey,
          publicKeyAlgorithm: data.publicKeyAlgorithm,
          transports: [...transports],
        },
      }),
    },
  });
  return cred as PublicKeyCredential;
}

function makeGetCredentialObject(data: SerializedPasskeyGetResult): PublicKeyCredential {
  const rawId = b64UrlToArrayBuffer(data.rawId);
  const clientDataJSON = b64UrlToArrayBuffer(data.clientDataJSON);
  const authenticatorData = b64UrlToArrayBuffer(data.authenticatorData);
  const signature = b64UrlToArrayBuffer(data.signature);
  const userHandle = data.userHandle ? b64UrlToArrayBuffer(data.userHandle) : null;

  const respProto =
    typeof AuthenticatorAssertionResponse !== 'undefined' ? AuthenticatorAssertionResponse.prototype : Object.prototype;
  const response = Object.create(respProto);
  Object.defineProperties(response, {
    clientDataJSON: { value: clientDataJSON, enumerable: true },
    authenticatorData: { value: authenticatorData, enumerable: true },
    signature: { value: signature, enumerable: true },
    userHandle: { value: userHandle, enumerable: true },
  });

  const credProto = typeof PublicKeyCredential !== 'undefined' ? PublicKeyCredential.prototype : Object.prototype;
  const cred = Object.create(credProto);
  Object.defineProperties(cred, {
    id: { value: data.id, enumerable: true },
    rawId: { value: rawId, enumerable: true },
    type: { value: 'public-key', enumerable: true },
    authenticatorAttachment: { value: data.authenticatorAttachment, enumerable: true },
    response: { value: response, enumerable: true },
    getClientExtensionResults: { value: () => ({}) },
    toJSON: {
      value: () => ({
        id: data.id,
        rawId: data.rawId,
        type: 'public-key',
        authenticatorAttachment: data.authenticatorAttachment,
        clientExtensionResults: {},
        response: {
          clientDataJSON: data.clientDataJSON,
          authenticatorData: data.authenticatorData,
          signature: data.signature,
          userHandle: data.userHandle,
        },
      }),
    },
  });
  return cred as PublicKeyCredential;
}

const g = window as unknown as Record<string, unknown>;
if (!g[GUARD] && typeof navigator !== 'undefined' && navigator.credentials) {
  g[GUARD] = true;

  const creds = navigator.credentials;
  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);

  interface PendingCall {
    resolve: (reply: PasskeyBridgeReply) => void;
    ackTimer: number;
    maxTimer: number;
    cleanupSignal?: () => void;
  }
  const pending = new Map<string, PendingCall>();

  window.addEventListener('message', (event: MessageEvent) => {
    if (event.source !== window) return;
    const data = event.data as Record<string, unknown> | null;
    if (!data || typeof data !== 'object') return;
    const reqId = typeof data.requestId === 'string' ? data.requestId : '';
    if (!reqId) return;
    const entry = pending.get(reqId);
    if (!entry) return;

    if (data.channel === CHANNEL_ACK) {
      window.clearTimeout(entry.ackTimer);
      return;
    }
    if (data.channel === CHANNEL_RES && data.reply && typeof data.reply === 'object') {
      window.clearTimeout(entry.ackTimer);
      window.clearTimeout(entry.maxTimer);
      entry.cleanupSignal?.();
      pending.delete(reqId);
      entry.resolve(data.reply as PasskeyBridgeReply);
    }
  });

  function sendToExtension(
    kind: 'create' | 'get',
    options: SerializedPasskeyCreateOptions | SerializedPasskeyGetOptions,
    signal?: AbortSignal,
  ): Promise<PasskeyBridgeReply> {
    if (signal?.aborted) {
      return Promise.resolve({ action: 'error', name: 'AbortError', message: 'The operation was aborted.' });
    }
    const requestId =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random().toString(36).slice(2)}`;

    return new Promise<PasskeyBridgeReply>((resolve) => {
      const finish = (reply: PasskeyBridgeReply) => {
        const cur = pending.get(requestId);
        if (!cur) return;
        window.clearTimeout(cur.ackTimer);
        window.clearTimeout(cur.maxTimer);
        cur.cleanupSignal?.();
        pending.delete(requestId);
        resolve(reply);
      };

      const ackTimer = window.setTimeout(() => {
        // Isolated content script did not acknowledge (e.g. extension reloading) -> fall back natively.
        finish({ action: 'fallback' });
      }, 800);

      const maxTimer = window.setTimeout(() => {
        window.postMessage({ channel: CHANNEL_ABORT, requestId }, '*');
        finish({ action: 'error', name: 'NotAllowedError', message: 'The operation timed out.' });
      }, 5 * 60 * 1000);

      let cleanupSignal: (() => void) | undefined;
      if (signal) {
        const onAbort = () => {
          window.postMessage({ channel: CHANNEL_ABORT, requestId }, '*');
          finish({ action: 'error', name: 'AbortError', message: 'The operation was aborted.' });
        };
        signal.addEventListener('abort', onAbort, { once: true });
        cleanupSignal = () => signal.removeEventListener('abort', onAbort);
      }

      pending.set(requestId, { resolve, ackTimer, maxTimer, cleanupSignal });
      window.postMessage({ channel: CHANNEL_REQ, requestId, kind, options }, '*');
    });
  }

  creds.create = async function wrappedCreate(options?: CredentialCreationOptions): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk || !/^https?:/i.test(location.origin)) {
      return origCreate(options);
    }

    let serialized: SerializedPasskeyCreateOptions;
    try {
      const rk = pk.authenticatorSelection?.residentKey;
      const discoverable = rk ? rk !== 'discouraged' : pk.authenticatorSelection?.requireResidentKey !== false;
      serialized = {
        origin: location.origin,
        crossOrigin: isCrossOriginFrame(),
        rp: { id: pk.rp?.id, name: pk.rp?.name ?? '' },
        user: {
          id: bytesToB64Url(toUint8Array(pk.user.id)),
          name: pk.user?.name ?? '',
          displayName: pk.user?.displayName ?? pk.user?.name ?? '',
        },
        challenge: bytesToB64Url(toUint8Array(pk.challenge)),
        pubKeyCredParams: (pk.pubKeyCredParams ?? []).map((p) => ({ type: String(p.type), alg: Number(p.alg) })),
        excludeCredentialIds: (pk.excludeCredentials ?? []).map((c) => bytesToB64Url(toUint8Array(c.id))),
        discoverable,
      };
    } catch {
      return origCreate(options);
    }

    const reply = await sendToExtension('create', serialized, options?.signal);
    if (reply.action === 'resolved' && reply.kind === 'create') {
      return makeCreateCredentialObject(reply.data);
    }
    if (reply.action === 'error') {
      throw new DOMException(reply.message, reply.name);
    }
    return origCreate(options);
  };

  creds.get = async function wrappedGet(options?: CredentialRequestOptions): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk || !/^https?:/i.test(location.origin)) {
      return origGet(options);
    }

    let serialized: SerializedPasskeyGetOptions;
    try {
      serialized = {
        origin: location.origin,
        crossOrigin: isCrossOriginFrame(),
        rpId: pk.rpId,
        challenge: bytesToB64Url(toUint8Array(pk.challenge)),
        allowCredentialIds: (pk.allowCredentials ?? []).map((c) => bytesToB64Url(toUint8Array(c.id))),
        mediation: options?.mediation,
      };
    } catch {
      return origGet(options);
    }

    const reply = await sendToExtension('get', serialized, options?.signal);
    if (reply.action === 'resolved' && reply.kind === 'get') {
      return makeGetCredentialObject(reply.data);
    }
    if (reply.action === 'error') {
      throw new DOMException(reply.message, reply.name);
    }
    return origGet(options);
  };

  if (typeof PublicKeyCredential !== 'undefined') {
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
  }
}
