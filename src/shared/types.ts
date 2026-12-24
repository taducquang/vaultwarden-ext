export enum KdfType {
  PBKDF2 = 0,
  Argon2id = 1,
}

export interface KdfConfig {
  kdf: KdfType;
  iterations: number;
  /** Argon2id memory in MiB */
  memory?: number;
  parallelism?: number;
}

export enum CipherType {
  Login = 1,
  SecureNote = 2,
  Card = 3,
  Identity = 4,
}

export enum UriMatchType {
  BaseDomain = 0,
  Host = 1,
  StartsWith = 2,
  Exact = 3,
  RegEx = 4,
  Never = 5,
}

/** Raw encrypted FIDO2 / Passkey credential inside `RawCipher.login.fido2Credentials`. */
export interface RawFido2Credential {
  credentialId?: string | null;
  keyType?: string | null;
  keyAlgorithm?: string | null;
  keyCurve?: string | null;
  keyValue?: string | null;
  rpId?: string | null;
  userHandle?: string | null;
  userName?: string | null;
  counter?: string | null;
  rpName?: string | null;
  userDisplayName?: string | null;
  discoverable?: string | null;
  creationDate?: string | null;
}

/** Raw (still encrypted) cipher as returned by the server (camelCase-normalised). */
export interface RawCipher {
  id: string;
  type: number;
  organizationId?: string | null;
  folderId?: string | null;
  favorite?: boolean;
  name: string | null;
  notes?: string | null;
  login?: {
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    uris?: Array<{ uri?: string | null; match?: number | null }> | null;
    fido2Credentials?: RawFido2Credential[] | null;
    [k: string]: unknown;
  } | null;
  deletedDate?: string | null;
  [k: string]: unknown;
}

export interface RawFolder {
  id: string;
  name: string | null;
}

export interface DecryptedUri {
  uri: string;
  match: UriMatchType | null;
}

export interface DecryptedFido2Credential {
  /** Bitwarden UUID string (or `b64.<base64url>` for external credentials). */
  credentialId: string;
  keyType: string;
  keyAlgorithm: string;
  keyCurve: string;
  /** Base64url-encoded PKCS#8 private key. */
  keyValue: string;
  rpId: string;
  rpName: string;
  /** Base64url-encoded WebAuthn user.id. */
  userHandle: string;
  userName: string;
  userDisplayName: string;
  counter: number;
  discoverable: boolean;
  creationDate: string;
}

export interface DecryptedLogin {
  id: string;
  name: string;
  username: string;
  password: string;
  totp: string;
  notes: string;
  uris: DecryptedUri[];
  fido2Credentials?: DecryptedFido2Credential[];
  folderId: string | null;
  organizationId: string | null;
  favorite: boolean;
}

export interface DecryptedFolder {
  id: string;
  name: string;
}

export type SessionStatus = 'logged_out' | 'unlocked' | 'server_rejected';

export interface VaultSession {
  serverUrl: string;
  email: string;
  /** User UUID from `/api/sync` profile.id or access-token JWT `sub` (required as `encryptedFor` by Vaultwarden 1.37+). */
  userId?: string;
  deviceIdentifier: string;
  accessToken: string;
  refreshToken: string;
  tokenExpiresAt: number;
  /** base64 of 64 byte (enc|mac) user symmetric key */
  userSymKeyB64: string;
  /** orgId -> base64 64 byte key */
  orgKeysB64: Record<string, string>;
  status: SessionStatus;
  statusReason: string;
  lastSyncedAt: number;
  offline: boolean;
}

export interface VaultData {
  logins: DecryptedLogin[];
  rawCiphers: Record<string, RawCipher>;
  folders: DecryptedFolder[];
}

export interface PasswordGenOptions {
  mode: 'password' | 'passphrase';
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  words: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export const DEFAULT_GEN_OPTIONS: PasswordGenOptions = {
  mode: 'password',
  length: 20,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: false,
  words: 4,
  separator: '-',
  capitalize: true,
  includeNumber: false,
};

export interface LoginInput {
  id?: string;
  name: string;
  username: string;
  password: string;
  totp: string;
  notes: string;
  uris: DecryptedUri[];
  /** Omit to preserve existing passkeys on update; pass array to replace. */
  fido2Credentials?: DecryptedFido2Credential[];
  folderId: string | null;
  favorite: boolean;
}

export interface PendingSavePrompt {
  id: string;
  mode: 'create' | 'update';
  existingLoginId?: string;
  name: string;
  host: string;
  url: string;
  username: string;
  password: string;
  at: number;
}

export interface SerializedPasskeyCreateOptions {
  origin: string;
  crossOrigin: boolean;
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: Array<{ type: string; alg: number }>;
  excludeCredentialIds: string[];
  discoverable: boolean;
}

export interface SerializedPasskeyGetOptions {
  origin: string;
  crossOrigin: boolean;
  rpId?: string;
  challenge: string;
  allowCredentialIds: string[];
  mediation?: string;
}

export interface SerializedPasskeyCreateResult {
  id: string;
  rawId: string;
  authenticatorAttachment: 'platform';
  clientDataJSON: string;
  attestationObject: string;
  authenticatorData: string;
  publicKey: string;
  publicKeyAlgorithm: number;
  transports: string[];
}

export interface SerializedPasskeyGetResult {
  id: string;
  rawId: string;
  authenticatorAttachment: 'platform';
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle: string | null;
}

export type PasskeyBridgeReply =
  | { action: 'resolved'; kind: 'create'; data: SerializedPasskeyCreateResult }
  | { action: 'resolved'; kind: 'get'; data: SerializedPasskeyGetResult }
  | { action: 'fallback' }
  | { action: 'error'; name: string; message: string };

export interface PasskeyCandidateSummary {
  loginId: string;
  loginName: string;
  credentialId: string;
  rpId: string;
  userName: string;
  userDisplayName: string;
}

export interface PendingPasskeyPrompt {
  requestId: string;
  kind: 'create' | 'get';
  rpId: string;
  rpName: string;
  origin: string;
  /** Create mode fields */
  userName?: string;
  userDisplayName?: string;
  suggestedLoginName?: string;
  existingLogins?: Array<{ id: string; name: string; username: string; hasPasskey: boolean }>;
  defaultLoginId?: string | null;
  /** Get mode fields */
  candidates?: PasskeyCandidateSummary[];
  at: number;
}

export interface HttpAuthCandidateSummary {
  loginId: string;
  name: string;
  username: string;
}

export interface PendingHttpAuthPrompt {
  requestId: string;
  url: string;
  host: string;
  realm: string;
  scheme: string;
  candidates: HttpAuthCandidateSummary[];
  prefillUsername?: string;
  errorMessage?: string;
  attempt: number;
  at: number;
}

export interface UpdateState {
  currentVersion: string;
  latestVersion: string | null;
  updateAvailable: boolean;
  canAutoUpdate: boolean;
  releaseUrl: string;
  downloadUrl: string;
  releaseNotes: string;
  publishedAt: string;
  checkedAt: number;
  dismissedVersion: string;
  autoCheck: boolean;
  lastError: string;
}

/** Messages popup/content -> background */
export type BgMessage =
  | { type: 'GET_STATE' }
  | {
      type: 'LOGIN';
      serverUrl: string;
      email: string;
      masterPassword: string;
      twoFactorCode?: string;
      twoFactorProvider?: number;
    }
  | { type: 'SAVE_LOGIN_HINTS'; serverUrl: string; email: string }
  | { type: 'SEND_TWO_FACTOR_EMAIL'; serverUrl: string; email: string; masterPassword: string }
  | { type: 'LOGOUT' }
  | { type: 'SYNC' }
  | { type: 'SAVE_LOGIN'; input: LoginInput }
  | { type: 'DELETE_LOGIN'; id: string }
  | { type: 'GET_VAULT' }
  | { type: 'GET_MATCHES'; url: string }
  | { type: 'ACTION_ON_TAB'; action: ContentAction; loginId?: string; text?: string }
  | { type: 'GET_UPDATE_STATE' }
  | { type: 'CHECK_UPDATES' }
  | { type: 'APPLY_UPDATE' }
  | { type: 'SET_AUTO_UPDATE_CHECK'; enabled: boolean }
  | { type: 'DISMISS_UPDATE'; version: string }
  | { type: 'CAPTURE_LOGIN'; url: string; title: string; username: string; password: string }
  | { type: 'CAPTURE_STEP_USERNAME'; url: string; username: string }
  | { type: 'GET_PENDING_SAVE' }
  | {
      type: 'ACCEPT_PENDING_SAVE';
      id: string;
      name?: string;
      username?: string;
      password?: string;
      url?: string;
    }
  | { type: 'DISMISS_PENDING_SAVE'; id: string; neverForHost?: boolean }
  | { type: 'GET_NEVER_SAVE_HOSTS' }
  | { type: 'REMOVE_NEVER_SAVE_HOST'; host: string }
  | { type: 'OPEN_POPOUT'; view?: 'login' | 'save' | 'vault' }
  | { type: 'PASSKEY_CREATE'; requestId: string; options: SerializedPasskeyCreateOptions }
  | { type: 'PASSKEY_GET'; requestId: string; options: SerializedPasskeyGetOptions }
  | { type: 'PASSKEY_ABORT'; requestId: string }
  | { type: 'GET_PENDING_PASSKEY' }
  | {
      type: 'RESOLVE_PENDING_PASSKEY';
      requestId: string;
      decision: 'approve' | 'fallback' | 'cancel';
      /** Create mode: attach to existing loginId, or null to create new login with `loginName`. */
      loginId?: string | null;
      loginName?: string;
      /** Get mode: selected credentialId */
      credentialId?: string;
    }
  | { type: 'GET_PENDING_HTTP_AUTH' }
  | {
      type: 'RESOLVE_PENDING_HTTP_AUTH';
      requestId: string;
      decision: 'submit' | 'fallback' | 'cancel';
      loginId?: string;
      username?: string;
      password?: string;
    };

export type ContentAction =
  | 'AUTOFILL_LOGIN'
  | 'FILL_USERNAME'
  | 'FILL_PASSWORD'
  | 'FILL_TOTP'
  | 'COPY_TOTP'
  | 'GENERATE_FILL'
  | 'GENERATE_COPY';

/** Messages background -> content script */
export type ContentMessage =
  | { type: 'INSPECT_LOGIN_CONTEXT'; candidateUsernames: string[] }
  | { type: 'AUTOFILL_LOGIN'; username: string; password: string }
  | { type: 'FILL_USERNAME'; value: string; preferContextTarget?: boolean }
  | { type: 'FILL_PASSWORD'; value: string; preferContextTarget?: boolean }
  | { type: 'FILL_TOTP'; value: string; preferContextTarget?: boolean }
  | { type: 'FILL_GENERATED_PASSWORD'; value: string; preferContextTarget?: boolean }
  | { type: 'COPY_TEXT'; value: string };

export interface LoginContext {
  hasUsername: boolean;
  hasPassword: boolean;
  hasOtp: boolean;
  matchedUsername: string | null;
}

export interface ContentResult {
  ok: boolean;
  filled?: string[];
  context?: LoginContext;
}
