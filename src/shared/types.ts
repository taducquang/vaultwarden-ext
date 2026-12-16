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

export interface DecryptedLogin {
  id: string;
  name: string;
  username: string;
  password: string;
  totp: string;
  notes: string;
  uris: DecryptedUri[];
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
  | { type: 'OPEN_POPOUT'; view?: 'login' | 'save' | 'vault' };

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
