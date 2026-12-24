import {
  VaultAuthError,
  VaultNetworkError,
  VaultTwoFactorRequiredError,
  cleanServerUrl,
  type SyncResponse,
  type VaultApi,
} from '../shared/api';
import {
  decryptCipher,
  decryptFolder,
  decryptProtectedSymmetricKey,
  decryptRsaKey,
  decryptToBytes,
  deriveMasterKey,
  deriveMasterPasswordHash,
  encryptLoginPayload,
  extractUserIdFromJwt,
  stretchMasterKey,
  symKeyFromB64,
  symKeyToB64,
  type SymKey,
} from '../shared/crypto';
import type { Storage } from '../shared/storage';
import type { DecryptedLogin, LoginInput, RawCipher, SessionStatus, VaultData, VaultSession } from '../shared/types';

export interface SessionManagerDeps {
  api: VaultApi;
  storage: Storage;
  now?: () => number;
  deviceName?: string;
  deviceType?: number;
  /** Called whenever status/vault changes (badge, context menu rebuild...). */
  onChange?: () => void;
}

export interface PublicState {
  status: SessionStatus;
  statusReason: string;
  serverUrl: string;
  email: string;
  lastSyncedAt: number;
  tokenExpiresAt: number;
  offline: boolean;
  loginCount: number;
  hints: { serverUrl: string; email: string };
}

export interface LoginArgs {
  serverUrl: string;
  email: string;
  masterPassword: string;
  twoFactorCode?: string;
  twoFactorProvider?: number;
}

const REFRESH_SKEW_MS = 60_000;

export class SessionManager {
  private session: VaultSession | null = null;
  private vault: VaultData = { logins: [], rawCiphers: {}, folders: [] };
  private hydrated = false;
  private refreshPromise: Promise<void> | null = null;
  private api: VaultApi;
  private storage: Storage;
  private now: () => number;

  constructor(private deps: SessionManagerDeps) {
    this.api = deps.api;
    this.storage = deps.storage;
    this.now = deps.now ?? (() => Date.now());
  }

  // ---------- state ----------
  async hydrate(force = false): Promise<void> {
    if (this.hydrated && !force) return;
    this.session = await this.storage.getSession();
    this.vault = await this.storage.getVault();
    this.hydrated = true;
  }

  private changed() {
    try {
      this.deps.onChange?.();
    } catch {
      /* ignore listener errors */
    }
  }

  async getPublicState(): Promise<PublicState> {
    await this.hydrate();
    const s = this.session;
    return {
      status: s?.status ?? 'logged_out',
      statusReason: s?.statusReason ?? '',
      serverUrl: s?.serverUrl ?? '',
      email: s?.email ?? '',
      lastSyncedAt: s?.lastSyncedAt ?? 0,
      tokenExpiresAt: s?.tokenExpiresAt ?? 0,
      offline: s?.offline ?? false,
      loginCount: this.vault.logins.length,
      hints: await this.storage.getLastLoginHints(),
    };
  }

  isUnlocked(): boolean {
    return this.session?.status === 'unlocked';
  }

  getServerUrl(): string {
    return this.session?.serverUrl ?? '';
  }

  getLogins(): DecryptedLogin[] {
    return this.isUnlocked() ? this.vault.logins : [];
  }

  getVault(): VaultData {
    return this.vault;
  }

  getLogin(id: string): DecryptedLogin | undefined {
    return this.getLogins().find((l) => l.id === id);
  }

  private userKey(): SymKey {
    if (!this.session?.userSymKeyB64) throw new Error('Vault is locked');
    return symKeyFromB64(this.session.userSymKeyB64);
  }

  private orgKeys(): Record<string, SymKey> {
    const out: Record<string, SymKey> = {};
    for (const [id, b64] of Object.entries(this.session?.orgKeysB64 ?? {})) out[id] = symKeyFromB64(b64);
    return out;
  }

  private async persist() {
    if (this.session) await this.storage.setSession(this.session);
    await this.storage.setVault(this.vault);
  }

  async sendEmailTwoFactor(args: { serverUrl: string; email: string; masterPassword: string }): Promise<void> {
    const serverUrl = cleanServerUrl(args.serverUrl);
    const email = args.email.trim().toLowerCase();
    const kdf = await this.api.prelogin(serverUrl, email);
    const masterKey = await deriveMasterKey(args.masterPassword, email, kdf);
    const hash = await deriveMasterPasswordHash(masterKey, args.masterPassword);
    await this.api.sendEmailTwoFactor(serverUrl, email, hash);
  }

  // ---------- login ----------
  async login(args: LoginArgs): Promise<void> {
    await this.hydrate();
    const serverUrl = cleanServerUrl(args.serverUrl);
    const email = args.email.trim().toLowerCase();
    const kdf = await this.api.prelogin(serverUrl, email);
    const masterKey = await deriveMasterKey(args.masterPassword, email, kdf);
    const hash = await deriveMasterPasswordHash(masterKey, args.masterPassword);
    const deviceIdentifier = await this.storage.getDeviceIdentifier();

    const token = await this.api.loginWithPassword({
      serverUrl,
      email,
      masterPasswordHash: hash,
      deviceIdentifier,
      deviceName: this.deps.deviceName ?? 'Vaultwarden Ext',
      deviceType: this.deps.deviceType ?? 2,
      twoFactorToken: args.twoFactorCode,
      twoFactorProvider: args.twoFactorProvider,
    });
    if (!token.key) throw new Error('Server did not return an encryption key');

    const userKey = await decryptProtectedSymmetricKey(token.key, stretchMasterKey(masterKey));
    const session: VaultSession = {
      serverUrl,
      email,
      userId: extractUserIdFromJwt(token.accessToken),
      deviceIdentifier,
      accessToken: token.accessToken,
      refreshToken: token.refreshToken,
      tokenExpiresAt: this.now() + token.expiresIn * 1000,
      userSymKeyB64: symKeyToB64(userKey),
      orgKeysB64: {},
      status: 'unlocked',
      statusReason: '',
      lastSyncedAt: 0,
      offline: false,
    };

    const sync = await this.api.syncVault(serverUrl, token.accessToken);
    this.session = session;
    this.vault = { logins: [], rawCiphers: {}, folders: [] };
    await this.applySync(sync, token.privateKey);
    await this.storage.setLastLoginHints(serverUrl, email);
    await this.persist();
    this.changed();
  }

  private async applySync(sync: SyncResponse, privateKeyEnc?: string) {
    const session = this.session!;
    if (sync.profile.id) session.userId = sync.profile.id;
    else if (!session.userId) session.userId = extractUserIdFromJwt(session.accessToken);
    const userKey = this.userKey();

    // Organisation keys
    const orgKeysB64: Record<string, string> = {};
    const privEnc = sync.profile.privateKey ?? privateKeyEnc;
    if (privEnc && sync.profile.organizations.length > 0) {
      try {
        const pkcs8 = await decryptToBytes(privEnc, userKey);
        for (const org of sync.profile.organizations) {
          try {
            orgKeysB64[org.id] = symKeyToB64(await decryptRsaKey(org.key, pkcs8));
          } catch {
            /* skip org we cannot decrypt */
          }
        }
      } catch {
        /* no usable private key */
      }
    }
    session.orgKeysB64 = orgKeysB64;
    const orgKeys = this.orgKeys();

    const rawCiphers: Record<string, RawCipher> = {};
    const logins: DecryptedLogin[] = [];
    for (const raw of sync.ciphers) {
      rawCiphers[raw.id] = raw;
      const d = await decryptCipher(raw, userKey, orgKeys);
      if (d) logins.push(d);
    }
    const folders = await Promise.all(sync.folders.map((f) => decryptFolder(f, userKey)));
    folders.sort((a, b) => a.name.localeCompare(b.name));
    logins.sort((a, b) => a.name.localeCompare(b.name));
    this.vault = { logins, rawCiphers, folders };
    session.lastSyncedAt = this.now();
    session.offline = false;
  }

  // ---------- token handling ----------
  private async refresh(): Promise<void> {
    if (this.refreshPromise) return this.refreshPromise;
    this.refreshPromise = (async () => {
      const s = this.session;
      if (!s || !s.refreshToken) throw new VaultAuthError('No refresh token');
      try {
        const t = await this.api.refreshAccessToken(s.serverUrl, s.refreshToken);
        s.accessToken = t.accessToken;
        s.refreshToken = t.refreshToken || s.refreshToken;
        s.tokenExpiresAt = this.now() + t.expiresIn * 1000;
        await this.storage.setSession(s);
      } catch (e) {
        if (e instanceof VaultAuthError) await this.markRejected('Session expired or revoked by Vaultwarden server');
        throw e;
      }
    })().finally(() => {
      this.refreshPromise = null;
    });
    return this.refreshPromise;
  }

  /** Server explicitly said no: wipe secrets, ask for the master password again. */
  private async markRejected(reason: string) {
    const s = this.session;
    if (!s) return;
    s.status = 'server_rejected';
    s.statusReason = reason;
    s.userId = '';
    s.accessToken = '';
    s.refreshToken = '';
    s.tokenExpiresAt = 0;
    s.userSymKeyB64 = '';
    s.orgKeysB64 = {};
    this.vault = { logins: [], rawCiphers: {}, folders: [] };
    await this.persist();
    this.changed();
  }

  async withValidToken<T>(fn: (accessToken: string) => Promise<T>): Promise<T> {
    await this.hydrate();
    if (!this.session || this.session.status !== 'unlocked') throw new Error('Vault is locked');

    if (this.now() >= this.session.tokenExpiresAt - REFRESH_SKEW_MS) {
      try {
        await this.refresh();
      } catch (e) {
        if (e instanceof VaultAuthError) throw e;
        // offline etc.: fall through and try with the current token
      }
    }
    if (!this.session || this.session.status !== 'unlocked') throw new VaultAuthError('Session rejected');

    const usedToken = this.session.accessToken;
    try {
      return await fn(usedToken);
    } catch (e) {
      if (!(e instanceof VaultAuthError)) throw e;
      // Token rejected: refresh once (unless someone else already did) and retry.
      if (this.session && this.session.accessToken === usedToken) await this.refresh();
      else if (this.refreshPromise) await this.refreshPromise;
      if (!this.session || this.session.status !== 'unlocked') throw new VaultAuthError('Session rejected');
      return await fn(this.session.accessToken);
    }
  }

  // ---------- operations ----------
  /** Returns true if synced, false if the server was unreachable (cached vault stays usable). */
  async sync(): Promise<boolean> {
    await this.hydrate();
    if (!this.isUnlocked()) throw new Error('Vault is locked');
    try {
      const data = await this.withValidToken((tok) => this.api.syncVault(this.session!.serverUrl, tok));
      await this.applySync(data);
      await this.persist();
      this.changed();
      return true;
    } catch (e) {
      if (e instanceof VaultNetworkError) {
        if (this.session) {
          this.session.offline = true;
          await this.storage.setSession(this.session);
        }
        this.changed();
        return false;
      }
      throw e;
    }
  }

  private async resolveUserId(): Promise<string | undefined> {
    if (!this.session) return undefined;
    if (this.session.userId) return this.session.userId;
    const fromJwt = extractUserIdFromJwt(this.session.accessToken);
    if (fromJwt) {
      this.session.userId = fromJwt;
      await this.storage.setSession(this.session);
      return fromJwt;
    }
    // Legacy persisted session without userId and non-JWT token: sync once to populate profile.id.
    await this.sync();
    return this.session?.userId || undefined;
  }

  async saveLogin(input: LoginInput): Promise<DecryptedLogin> {
    await this.hydrate();
    if (!this.isUnlocked()) throw new Error('Vault is locked');
    const userId = await this.resolveUserId();
    const existing = input.id ? this.vault.rawCiphers[input.id] ?? null : null;
    const userKey = this.userKey();
    const orgKeys = this.orgKeys();
    const payload = await encryptLoginPayload(input, existing, userKey, orgKeys, userId);
    const saved = await this.withValidToken((tok) =>
      existing
        ? this.api.updateCipher(this.session!.serverUrl, tok, existing.id, payload)
        : this.api.createCipher(this.session!.serverUrl, tok, payload),
    );
    this.vault.rawCiphers[saved.id] = saved;
    const d = await decryptCipher(saved, userKey, orgKeys);
    if (!d) throw new Error('Could not read saved item');
    const idx = this.vault.logins.findIndex((l) => l.id === d.id);
    if (idx >= 0) this.vault.logins[idx] = d;
    else this.vault.logins.push(d);
    this.vault.logins.sort((a, b) => a.name.localeCompare(b.name));
    await this.persist();
    this.changed();
    return d;
  }

  async deleteLogin(id: string): Promise<void> {
    await this.hydrate();
    if (!this.isUnlocked()) throw new Error('Vault is locked');
    await this.withValidToken((tok) => this.api.deleteCipher(this.session!.serverUrl, tok, id));
    delete this.vault.rawCiphers[id];
    this.vault.logins = this.vault.logins.filter((l) => l.id !== id);
    await this.persist();
    this.changed();
  }

  async logout(): Promise<void> {
    await this.hydrate();
    this.session = null;
    this.vault = { logins: [], rawCiphers: {}, folders: [] };
    await this.storage.clearSession();
    await this.storage.clearVault();
    this.changed();
  }
}

export { VaultTwoFactorRequiredError };
