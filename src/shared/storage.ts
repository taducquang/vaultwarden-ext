import { ext } from './browser';
import {
  DEFAULT_GEN_OPTIONS,
  type PasswordGenOptions,
  type VaultData,
  type VaultSession,
} from './types';
import { DEFAULT_UPDATE_DATA, type StoredUpdateData } from './updater';

/** Minimal key-value store, implemented over storage.local (and in-memory for tests). */
export interface KvStore {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
  remove(key: string): Promise<void>;
}

export class ExtensionKvStore implements KvStore {
  async get(key: string): Promise<unknown> {
    const r = (await ext.storage.local.get(key)) as Record<string, unknown>;
    return r[key];
  }
  async set(key: string, value: unknown): Promise<void> {
    await ext.storage.local.set({ [key]: value });
  }
  async remove(key: string): Promise<void> {
    await ext.storage.local.remove(key);
  }
}

export class MemoryKvStore implements KvStore {
  data = new Map<string, unknown>();
  async get(key: string) {
    const v = this.data.get(key);
    return v === undefined ? undefined : JSON.parse(JSON.stringify(v));
  }
  async set(key: string, value: unknown) {
    this.data.set(key, JSON.parse(JSON.stringify(value)));
  }
  async remove(key: string) {
    this.data.delete(key);
  }
}

const K_SESSION = 'session';
const K_VAULT = 'vault';
const K_GEN = 'genOptions';
const K_DEVICE = 'deviceIdentifier';
const K_SERVER = 'lastServerUrl';
const K_EMAIL = 'lastEmail';
const K_UPDATE = 'updateState';
const K_NEVER_SAVE = 'neverSaveHosts';

export const EMPTY_VAULT: VaultData = { logins: [], rawCiphers: {}, folders: [] };

export class Storage {
  constructor(private kv: KvStore) {}

  async getSession(): Promise<VaultSession | null> {
    return ((await this.kv.get(K_SESSION)) as VaultSession | undefined) ?? null;
  }
  async setSession(s: VaultSession): Promise<void> {
    await this.kv.set(K_SESSION, s);
  }
  async clearSession(): Promise<void> {
    await this.kv.remove(K_SESSION);
  }

  async getVault(): Promise<VaultData> {
    return ((await this.kv.get(K_VAULT)) as VaultData | undefined) ?? { ...EMPTY_VAULT, logins: [], rawCiphers: {}, folders: [] };
  }
  async setVault(v: VaultData): Promise<void> {
    await this.kv.set(K_VAULT, v);
  }
  async clearVault(): Promise<void> {
    await this.kv.remove(K_VAULT);
  }

  async getGenOptions(): Promise<PasswordGenOptions> {
    const o = (await this.kv.get(K_GEN)) as Partial<PasswordGenOptions> | undefined;
    return { ...DEFAULT_GEN_OPTIONS, ...(o ?? {}) };
  }
  async setGenOptions(o: PasswordGenOptions): Promise<void> {
    await this.kv.set(K_GEN, o);
  }

  /** Generated once, then reused forever so the server sees one stable device. */
  async getDeviceIdentifier(): Promise<string> {
    let id = (await this.kv.get(K_DEVICE)) as string | undefined;
    if (!id) {
      id = globalThis.crypto.randomUUID();
      await this.kv.set(K_DEVICE, id);
    }
    return id;
  }

  async getLastLoginHints(): Promise<{ serverUrl: string; email: string }> {
    return {
      serverUrl: ((await this.kv.get(K_SERVER)) as string) ?? '',
      email: ((await this.kv.get(K_EMAIL)) as string) ?? '',
    };
  }
  async setLastLoginHints(serverUrl: string, email: string): Promise<void> {
    await this.kv.set(K_SERVER, serverUrl);
    await this.kv.set(K_EMAIL, email);
  }

  async getUpdateData(): Promise<StoredUpdateData> {
    const raw = (await this.kv.get(K_UPDATE)) as Partial<StoredUpdateData> | undefined;
    return { ...DEFAULT_UPDATE_DATA, ...(raw ?? {}) };
  }
  async setUpdateData(data: StoredUpdateData): Promise<void> {
    await this.kv.set(K_UPDATE, data);
  }

  async getNeverSaveHosts(): Promise<string[]> {
    const raw = (await this.kv.get(K_NEVER_SAVE)) as string[] | undefined;
    return Array.isArray(raw) ? raw : [];
  }
  async addNeverSaveHost(host: string): Promise<string[]> {
    const normalized = host.trim().toLowerCase();
    const list = await this.getNeverSaveHosts();
    if (!normalized || list.includes(normalized)) return list;
    const next = [...list, normalized].sort();
    await this.kv.set(K_NEVER_SAVE, next);
    return next;
  }
  async removeNeverSaveHost(host: string): Promise<string[]> {
    const normalized = host.trim().toLowerCase();
    const next = (await this.getNeverSaveHosts()).filter((h) => h !== normalized);
    await this.kv.set(K_NEVER_SAVE, next);
    return next;
  }
}
