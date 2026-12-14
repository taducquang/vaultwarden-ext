import type { Storage } from '../shared/storage';
import type { UpdateState } from '../shared/types';
import {
  fetchLatestRelease,
  normalizeVersion,
  toPublicUpdateState,
  type BrowserTarget,
} from '../shared/updater';

const AUTO_CHECK_MIN_INTERVAL_MS = 60 * 60 * 1000; // avoid redundant checks within 1 hour on rapid restarts

export interface UpdateManagerDeps {
  storage: Storage;
  target: BrowserTarget;
  getCurrentVersion: () => string;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export class UpdateManager {
  private inFlight: Promise<UpdateState> | null = null;

  constructor(private deps: UpdateManagerDeps) {}

  private now(): number {
    return this.deps.now ? this.deps.now() : Date.now();
  }

  async getState(): Promise<UpdateState> {
    const stored = await this.deps.storage.getUpdateData();
    return toPublicUpdateState(this.deps.getCurrentVersion(), stored);
  }

  async check(opts: { force?: boolean } = {}): Promise<UpdateState> {
    if (this.inFlight) return this.inFlight;
    this.inFlight = this.doCheck(!!opts.force).finally(() => {
      this.inFlight = null;
    });
    return this.inFlight;
  }

  private async doCheck(force: boolean): Promise<UpdateState> {
    const stored = await this.deps.storage.getUpdateData();
    const now = this.now();
    if (!force) {
      if (!stored.autoCheck) {
        return toPublicUpdateState(this.deps.getCurrentVersion(), stored);
      }
      if (stored.checkedAt > 0 && now - stored.checkedAt < AUTO_CHECK_MIN_INTERVAL_MS) {
        return toPublicUpdateState(this.deps.getCurrentVersion(), stored);
      }
    }

    const res = await fetchLatestRelease({
      target: this.deps.target,
      etag: stored.etag || undefined,
      fetchImpl: this.deps.fetchImpl,
      now,
    });

    if (res.status === 'not_modified') {
      const next = { ...stored, checkedAt: res.checkedAt, lastError: '' };
      await this.deps.storage.setUpdateData(next);
      return toPublicUpdateState(this.deps.getCurrentVersion(), next);
    }

    if (res.status === 'ok') {
      const next = {
        ...stored,
        latestVersion: res.latestVersion,
        releaseUrl: res.releaseUrl,
        downloadUrl: res.downloadUrl,
        releaseNotes: res.releaseNotes,
        publishedAt: res.publishedAt,
        etag: res.etag || stored.etag,
        checkedAt: res.checkedAt,
        lastError: '',
      };
      await this.deps.storage.setUpdateData(next);
      return toPublicUpdateState(this.deps.getCurrentVersion(), next);
    }

    // Network/API error: preserve last known release info, record error without disrupting vault.
    const next = { ...stored, lastError: res.error };
    await this.deps.storage.setUpdateData(next);
    return toPublicUpdateState(this.deps.getCurrentVersion(), next);
  }

  async setAutoCheck(enabled: boolean): Promise<UpdateState> {
    const stored = await this.deps.storage.getUpdateData();
    const next = { ...stored, autoCheck: enabled };
    await this.deps.storage.setUpdateData(next);
    return toPublicUpdateState(this.deps.getCurrentVersion(), next);
  }

  async dismiss(version: string): Promise<UpdateState> {
    const stored = await this.deps.storage.getUpdateData();
    const next = { ...stored, dismissedVersion: normalizeVersion(version) };
    await this.deps.storage.setUpdateData(next);
    return toPublicUpdateState(this.deps.getCurrentVersion(), next);
  }
}
