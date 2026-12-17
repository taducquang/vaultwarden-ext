import { ext } from '../shared/browser';
import { compareVersions } from '../shared/updater';

const STAGED_VERSION_KEY = 'vwStagedUpdateVersion';
const AUTO_RELOAD_KEY = 'vwAutoReloadOnStaged';

export interface UpdateCheckResult {
  status: string;
  version?: string;
}

export interface UpdateApplierDeps {
  getCurrentVersion: () => string;
  requestUpdateCheck?: () => Promise<UpdateCheckResult>;
  reload?: () => void;
  sessionGet?: (key: string) => Promise<unknown>;
  sessionSet?: (key: string, value: unknown) => Promise<void>;
  sessionRemove?: (key: string) => Promise<void>;
  /** How long APPLY_UPDATE waits for Chromium's onUpdateAvailable after requestUpdateCheck returns update_available. */
  waitTimeoutMs?: number;
  /** Small delay before runtime.reload() so the RPC response reaches the popup first. */
  reloadDelayMs?: number;
}

function defaultRequestUpdateCheck(): Promise<UpdateCheckResult> {
  if (typeof ext === 'undefined' || typeof ext.runtime?.requestUpdateCheck !== 'function') {
    return Promise.reject(new Error('In-browser auto-update is not available for unpacked installs.'));
  }
  return new Promise<UpdateCheckResult>((resolve, reject) => {
    let settled = false;
    const done = (res: UpdateCheckResult) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };
    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    try {
      const maybePromise = ext.runtime.requestUpdateCheck((status, details) => {
        done({ status, version: details?.version });
      }) as unknown as Promise<unknown> | undefined;
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then((val) => {
          if (Array.isArray(val)) {
            done({ status: String(val[0] ?? ''), version: (val[1] as { version?: string } | undefined)?.version });
          } else if (val && typeof val === 'object') {
            const o = val as { status?: string; version?: string };
            done({ status: String(o.status ?? ''), version: o.version });
          }
        }, fail);
      }
    } catch (e) {
      fail(e);
    }
  });
}

async function defaultSessionGet(key: string): Promise<unknown> {
  if (typeof ext === 'undefined' || !ext?.storage?.session) return undefined;
  try {
    const r = (await ext.storage.session.get(key)) as Record<string, unknown>;
    return r?.[key];
  } catch {
    return undefined;
  }
}

async function defaultSessionSet(key: string, value: unknown): Promise<void> {
  if (typeof ext === 'undefined' || !ext?.storage?.session) return;
  try {
    await ext.storage.session.set({ [key]: value });
  } catch {
    /* ignore */
  }
}

async function defaultSessionRemove(key: string): Promise<void> {
  if (typeof ext === 'undefined' || !ext?.storage?.session) return;
  try {
    await ext.storage.session.remove(key);
  } catch {
    /* ignore */
  }
}

/**
 * Coordinates Chromium's two-phase CRX update lifecycle:
 *   1. `runtime.requestUpdateCheck()` returns `update_available` as soon as `updates.xml`
 *      reports a newer version — BEFORE the `.crx` is downloaded & unpacked.
 *   2. `runtime.onUpdateAvailable` fires AFTER the `.crx` has finished downloading,
 *      verifying, and staging. Only THEN will `runtime.reload()` actually swap in the new version.
 *
 * Calling `runtime.reload()` during step 1 reloads the OLD version and closes the popup.
 * This applier waits for step 2 (persisting staged state in `storage.session` across
 * service-worker sleeps) so a single click on Update completes the upgrade cleanly.
 */
export class BrowserUpdateApplier {
  private memStagedVersion: string | null = null;
  private memAutoReload = false;
  private stagedWaiters: Array<(version: string) => void> = [];
  private reloadScheduled = false;

  private requestUpdateCheck: () => Promise<UpdateCheckResult>;
  private reload: () => void;
  private sessionGet: (key: string) => Promise<unknown>;
  private sessionSet: (key: string, value: unknown) => Promise<void>;
  private sessionRemove: (key: string) => Promise<void>;
  private waitTimeoutMs: number;
  private reloadDelayMs: number;

  constructor(private deps: UpdateApplierDeps) {
    this.requestUpdateCheck = deps.requestUpdateCheck ?? defaultRequestUpdateCheck;
    this.reload = deps.reload ?? (() => ext.runtime.reload());
    this.sessionGet = deps.sessionGet ?? defaultSessionGet;
    this.sessionSet = deps.sessionSet ?? defaultSessionSet;
    this.sessionRemove = deps.sessionRemove ?? defaultSessionRemove;
    this.waitTimeoutMs = deps.waitTimeoutMs ?? 25_000;
    this.reloadDelayMs = deps.reloadDelayMs ?? 120;
  }

  private async getStagedVersion(): Promise<string | null> {
    if (!this.memStagedVersion) {
      const stored = await this.sessionGet(STAGED_VERSION_KEY);
      if (typeof stored === 'string' && stored) this.memStagedVersion = stored;
    }
    if (this.memStagedVersion && compareVersions(this.memStagedVersion, this.deps.getCurrentVersion()) <= 0) {
      // Already running this version or newer (stale entry from before reload).
      await this.clearState();
      return null;
    }
    return this.memStagedVersion;
  }

  private async setStagedVersion(version: string | null): Promise<void> {
    this.memStagedVersion = version;
    if (version) await this.sessionSet(STAGED_VERSION_KEY, version);
    else await this.sessionRemove(STAGED_VERSION_KEY);
  }

  private async getAutoReload(): Promise<boolean> {
    if (!this.memAutoReload) {
      const stored = await this.sessionGet(AUTO_RELOAD_KEY);
      if (stored === true) this.memAutoReload = true;
    }
    return this.memAutoReload;
  }

  private async setAutoReload(enabled: boolean): Promise<void> {
    this.memAutoReload = enabled;
    if (enabled) await this.sessionSet(AUTO_RELOAD_KEY, true);
    else await this.sessionRemove(AUTO_RELOAD_KEY);
  }

  private scheduleReload() {
    if (this.reloadScheduled) return;
    this.reloadScheduled = true;
    setTimeout(() => {
      this.reload();
    }, this.reloadDelayMs);
  }

  /** Called from `ext.runtime.onInstalled` after an upgrade finishes. */
  async clearState(): Promise<void> {
    this.reloadScheduled = false;
    await this.setStagedVersion(null);
    await this.setAutoReload(false);
  }

  /** Called from `ext.runtime.onUpdateAvailable` once the browser has finished staging the new CRX. */
  async onUpdateAvailable(version: string): Promise<void> {
    const clean = version || 'latest';
    await this.setStagedVersion(clean);
    const waiters = this.stagedWaiters.splice(0, this.stagedWaiters.length);
    for (const w of waiters) w(clean);

    // If the user already clicked Update (even if the popup closed while downloading), apply now.
    if (await this.getAutoReload()) {
      await this.setAutoReload(false);
      this.scheduleReload();
    }
  }

  private createStagedWaiter(): { promise: Promise<string | null>; cancel: () => void } {
    let finish!: (v: string | null) => void;
    let timer!: ReturnType<typeof setTimeout>;
    const onReady = (v: string) => finish(v);
    const promise = new Promise<string | null>((resolve) => {
      let settled = false;
      finish = (v: string | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const idx = this.stagedWaiters.indexOf(onReady);
        if (idx >= 0) this.stagedWaiters.splice(idx, 1);
        resolve(v);
      };
      timer = setTimeout(() => finish(null), this.waitTimeoutMs);
      this.stagedWaiters.push(onReady);
    });
    return { promise, cancel: () => finish(null) };
  }

  async apply(): Promise<{ ok: boolean; message?: string; error?: string }> {
    const alreadyStaged = await this.getStagedVersion();
    if (alreadyStaged) {
      await this.setAutoReload(false);
      this.scheduleReload();
      return { ok: true, message: `Applying v${alreadyStaged} and reloading…` };
    }

    // Register waiter BEFORE requestUpdateCheck so a fast onUpdateAvailable can't race ahead.
    const waiter = this.createStagedWaiter();
    try {
      await this.setAutoReload(true);
      const res = await this.requestUpdateCheck();

      // Check if onUpdateAvailable already fired during requestUpdateCheck
      const stagedNow = await this.getStagedVersion();
      if (stagedNow) {
        waiter.cancel();
        await this.setAutoReload(false);
        this.scheduleReload();
        return { ok: true, message: `Applying v${stagedNow} and reloading…` };
      }

      if (res.status === 'update_available') {
        // Wait for Chromium to finish downloading, verifying, and staging the CRX.
        const stagedVersion = await waiter.promise;
        if (stagedVersion) {
          await this.setAutoReload(false);
          this.scheduleReload();
          return { ok: true, message: `Applying v${stagedVersion} and reloading…` };
        }
        // Leave autoReload=true so if download finishes shortly after timeout, it still reloads automatically.
        return {
          ok: false,
          error: 'Still downloading the update in the background. It will reload automatically when ready, or click Update in helium://extensions.',
        };
      }

      waiter.cancel();
      await this.setAutoReload(false);
      if (res.status === 'throttled') {
        return { ok: false, error: 'Browser throttled update checks. Open helium://extensions (or chrome://extensions) and click Update.' };
      }
      return { ok: false, error: 'No CRX update ready yet. Try again shortly or click Update on the extensions page.' };
    } catch (e) {
      waiter.cancel();
      await this.setAutoReload(false);
      return { ok: false, error: e instanceof Error ? e.message : 'Update check failed' };
    }
  }
}
