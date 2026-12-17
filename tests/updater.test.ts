import { describe, expect, it, vi } from 'vitest';
import { BrowserUpdateApplier } from '../src/background/updateApplier';
import { UpdateManager } from '../src/background/updateManager';
import { MemoryKvStore, Storage } from '../src/shared/storage';
import {
  compareVersions,
  fetchLatestRelease,
  isUpdateAvailable,
  pickAssetDownloadUrl,
} from '../src/shared/updater';

const jsonRes = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

describe('version comparison', () => {
  it('compares semver strings with or without leading v', () => {
    expect(compareVersions('1.0.1', '1.0.0')).toBeGreaterThan(0);
    expect(compareVersions('v1.2.0', '1.1.9')).toBeGreaterThan(0);
    expect(compareVersions('v2.0.0', 'v1.99.99')).toBeGreaterThan(0);
    expect(compareVersions('v1.1.0', '1.1.0')).toBe(0);
    expect(compareVersions('1.0.0', '1.0.1')).toBeLessThan(0);
    expect(compareVersions('1.1.0', '1.1.0-beta.1')).toBeGreaterThan(0);
  });

  it('reports updateAvailable accurately', () => {
    expect(isUpdateAvailable('1.0.1', '1.1.0')).toBe(true);
    expect(isUpdateAvailable('1.1.0', '1.1.0')).toBe(false);
    expect(isUpdateAvailable('1.2.0', '1.1.0')).toBe(false);
    expect(isUpdateAvailable('1.1.0', null)).toBe(false);
  });
});

describe('asset selection & GitHub release fetching', () => {
  const assets = [
    { name: 'vaultwarden-ext-v1.2.0-chrome.zip', browser_download_url: 'https://dl/chrome.zip' },
    { name: 'vaultwarden-ext-v1.2.0-chrome.crx', browser_download_url: 'https://dl/chrome.crx' },
    { name: 'vaultwarden-ext-v1.2.0-firefox.zip', browser_download_url: 'https://dl/firefox.zip' },
    { name: 'vaultwarden-ext-v1.2.0-firefox.xpi', browser_download_url: 'https://dl/firefox.xpi' },
  ];

  it('picks browser-specific download asset (prefers .crx on Chrome, .xpi on Firefox, falls back to .zip)', () => {
    expect(pickAssetDownloadUrl(assets, 'chrome', 'https://fallback')).toBe('https://dl/chrome.crx');
    expect(pickAssetDownloadUrl([assets[0]], 'chrome', 'https://fallback')).toBe('https://dl/chrome.zip');
    expect(pickAssetDownloadUrl(assets, 'firefox', 'https://fallback')).toBe('https://dl/firefox.xpi');
    expect(pickAssetDownloadUrl([assets[0], assets[2]], 'firefox', 'https://fallback')).toBe('https://dl/firefox.zip');
    expect(pickAssetDownloadUrl([], 'chrome', 'https://fallback')).toBe('https://fallback');
  });

  it('parses latest release and passes ETag on subsequent requests', async () => {
    const fetchImpl = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonRes(
          {
            tag_name: 'v1.2.0',
            html_url: 'https://github.com/taducquang/vaultwarden-ext/releases/tag/v1.2.0',
            body: 'Bug fixes',
            published_at: '2026-12-14T00:00:00Z',
            assets,
          },
          200,
          { etag: '"abc123"' },
        ),
      )
      .mockResolvedValueOnce(new Response(null, { status: 304 }));

    const r1 = await fetchLatestRelease({ target: 'chrome', fetchImpl, now: 1000 });
    expect(r1).toEqual({
      status: 'ok',
      latestVersion: '1.2.0',
      releaseUrl: 'https://github.com/taducquang/vaultwarden-ext/releases/tag/v1.2.0',
      downloadUrl: 'https://dl/chrome.crx',
      releaseNotes: 'Bug fixes',
      publishedAt: '2026-12-14T00:00:00Z',
      etag: '"abc123"',
      checkedAt: 1000,
    });

    const r2 = await fetchLatestRelease({ target: 'chrome', etag: '"abc123"', fetchImpl, now: 2000 });
    expect(r2).toEqual({ status: 'not_modified', checkedAt: 2000 });
    expect(fetchImpl.mock.calls[1][1]?.headers).toMatchObject({ 'If-None-Match': '"abc123"' });
  });

  it('falls back to /releases/latest redirect when GitHub API returns 403 rate-limit', async () => {
    const redirected = new Response('', { status: 200 });
    Object.defineProperty(redirected, 'url', {
      value: 'https://github.com/taducquang/vaultwarden-ext/releases/tag/v1.3.0',
    });
    const fetchImpl = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response('rate limit', { status: 403 }))
      .mockResolvedValueOnce(redirected);

    const res = await fetchLatestRelease({ target: 'chrome', fetchImpl, now: 5000 });
    expect(res).toMatchObject({
      status: 'ok',
      latestVersion: '1.3.0',
      downloadUrl:
        'https://github.com/taducquang/vaultwarden-ext/releases/download/v1.3.0/vaultwarden-ext-v1.3.0-chrome.crx',
    });
  });

  it('returns an error status on network failure without throwing', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockRejectedValue(new Error('offline'));
    const res = await fetchLatestRelease({ target: 'chrome', fetchImpl, now: 5000 });
    expect(res).toEqual({ status: 'error', error: 'offline', checkedAt: 5000 });
  });
});

describe('UpdateManager', () => {
  it('checks, caches, throttles auto-checks, single-flights, and clears banner after upgrade', async () => {
    const storage = new Storage(new MemoryKvStore());
    let installedVersion = '1.1.0';
    let clock = 10_000;
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      jsonRes(
        {
          tag_name: 'v1.2.0',
          html_url: 'https://github.com/taducquang/vaultwarden-ext/releases/tag/v1.2.0',
          assets: [{ name: 'vaultwarden-ext-v1.2.0-chrome.zip', browser_download_url: 'https://dl/1.2.0.zip' }],
        },
        200,
        { etag: '"e1"' },
      ),
    );

    const mgr = new UpdateManager({
      storage,
      target: 'chrome',
      getCurrentVersion: () => installedVersion,
      fetchImpl,
      now: () => clock,
    });

    // Concurrent checks single-flight into one HTTP request
    const [a, b] = await Promise.all([mgr.check(), mgr.check()]);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(a.updateAvailable).toBe(true);
    expect(b.latestVersion).toBe('1.2.0');

    // Auto-check within 1 hour is skipped
    clock += 10 * 60 * 1000;
    await mgr.check();
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    // Manual forced check runs immediately
    fetchImpl.mockResolvedValueOnce(new Response(null, { status: 304 }));
    const forced = await mgr.check({ force: true });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(forced.updateAvailable).toBe(true);
    expect(forced.latestVersion).toBe('1.2.0');

    // Dismissing hides banner for 1.2.0
    const dismissed = await mgr.dismiss('v1.2.0');
    expect(dismissed.dismissedVersion).toBe('1.2.0');

    // Disabling autoCheck skips non-forced checks even after > 1 hour
    await mgr.setAutoCheck(false);
    clock += 2 * 60 * 60 * 1000;
    await mgr.check();
    expect(fetchImpl).toHaveBeenCalledTimes(2);

    // Offline failure preserves previously known latest version
    fetchImpl.mockRejectedValueOnce(new Error('network down'));
    const failed = await mgr.check({ force: true });
    expect(failed.latestVersion).toBe('1.2.0');
    expect(failed.lastError).toBe('network down');

    // Once user upgrades to 1.2.0, updateAvailable automatically becomes false
    installedVersion = '1.2.0';
    const afterUpgrade = await mgr.getState();
    expect(afterUpgrade.updateAvailable).toBe(false);
  });
});

describe('BrowserUpdateApplier (Chromium 2-phase CRX staging)', () => {
  function makeSession() {
    const map = new Map<string, unknown>();
    return {
      map,
      sessionGet: async (k: string) => map.get(k),
      sessionSet: async (k: string, v: unknown) => {
        map.set(k, v);
      },
      sessionRemove: async (k: string) => {
        map.delete(k);
      },
    };
  }

  it('waits for onUpdateAvailable before calling reload() so a single click installs the new version', async () => {
    const session = makeSession();
    const reload = vi.fn();
    let triggerStaged!: () => void;

    const applier = new BrowserUpdateApplier({
      getCurrentVersion: () => '1.3.6',
      requestUpdateCheck: async () => {
        // Chromium returns update_available BEFORE the CRX finishes downloading
        triggerStaged = () => {
          void applier.onUpdateAvailable('1.3.7');
        };
        return { status: 'update_available', version: '1.3.7' };
      },
      reload,
      ...session,
      waitTimeoutMs: 5000,
      reloadDelayMs: 10,
    });

    const applyPromise = applier.apply();
    // Wait a tick — requestUpdateCheck has resolved, but onUpdateAvailable has NOT fired yet
    await new Promise((r) => setTimeout(r, 30));
    expect(reload).not.toHaveBeenCalled();

    // Now Chromium finishes downloading & staging the CRX and fires onUpdateAvailable
    triggerStaged();
    const res = await applyPromise;
    expect(res.ok).toBe(true);
    expect(res.message).toContain('1.3.7');

    await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  });

  it('remembers staged updates across service-worker restart via session storage and clears after onInstalled', async () => {
    const session = makeSession();
    const reload = vi.fn();
    const requestUpdateCheck = vi.fn(async () => ({ status: 'no_update' }));

    // Service worker #1 receives onUpdateAvailable in the background
    const worker1 = new BrowserUpdateApplier({
      getCurrentVersion: () => '1.3.6',
      requestUpdateCheck,
      reload,
      ...session,
      reloadDelayMs: 5,
    });
    await worker1.onUpdateAvailable('1.3.7');
    expect(reload).not.toHaveBeenCalled();

    // Service worker #2 wakes up later and user clicks Update -> reloads immediately without requestUpdateCheck
    const worker2 = new BrowserUpdateApplier({
      getCurrentVersion: () => '1.3.6',
      requestUpdateCheck,
      reload,
      ...session,
      reloadDelayMs: 5,
    });
    const res = await worker2.apply();
    expect(res.ok).toBe(true);
    expect(requestUpdateCheck).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(1));

    // After upgrade finishes (now running 1.3.7), clearState/version check ensures stale state does not re-reload
    await worker2.clearState();
    const worker3 = new BrowserUpdateApplier({
      getCurrentVersion: () => '1.3.7',
      requestUpdateCheck,
      reload,
      ...session,
      reloadDelayMs: 5,
    });
    const resAfter = await worker3.apply();
    expect(resAfter.ok).toBe(false);
    expect(requestUpdateCheck).toHaveBeenCalledTimes(1);
  });

  it('does not reload prematurely if download takes longer than waitTimeoutMs, and auto-reloads once staged later', async () => {
    const session = makeSession();
    const reload = vi.fn();
    const applier = new BrowserUpdateApplier({
      getCurrentVersion: () => '1.3.6',
      requestUpdateCheck: async () => ({ status: 'update_available', version: '1.3.7' }),
      reload,
      ...session,
      waitTimeoutMs: 30,
      reloadDelayMs: 5,
    });

    const res = await applier.apply();
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/downloading/i);
    expect(reload).not.toHaveBeenCalled();

    // Download eventually completes -> auto-reload kicks in cleanly
    await applier.onUpdateAvailable('1.3.7');
    await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  });
});
