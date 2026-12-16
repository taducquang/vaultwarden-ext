import type { UpdateState } from './types';

export const GITHUB_REPO = 'taducquang/vaultwarden-ext';
export const RELEASES_API_URL = `https://api.github.com/repos/${GITHUB_REPO}/releases/latest`;
export const RELEASES_PAGE_URL = `https://github.com/${GITHUB_REPO}/releases/latest`;

export type BrowserTarget = 'chrome' | 'firefox';

export interface StoredUpdateData {
  latestVersion: string | null;
  releaseUrl: string;
  downloadUrl: string;
  releaseNotes: string;
  publishedAt: string;
  checkedAt: number;
  etag: string;
  dismissedVersion: string;
  autoCheck: boolean;
  lastError: string;
}

export const DEFAULT_UPDATE_DATA: StoredUpdateData = {
  latestVersion: null,
  releaseUrl: RELEASES_PAGE_URL,
  downloadUrl: RELEASES_PAGE_URL,
  releaseNotes: '',
  publishedAt: '',
  checkedAt: 0,
  etag: '',
  dismissedVersion: '',
  autoCheck: true,
  lastError: '',
};

export function normalizeVersion(raw: string): string {
  return raw.trim().replace(/^v/i, '');
}

/**
 * Compares two semver strings (ignoring optional leading "v").
 * Returns >0 if a > b, <0 if a < b, 0 if equal.
 */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => {
    const clean = normalizeVersion(v);
    const [core, pre = ''] = clean.split('-', 2);
    const nums = core.split('.').map((p) => {
      const n = Number.parseInt(p, 10);
      return Number.isFinite(n) ? n : 0;
    });
    return { nums, pre };
  };
  const pa = parse(a);
  const pb = parse(b);
  const len = Math.max(pa.nums.length, pb.nums.length, 3);
  for (let i = 0; i < len; i++) {
    const diff = (pa.nums[i] ?? 0) - (pb.nums[i] ?? 0);
    if (diff !== 0) return diff;
  }
  // Stable release outranks prerelease of the same version
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre && !pb.pre) return -1;
  return pa.pre.localeCompare(pb.pre);
}

export function isUpdateAvailable(currentVersion: string, latestVersion: string | null): boolean {
  if (!currentVersion || !latestVersion) return false;
  return compareVersions(latestVersion, currentVersion) > 0;
}

export function toPublicUpdateState(
  currentVersion: string,
  stored: StoredUpdateData,
  canAutoUpdate = false,
): UpdateState {
  const current = normalizeVersion(currentVersion);
  const latest = stored.latestVersion ? normalizeVersion(stored.latestVersion) : null;
  return {
    currentVersion: current,
    latestVersion: latest,
    updateAvailable: isUpdateAvailable(current, latest),
    canAutoUpdate,
    releaseUrl: stored.releaseUrl || RELEASES_PAGE_URL,
    downloadUrl: stored.downloadUrl || stored.releaseUrl || RELEASES_PAGE_URL,
    releaseNotes: stored.releaseNotes,
    publishedAt: stored.publishedAt,
    checkedAt: stored.checkedAt,
    dismissedVersion: stored.dismissedVersion,
    autoCheck: stored.autoCheck,
    lastError: stored.lastError,
  };
}

interface GithubAsset {
  name?: string;
  browser_download_url?: string;
}

interface GithubRelease {
  tag_name?: string;
  html_url?: string;
  body?: string;
  published_at?: string;
  draft?: boolean;
  prerelease?: boolean;
  assets?: GithubAsset[];
}

export function pickAssetDownloadUrl(
  assets: GithubAsset[] | undefined,
  target: BrowserTarget,
  fallbackUrl: string,
): string {
  if (!assets || assets.length === 0) return fallbackUrl;
  const preferredExt = target === 'firefox' ? ['.xpi', '.zip'] : ['.crx', '.zip'];
  for (const ext of preferredExt) {
    const match = assets.find((a) => {
      const name = (a.name ?? '').toLowerCase();
      return name.includes(`-${target}${ext}`) && !!a.browser_download_url;
    });
    if (match?.browser_download_url) return match.browser_download_url;
  }
  return fallbackUrl;
}

function buildDirectDownloadUrl(tag: string, target: BrowserTarget): string {
  const file =
    target === 'firefox'
      ? `vaultwarden-ext-${tag}-firefox.xpi`
      : `vaultwarden-ext-${tag}-chrome.crx`;
  return `https://github.com/${GITHUB_REPO}/releases/download/${tag}/${file}`;
}

export interface FetchReleaseOptions {
  target: BrowserTarget;
  etag?: string;
  fetchImpl?: typeof fetch;
  now?: number;
}

export type FetchReleaseResult =
  | { status: 'not_modified'; checkedAt: number }
  | {
      status: 'ok';
      latestVersion: string;
      releaseUrl: string;
      downloadUrl: string;
      releaseNotes: string;
      publishedAt: string;
      etag: string;
      checkedAt: number;
    }
  | { status: 'error'; error: string; checkedAt: number };

/**
 * Checks the public GitHub repository's latest release.
 * Uses ETag (304 responses don't consume GitHub's unauthenticated API rate limit)
 * and falls back to the HTML redirect URL if the API is rate-limited.
 */
export async function fetchLatestRelease(opts: FetchReleaseOptions): Promise<FetchReleaseResult> {
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const checkedAt = opts.now ?? Date.now();

  const headers: Record<string, string> = { Accept: 'application/vnd.github+json' };
  if (opts.etag) headers['If-None-Match'] = opts.etag;

  try {
    const res = await fetchFn(RELEASES_API_URL, { headers, cache: 'no-store' });
    if (res.status === 304) {
      return { status: 'not_modified', checkedAt };
    }
    if (res.ok) {
      const data = (await res.json()) as GithubRelease;
      const tag = (data.tag_name ?? '').trim();
      const latestVersion = normalizeVersion(tag);
      if (!latestVersion) {
        return { status: 'error', error: 'Latest release has no version tag', checkedAt };
      }
      const releaseUrl = data.html_url || RELEASES_PAGE_URL;
      const downloadUrl = pickAssetDownloadUrl(data.assets, opts.target, releaseUrl);
      return {
        status: 'ok',
        latestVersion,
        releaseUrl,
        downloadUrl,
        releaseNotes: (data.body ?? '').trim(),
        publishedAt: data.published_at ?? '',
        etag: res.headers.get('etag') ?? '',
        checkedAt,
      };
    }

    // Fallback when GitHub REST API is rate-limited (403/429): follow /releases/latest redirect.
    if (res.status === 403 || res.status === 429) {
      const pageRes = await fetchFn(RELEASES_PAGE_URL, { redirect: 'follow', cache: 'no-store' });
      const m = /\/releases\/tag\/(v?[^/?#]+)/i.exec(pageRes.url ?? '');
      if (pageRes.ok && m) {
        const tag = m[1];
        const latestVersion = normalizeVersion(tag);
        return {
          status: 'ok',
          latestVersion,
          releaseUrl: pageRes.url,
          downloadUrl: buildDirectDownloadUrl(tag, opts.target),
          releaseNotes: '',
          publishedAt: '',
          etag: '',
          checkedAt,
        };
      }
    }

    return { status: 'error', error: `GitHub returned HTTP ${res.status}`, checkedAt };
  } catch (e) {
    return { status: 'error', error: e instanceof Error ? e.message : 'Network error', checkedAt };
  }
}
