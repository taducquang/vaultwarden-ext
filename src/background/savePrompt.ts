import { ext, isFirefox } from '../shared/browser';
import type { DecryptedLogin, PendingSavePrompt } from '../shared/types';
import { matchLogins, parseUrl } from '../shared/uriMatch';
import { originKey } from './tabState';

const PENDING_KEY = 'vwPendingSavePrompt';
const STEP_USERS_KEY = 'vwCapturedStepUsers';
const PENDING_TTL_MS = 10 * 60 * 1000;
const STEP_USER_TTL_MS = 10 * 60 * 1000;
export const SAVE_NOTIF_PREFIX = 'vw-save:';

export interface CapturedLoginInput {
  url: string;
  title?: string;
  username: string;
  password: string;
}

function stripWww(hostname: string): string {
  return hostname.startsWith('www.') ? hostname.slice(4) : hostname;
}

function sameSiteHost(login: DecryptedLogin, targetHostname: string): boolean {
  const target = stripWww(targetHostname);
  return login.uris.some((u) => {
    const lu = parseUrl(u.uri);
    return !!lu && stripWww(lu.hostname) === target;
  });
}

/**
 * Pure decision logic for whether a submitted login should prompt to save/update,
 * or be ignored (already saved, empty password, non-web URL, or never-save host).
 */
export function evaluateCapturedLogin(
  input: CapturedLoginInput,
  existingLogins: DecryptedLogin[],
  neverSaveHosts: string[],
  now = Date.now(),
  id = `${now}-${Math.random().toString(36).slice(2, 8)}`,
  serverUrl = '',
): PendingSavePrompt | null {
  const password = input.password ?? '';
  if (!password) return null;
  const parsed = parseUrl(input.url);
  if (!parsed) return null;

  if (serverUrl) {
    const srv = parseUrl(serverUrl);
    if (srv && srv.protocol === parsed.protocol && srv.host === parsed.host) return null;
  }

  const host = parsed.host;
  const neverSet = new Set(neverSaveHosts.map((h) => h.trim().toLowerCase()));
  if (neverSet.has(host) || neverSet.has(parsed.hostname)) return null;

  const username = (input.username ?? '').trim();
  const userLower = username.toLowerCase();
  const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname;
  const cleanUrl = `${parsed.protocol}//${parsed.host}${cleanPath}`;

  // Only match existing logins on the same host (ignoring leading www.) so registering
  // on sub2.example.com never overwrites an existing account on sub1.example.com.
  const matches = matchLogins(existingLogins, input.url).filter((l) => sameSiteHost(l, parsed.hostname));

  // Already saved verbatim -> never prompt
  if (
    matches.some((l) => {
      if (l.password !== password) return false;
      if (!userLower) return true;
      return l.username.trim().toLowerCase() === userLower;
    })
  ) {
    return null;
  }

  // Same username on this site with a different password -> offer to update password
  if (userLower) {
    const sameUser = matches.find((l) => l.username.trim().toLowerCase() === userLower);
    if (sameUser) {
      return {
        id,
        mode: 'update',
        existingLoginId: sameUser.id,
        name: sameUser.name,
        host,
        url: cleanUrl,
        username: sameUser.username || username,
        password,
        at: now,
      };
    }
  }

  return {
    id,
    mode: 'create',
    name: stripWww(parsed.hostname),
    host,
    url: cleanUrl,
    username,
    password,
    at: now,
  };
}

type StepUserMap = Record<string, { username: string; at: number }>;

/**
 * Stores pending save prompts and Step-1 captured usernames in storage.session
 * (survives MV3 service-worker sleep, never persisted to disk).
 */
export class SavePromptStore {
  private pendingMem: PendingSavePrompt | null = null;
  private stepUsersMem: StepUserMap = {};

  private hasSessionStorage(): boolean {
    return typeof ext !== 'undefined' && !!ext?.storage?.session;
  }

  async getPending(now = Date.now()): Promise<PendingSavePrompt | null> {
    if (this.hasSessionStorage()) {
      try {
        const res = (await ext.storage.session.get(PENDING_KEY)) as Record<string, unknown>;
        const raw = res?.[PENDING_KEY] as PendingSavePrompt | undefined;
        this.pendingMem = raw ?? null;
      } catch {
        /* use memory fallback */
      }
    }
    if (!this.pendingMem || now - this.pendingMem.at >= PENDING_TTL_MS) {
      this.pendingMem = null;
      return null;
    }
    return this.pendingMem;
  }

  async setPending(prompt: PendingSavePrompt | null): Promise<void> {
    this.pendingMem = prompt;
    if (this.hasSessionStorage()) {
      try {
        if (prompt) await ext.storage.session.set({ [PENDING_KEY]: prompt });
        else await ext.storage.session.remove(PENDING_KEY);
      } catch {
        /* ignore */
      }
    }
  }

  private async loadStepUsers(): Promise<StepUserMap> {
    if (this.hasSessionStorage()) {
      try {
        const res = (await ext.storage.session.get(STEP_USERS_KEY)) as Record<string, unknown>;
        const raw = res?.[STEP_USERS_KEY];
        if (raw && typeof raw === 'object') this.stepUsersMem = { ...(raw as StepUserMap) };
      } catch {
        /* fallback */
      }
    }
    return this.stepUsersMem;
  }

  private async saveStepUsers(map: StepUserMap): Promise<void> {
    this.stepUsersMem = map;
    if (this.hasSessionStorage()) {
      try {
        await ext.storage.session.set({ [STEP_USERS_KEY]: map });
      } catch {
        /* ignore */
      }
    }
  }

  async rememberStepUsername(tabId: number, url: string, username: string, now = Date.now()): Promise<void> {
    const trimmed = username.trim();
    if (!trimmed) return;
    const all = await this.loadStepUsers();
    for (const [k, v] of Object.entries(all)) {
      if (now - v.at >= STEP_USER_TTL_MS) delete all[k];
    }
    all[`${tabId}|${originKey(url)}`] = { username: trimmed, at: now };
    await this.saveStepUsers(all);
  }

  async getStepUsername(tabId: number, url: string, now = Date.now()): Promise<string> {
    const all = await this.loadStepUsers();
    const hit = all[`${tabId}|${originKey(url)}`];
    if (!hit || now - hit.at >= STEP_USER_TTL_MS) return '';
    return hit.username;
  }

  async clearTab(tabId: number): Promise<void> {
    const all = await this.loadStepUsers();
    const prefix = `${tabId}|`;
    let changed = false;
    for (const k of Object.keys(all)) {
      if (k.startsWith(prefix)) {
        delete all[k];
        changed = true;
      }
    }
    if (changed) await this.saveStepUsers(all);
  }
}

export async function showSaveNotification(prompt: PendingSavePrompt): Promise<void> {
  if (typeof ext === 'undefined' || !ext?.notifications?.create) return;
  const notifId = `${SAVE_NOTIF_PREFIX}${prompt.id}`;
  const title =
    prompt.mode === 'update'
      ? `Update password for ${prompt.name}?`
      : `Save login for ${prompt.name}?`;
  const userPrefix = prompt.username ? `${prompt.username} — ` : '';
  const iconUrl = ext.runtime.getURL('icons/icon128.png');

  try {
    if (isFirefox) {
      await ext.notifications.create(notifId, {
        type: 'basic',
        iconUrl,
        title,
        message: `${userPrefix}Click to save or ignore.`,
      });
    } else {
      await ext.notifications.create(notifId, {
        type: 'basic',
        iconUrl,
        title,
        message: `${userPrefix}Click Save, Ignore, or click here to edit.`,
        buttons: [
          { title: prompt.mode === 'update' ? 'Update password' : 'Save login' },
          { title: 'Ignore' },
        ],
        priority: 2,
      });
    }
  } catch {
    /* notifications may be disabled by OS/browser; badge + popup card still work */
  }
}

export async function clearSaveNotification(promptId: string): Promise<void> {
  if (typeof ext === 'undefined' || !ext?.notifications?.clear) return;
  try {
    await ext.notifications.clear(`${SAVE_NOTIF_PREFIX}${promptId}`);
  } catch {
    /* ignore */
  }
}
