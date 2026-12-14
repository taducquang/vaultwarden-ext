import { ext } from '../shared/browser';
import type { DecryptedLogin, LoginContext } from '../shared/types';

export type FillStep = 'username' | 'password' | 'both' | 'otp';

export interface TabLoginEntry {
  loginId: string;
  step: FillStep;
  at: number;
}

const STORAGE_KEY = 'vwTabLoginState';
const TTL_MS = 15 * 60 * 1000;
const MAX_ENTRIES = 50;
export const CYCLE_WINDOW_MS = 10_000;

export function originKey(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return url;
  }
}

export function tabStateKey(tabId: number, url: string): string {
  return `${tabId}|${originKey(url)}`;
}

export function pageStepFromContext(ctx: LoginContext | null): 'username' | 'password' | 'both' | null {
  if (!ctx) return null;
  if (ctx.hasUsername && ctx.hasPassword) return 'both';
  if (ctx.hasPassword) return 'password';
  if (ctx.hasUsername) return 'username';
  return null;
}

export function stepFromFilled(filled: string[] | undefined): FillStep | null {
  if (!filled || filled.length === 0) return null;
  const hasU = filled.includes('username');
  const hasP = filled.includes('password');
  if (hasU && hasP) return 'both';
  if (hasP) return 'password';
  if (hasU) return 'username';
  return null;
}

export interface ResolveAutofillParams {
  matches: DecryptedLogin[];
  context: LoginContext | null;
  prev: TabLoginEntry | null;
  allowCycle: boolean;
  now?: number;
  cycleWindowMs?: number;
}

/**
 * Selects which matching login to fill for an implicit autofill (e.g. keyboard shortcut).
 *
 * - Repeated press on the same step within the cycle window cycles through matches.
 * - Moving from Step 1 (username) to Step 2 (password) keeps the same login instead of cycling.
 * - If the page already shows or holds a candidate username (e.g. Vaultwarden/Google/Microsoft
 *   Step 2 "Logging in as ...", hidden/readonly username input, or typed username on a combined
 *   form), that username picks the matching login even without Step 1 tracking.
 */
export function resolveAutofillLogin(params: ResolveAutofillParams): DecryptedLogin | null {
  const { matches, context, prev, allowCycle, now = Date.now(), cycleWindowMs = CYCLE_WINDOW_MS } = params;
  if (matches.length === 0) return null;

  const currentStep = pageStepFromContext(context);
  const prevIdx = prev ? matches.findIndex((m) => m.id === prev.loginId) : -1;
  const prevLogin = prevIdx >= 0 ? matches[prevIdx] : null;

  if (allowCycle && prevLogin && currentStep !== null && prev!.step === currentStep && now - prev!.at < cycleWindowMs) {
    return matches[(prevIdx + 1) % matches.length];
  }

  const hint = currentStep !== 'username' ? context?.matchedUsername?.trim().toLowerCase() ?? '' : '';
  if (hint) {
    const byUser = matches.filter((m) => m.username.trim().toLowerCase() === hint);
    if (byUser.length > 0) {
      if (prevLogin && byUser.some((m) => m.id === prevLogin.id)) return prevLogin;
      return byUser[0];
    }
  }

  if (currentStep === 'password' && prevLogin) {
    return prevLogin;
  }

  return matches[0];
}

/**
 * Selects which matching login to use for implicit 2FA / TOTP filling:
 * prefers the active login from earlier steps on this tab if it has TOTP,
 * otherwise the highest-ranked matching login that has a TOTP secret.
 */
export function resolveTotpLogin(matches: DecryptedLogin[], prev: TabLoginEntry | null): DecryptedLogin | null {
  if (matches.length === 0) return null;
  if (prev) {
    const prevLogin = matches.find((m) => m.id === prev.loginId);
    if (prevLogin?.totp) return prevLogin;
  }
  return matches.find((m) => !!m.totp) ?? null;
}

type StateMap = Record<string, TabLoginEntry>;

/**
 * Stores recent per-tab/origin login choices so multi-step logins survive MV3
 * service-worker restarts. Uses storage.session when available, with an
 * in-memory fallback for tests or environments without storage.session.
 */
export class TabLoginStore {
  private mem: StateMap = {};

  private hasSessionStorage(): boolean {
    return typeof ext !== 'undefined' && !!ext?.storage?.session;
  }

  private async loadAll(): Promise<StateMap> {
    if (this.hasSessionStorage()) {
      try {
        const res = (await ext.storage.session.get(STORAGE_KEY)) as Record<string, unknown>;
        const raw = res?.[STORAGE_KEY];
        if (raw && typeof raw === 'object') {
          this.mem = { ...(raw as StateMap) };
        }
      } catch {
        /* fall back to in-memory copy */
      }
    }
    return this.mem;
  }

  private async saveAll(map: StateMap): Promise<void> {
    this.mem = map;
    if (this.hasSessionStorage()) {
      try {
        await ext.storage.session.set({ [STORAGE_KEY]: map });
      } catch {
        /* ignore */
      }
    }
  }

  private prune(map: StateMap, now: number): StateMap {
    const entries = Object.entries(map).filter(([, e]) => now - e.at < TTL_MS);
    if (entries.length > MAX_ENTRIES) {
      entries.sort((a, b) => b[1].at - a[1].at);
      entries.length = MAX_ENTRIES;
    }
    return Object.fromEntries(entries);
  }

  async get(tabId: number, url: string, now = Date.now()): Promise<TabLoginEntry | null> {
    const all = await this.loadAll();
    const entry = all[tabStateKey(tabId, url)];
    if (!entry || now - entry.at >= TTL_MS) return null;
    return entry;
  }

  async set(tabId: number, url: string, entry: TabLoginEntry): Promise<void> {
    const all = this.prune(await this.loadAll(), entry.at);
    all[tabStateKey(tabId, url)] = entry;
    await this.saveAll(all);
  }

  async clearTab(tabId: number): Promise<void> {
    const all = await this.loadAll();
    const prefix = `${tabId}|`;
    let changed = false;
    for (const k of Object.keys(all)) {
      if (k.startsWith(prefix)) {
        delete all[k];
        changed = true;
      }
    }
    if (changed) await this.saveAll(all);
  }
}
