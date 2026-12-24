import { ext } from '../shared/browser';
import type { Storage } from '../shared/storage';
import type { DecryptedLogin, PendingHttpAuthPrompt } from '../shared/types';
import { matchLogins, parseUrl } from '../shared/uriMatch';
import { closeHttpAuthPopup, openHttpAuthPopup } from './popout';
import type { SessionManager } from './sessionManager';

const SUBMITTED_SESSION_KEY = 'vwHttpAuthSubmitted';
const SUBMITTED_TTL_MS = 2 * 60 * 1000;
const OBSERVED_TTL_MS = 2 * 60 * 1000;
const MAX_OBSERVED_ENTRIES = 100;
const SUCCESS_DEDUPE_TTL_MS = 10_000;

export interface HttpAuthSuccessCapture {
  url: string;
  captureUrl: string;
  host: string;
  realm: string;
  scheme: string;
  username: string;
  password: string;
  tabId: number;
  windowId?: number;
}

export interface HttpAuthManagerDeps {
  sm: SessionManager;
  storage: Storage;
  openPopup?: (requestId: string, anchorWindowId?: number) => Promise<boolean>;
  closePopup?: () => Promise<void>;
  getTabWindowId?: (tabId: number) => Promise<number | undefined>;
  onAuthSuccess?: (capture: HttpAuthSuccessCapture) => Promise<void> | void;
  now?: () => number;
}

interface AuthWaiter {
  requestId: string;
  tabId: number;
  url: string;
  captureUrl: string;
  resolve: (res: chrome.webRequest.BlockingResponse) => void;
}

interface ActiveHttpAuthGroup {
  requestId: string;
  challengeKey: string;
  windowId?: number;
  prompt: PendingHttpAuthPrompt;
  waiters: AuthWaiter[];
}

interface SubmittedAuthRecord {
  requestId: string;
  tabId: number;
  windowId?: number;
  url: string;
  captureUrl: string;
  host: string;
  realm: string;
  scheme: string;
  username: string;
  password: string;
  attempt: number;
  at: number;
}

type SubmittedSessionMap = Record<string, SubmittedAuthRecord>;

function stripWww(hostname: string): string {
  return hostname.startsWith('www.') ? hostname.slice(4) : hostname;
}

function isSameOrigin(urlA: string, urlB: string): boolean {
  try {
    return new URL(urlA).origin === new URL(urlB).origin;
  } catch {
    return false;
  }
}

/**
 * Decodes an HTTP `Authorization: Basic <base64>` header into UTF-8 username/password.
 * Splits on the first colon so passwords containing `:` are preserved verbatim.
 */
export function parseBasicAuthHeader(headerValue: string): { username: string; password: string } | null {
  const match = headerValue.match(/^basic\s+([A-Za-z0-9+/=]+)\s*$/i);
  if (!match) return null;
  const encoded = match[1];
  if (!encoded) return null;
  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  const sep = decoded.indexOf(':');
  if (sep < 0) return null;
  return {
    username: decoded.slice(0, sep),
    password: decoded.slice(sep + 1),
  };
}

/**
 * Matches only logins whose URI hostname equals the target hostname (ignoring leading `www.`),
 * so credentials for sibling subdomains (e.g. `vw.xn--yia.net`) never leak onto `design.xn--yia.net`.
 */
export function sameHttpAuthHost(login: DecryptedLogin, targetHostname: string): boolean {
  const target = stripWww(targetHostname.toLowerCase());
  return login.uris.some((u) => {
    const lu = parseUrl(u.uri);
    return !!lu && stripWww(lu.hostname) === target;
  });
}

/**
 * Strips credentials, query params, and fragments. For subresources (favicons, XHR/fetch),
 * returns only the origin so saved logins store the clean site URL instead of `/api/me`.
 */
export function normalizeCaptureUrl(rawUrl: string, resourceType?: string): string {
  const parsed = parseUrl(rawUrl);
  if (!parsed) return rawUrl;
  if (resourceType && resourceType !== 'main_frame') {
    return `${parsed.protocol}//${parsed.host}`;
  }
  const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname;
  return `${parsed.protocol}//${parsed.host}${cleanPath}`;
}

async function defaultGetTabWindowId(tabId: number): Promise<number | undefined> {
  if (tabId < 0 || typeof ext === 'undefined' || !ext?.tabs?.get) return undefined;
  try {
    const tab = await ext.tabs.get(tabId);
    return typeof tab?.windowId === 'number' ? tab.windowId : undefined;
  } catch {
    return undefined;
  }
}

export class HttpAuthManager {
  private active: ActiveHttpAuthGroup | null = null;
  private queue: ActiveHttpAuthGroup[] = [];
  private submitted = new Map<string, SubmittedAuthRecord>();
  private observedBasic = new Map<string, SubmittedAuthRecord>();
  private bypassedRequests = new Set<string>();
  private recentSuccesses = new Map<string, number>();
  private sessionChain: Promise<void> = Promise.resolve();

  private openPopup: (requestId: string, anchorWindowId?: number) => Promise<boolean>;
  private closePopup: () => Promise<void>;
  private getTabWindowId: (tabId: number) => Promise<number | undefined>;
  private now: () => number;

  constructor(private deps: HttpAuthManagerDeps) {
    this.openPopup = deps.openPopup ?? openHttpAuthPopup;
    this.closePopup = deps.closePopup ?? closeHttpAuthPopup;
    this.getTabWindowId = deps.getTabWindowId ?? defaultGetTabWindowId;
    this.now = deps.now ?? (() => Date.now());
  }

  private hasSessionStorage(): boolean {
    return typeof ext !== 'undefined' && !!ext?.storage?.session;
  }

  private queueSessionOp(fn: () => Promise<void>): Promise<void> {
    const next = this.sessionChain.then(fn, fn);
    this.sessionChain = next.catch(() => undefined);
    return next;
  }

  private async loadSubmittedSessionMap(): Promise<SubmittedSessionMap> {
    if (!this.hasSessionStorage()) return {};
    try {
      const res = (await ext.storage.session.get(SUBMITTED_SESSION_KEY)) as Record<string, unknown>;
      const raw = res?.[SUBMITTED_SESSION_KEY];
      if (raw && typeof raw === 'object') return { ...(raw as SubmittedSessionMap) };
    } catch {
      /* ignore session storage errors */
    }
    return {};
  }

  private async saveSubmittedSessionMap(map: SubmittedSessionMap): Promise<void> {
    if (!this.hasSessionStorage()) return;
    try {
      if (Object.keys(map).length === 0) await ext.storage.session.remove(SUBMITTED_SESSION_KEY);
      else await ext.storage.session.set({ [SUBMITTED_SESSION_KEY]: map });
    } catch {
      /* ignore session storage errors */
    }
  }

  private pruneSubmittedMemory(now: number): void {
    for (const [k, v] of this.submitted) {
      if (now - v.at >= SUBMITTED_TTL_MS) this.submitted.delete(k);
    }
  }

  private pruneObservedMemory(now: number): void {
    for (const [k, v] of this.observedBasic) {
      if (now - v.at >= OBSERVED_TTL_MS) this.observedBasic.delete(k);
    }
    while (this.observedBasic.size > MAX_OBSERVED_ENTRIES) {
      const oldest = this.observedBasic.keys().next().value;
      if (oldest === undefined) break;
      this.observedBasic.delete(oldest);
    }
  }

  private pruneSuccesses(now: number): void {
    for (const [k, at] of this.recentSuccesses) {
      if (now - at >= SUCCESS_DEDUPE_TTL_MS) this.recentSuccesses.delete(k);
    }
  }

  private async setSubmittedRecords(records: SubmittedAuthRecord[]): Promise<void> {
    const now = this.now();
    this.pruneSubmittedMemory(now);
    for (const rec of records) this.submitted.set(rec.requestId, rec);
    if (!this.hasSessionStorage()) return;
    await this.queueSessionOp(async () => {
      const map = await this.loadSubmittedSessionMap();
      for (const [k, v] of Object.entries(map)) {
        if (now - v.at >= SUBMITTED_TTL_MS) delete map[k];
      }
      for (const rec of records) map[rec.requestId] = rec;
      await this.saveSubmittedSessionMap(map);
    });
  }

  private async takeSubmitted(requestId: string): Promise<SubmittedAuthRecord | null> {
    const now = this.now();
    let hit: SubmittedAuthRecord | null = this.submitted.get(requestId) ?? null;
    this.submitted.delete(requestId);
    if (this.hasSessionStorage()) {
      await this.queueSessionOp(async () => {
        const map = await this.loadSubmittedSessionMap();
        if (!hit && map[requestId]) hit = map[requestId];
        let changed = false;
        if (requestId in map) {
          delete map[requestId];
          changed = true;
        }
        for (const [k, v] of Object.entries(map)) {
          if (now - v.at >= SUBMITTED_TTL_MS) {
            delete map[k];
            changed = true;
          }
        }
        if (changed) await this.saveSubmittedSessionMap(map);
      });
    }
    if (!hit || now - hit.at >= SUBMITTED_TTL_MS) return null;
    return hit;
  }

  private async clearAllSubmitted(): Promise<void> {
    this.submitted.clear();
    if (!this.hasSessionStorage()) return;
    await this.queueSessionOp(async () => {
      await this.saveSubmittedSessionMap({});
    });
  }

  getPendingPrompt(): PendingHttpAuthPrompt | null {
    return this.active?.prompt ?? null;
  }

  private resolveWaiters(waiters: AuthWaiter[], res: chrome.webRequest.BlockingResponse): void {
    for (const w of waiters) {
      try {
        w.resolve(res);
      } catch {
        /* ignore already-settled callback errors */
      }
    }
  }

  private startNextQueued(): boolean {
    if (this.active || this.queue.length === 0) return false;
    const next = this.queue.shift()!;
    this.active = next;
    void this.openPopupForGroup(next, true);
    return true;
  }

  private async openPopupForGroup(group: ActiveHttpAuthGroup, closeIfExhausted = false): Promise<void> {
    let opened = false;
    try {
      opened = await this.openPopup(group.requestId, group.windowId);
    } catch {
      opened = false;
    }
    if (!opened && this.active === group) {
      this.active = null;
      this.resolveWaiters(group.waiters, {});
      if (!this.startNextQueued() && closeIfExhausted) {
        try {
          await this.closePopup();
        } catch {
          /* ignore */
        }
      }
    }
  }

  private findGroupByChallengeKey(challengeKey: string): ActiveHttpAuthGroup | null {
    if (this.active?.challengeKey === challengeKey) return this.active;
    return this.queue.find((g) => g.challengeKey === challengeKey) ?? null;
  }

  async handleAuthRequired(
    details: chrome.webRequest.WebAuthenticationChallengeDetails,
  ): Promise<chrome.webRequest.BlockingResponse> {
    if (details.isProxy || details.tabId < 0 || this.bypassedRequests.has(details.requestId)) {
      return {};
    }
    const parsed = parseUrl(details.url);
    if (!parsed) return {};

    await this.deps.sm.hydrate();
    if (!this.deps.sm.isUnlocked()) return {};

    const serverUrl = this.deps.sm.getServerUrl();
    if (serverUrl && isSameOrigin(details.url, serverUrl)) return {};

    // Always consume any prior submitted record & observed header on a 401 retry
    // so rejected credentials can never be saved later.
    const prevSubmitted = await this.takeSubmitted(details.requestId);
    this.observedBasic.delete(details.requestId);

    const origin = `${parsed.protocol}//${parsed.host}`;
    const realm = details.realm ?? '';
    const scheme = details.scheme || 'Basic';
    const challengeKey = `${origin}|${realm}|${scheme.toLowerCase()}`;
    const captureUrl = normalizeCaptureUrl(details.url, details.type);

    const existingGroup = this.findGroupByChallengeKey(challengeKey);
    if (existingGroup) {
      return new Promise<chrome.webRequest.BlockingResponse>((resolve) => {
        existingGroup.waiters.push({
          requestId: details.requestId,
          tabId: details.tabId,
          url: details.url,
          captureUrl,
          resolve,
        });
      });
    }

    const candidates = matchLogins(this.deps.sm.getLogins(), details.url)
      .filter((l) => sameHttpAuthHost(l, parsed.hostname))
      .map((l) => ({ loginId: l.id, name: l.name, username: l.username }));

    if (!prevSubmitted && candidates.length === 0) {
      const neverHosts = await this.deps.storage.getNeverSaveHosts();
      const neverSet = new Set(neverHosts.map((h) => h.trim().toLowerCase()));
      if (neverSet.has(parsed.host) || neverSet.has(parsed.hostname)) {
        return {};
      }
    }

    const windowId = await this.getTabWindowId(details.tabId);

    // Re-check coalescing after async lookups in case a parallel challenge arrived meanwhile.
    const racedGroup = this.findGroupByChallengeKey(challengeKey);
    if (racedGroup) {
      return new Promise<chrome.webRequest.BlockingResponse>((resolve) => {
        racedGroup.waiters.push({
          requestId: details.requestId,
          tabId: details.tabId,
          url: details.url,
          captureUrl,
          resolve,
        });
      });
    }

    const prompt: PendingHttpAuthPrompt = {
      requestId: details.requestId,
      url: captureUrl,
      host: parsed.host,
      realm,
      scheme,
      candidates,
      ...(prevSubmitted
        ? {
            prefillUsername: prevSubmitted.username,
            errorMessage: 'Incorrect username or password. Please try again.',
            attempt: prevSubmitted.attempt + 1,
          }
        : { attempt: 1 }),
      at: this.now(),
    };

    return new Promise<chrome.webRequest.BlockingResponse>((resolve) => {
      const group: ActiveHttpAuthGroup = {
        requestId: details.requestId,
        challengeKey,
        windowId,
        prompt,
        waiters: [
          {
            requestId: details.requestId,
            tabId: details.tabId,
            url: details.url,
            captureUrl,
            resolve,
          },
        ],
      };

      if (this.active) {
        this.queue.push(group);
      } else {
        this.active = group;
        void this.openPopupForGroup(group, false);
      }
    });
  }

  async resolveDecision(args: {
    requestId: string;
    decision: 'submit' | 'fallback' | 'cancel';
    loginId?: string;
    username?: string;
    password?: string;
  }): Promise<{ ok: boolean; error?: string; hasNext?: boolean }> {
    const cur = this.active;
    if (!cur || cur.requestId !== args.requestId) {
      return { ok: false, error: 'HTTP authentication prompt expired' };
    }

    if (args.decision === 'submit') {
      let username = '';
      let password = '';
      if (args.loginId) {
        await this.deps.sm.hydrate();
        if (this.active !== cur) {
          return { ok: false, error: 'HTTP authentication prompt expired' };
        }
        const saved = this.deps.sm.getLogin(args.loginId);
        if (!saved) return { ok: false, error: 'Selected login no longer exists.' };
        username = saved.username;
        password = saved.password;
      } else {
        username = args.username ?? '';
        password = args.password ?? '';
        if (!username && !password) {
          return { ok: false, error: 'Enter a username or password.' };
        }
      }

      this.active = null;
      const now = this.now();
      const records: SubmittedAuthRecord[] = cur.waiters.map((w) => ({
        requestId: w.requestId,
        tabId: w.tabId,
        windowId: cur.windowId,
        url: w.url,
        captureUrl: w.captureUrl,
        host: cur.prompt.host,
        realm: cur.prompt.realm,
        scheme: cur.prompt.scheme,
        username,
        password,
        attempt: cur.prompt.attempt,
        at: now,
      }));
      await this.setSubmittedRecords(records);

      const hasNext = this.queue.length > 0;
      try {
        if (!hasNext) {
          try {
            await this.closePopup();
          } catch {
            /* ignore */
          }
        }
      } finally {
        this.resolveWaiters(cur.waiters, { authCredentials: { username, password } });
      }
      if (hasNext) this.startNextQueued();
      return { ok: true, hasNext };
    }

    this.active = null;
    const hasNext = this.queue.length > 0;
    if (args.decision === 'fallback') {
      for (const w of cur.waiters) this.bypassedRequests.add(w.requestId);
    }
    try {
      if (!hasNext) {
        try {
          await this.closePopup();
        } catch {
          /* ignore */
        }
      }
    } finally {
      this.resolveWaiters(cur.waiters, args.decision === 'fallback' ? {} : { cancel: true });
    }
    if (hasNext) this.startNextQueued();
    return { ok: true, hasNext };
  }

  handleSendHeaders(details: chrome.webRequest.WebRequestHeadersDetails): void {
    if (details.tabId < 0 || !details.requestHeaders || this.submitted.has(details.requestId)) return;
    const parsed = parseUrl(details.url);
    if (!parsed) return;
    const serverUrl = this.deps.sm.getServerUrl();
    if (serverUrl && isSameOrigin(details.url, serverUrl)) return;

    const authHeader = details.requestHeaders.find((h) => h.name.toLowerCase() === 'authorization');
    if (!authHeader?.value) return;
    const creds = parseBasicAuthHeader(authHeader.value);
    if (!creds || !creds.password) return;

    const now = this.now();
    this.pruneObservedMemory(now);
    this.observedBasic.set(details.requestId, {
      requestId: details.requestId,
      tabId: details.tabId,
      url: details.url,
      captureUrl: normalizeCaptureUrl(details.url, details.type),
      host: parsed.host,
      realm: '',
      scheme: 'Basic',
      username: creds.username,
      password: creds.password,
      attempt: 1,
      at: now,
    });
  }

  async handleResponse(
    details: { requestId: string; statusCode: number },
    isFinal: boolean,
  ): Promise<void> {
    if (details.statusCode === 401 || details.statusCode === 407) {
      this.observedBasic.delete(details.requestId);
      if (isFinal) {
        await this.takeSubmitted(details.requestId);
        this.bypassedRequests.delete(details.requestId);
      }
      return;
    }

    const sub = await this.takeSubmitted(details.requestId);
    const obs = this.observedBasic.get(details.requestId) ?? null;
    this.observedBasic.delete(details.requestId);
    if (isFinal) this.bypassedRequests.delete(details.requestId);

    const win = sub ?? obs;
    if (!win || !win.password) return;

    await this.deps.sm.hydrate();
    if (!this.deps.sm.isUnlocked()) return;
    const serverUrl = this.deps.sm.getServerUrl();
    if (serverUrl && isSameOrigin(win.url, serverUrl)) return;

    const now = this.now();
    this.pruneSuccesses(now);
    const dedupeKey = `${win.host}|${win.username.trim().toLowerCase()}|${win.password}`;
    if (this.recentSuccesses.has(dedupeKey)) return;
    this.recentSuccesses.set(dedupeKey, now);

    const windowId = win.windowId ?? (await this.getTabWindowId(win.tabId));
    await this.deps.onAuthSuccess?.({
      url: win.url,
      captureUrl: win.captureUrl,
      host: win.host,
      realm: win.realm,
      scheme: win.scheme,
      username: win.username,
      password: win.password,
      tabId: win.tabId,
      windowId,
    });
  }

  handleError(requestId: string): void {
    void this.takeSubmitted(requestId);
    this.observedBasic.delete(requestId);
    this.bypassedRequests.delete(requestId);

    const nextQueue: ActiveHttpAuthGroup[] = [];
    for (const group of this.queue) {
      const kept: AuthWaiter[] = [];
      const dropped: AuthWaiter[] = [];
      for (const w of group.waiters) {
        if (w.requestId === requestId) dropped.push(w);
        else kept.push(w);
      }
      if (dropped.length > 0) this.resolveWaiters(dropped, { cancel: true });
      if (kept.length > 0) {
        group.waiters = kept;
        nextQueue.push(group);
      }
    }
    this.queue = nextQueue;

    if (this.active) {
      const kept: AuthWaiter[] = [];
      const dropped: AuthWaiter[] = [];
      for (const w of this.active.waiters) {
        if (w.requestId === requestId) dropped.push(w);
        else kept.push(w);
      }
      if (dropped.length > 0) {
        this.resolveWaiters(dropped, { cancel: true });
        this.active.waiters = kept;
        if (this.active.waiters.length === 0) {
          this.active = null;
          if (!this.startNextQueued()) void this.closePopup();
        }
      }
    }
  }

  async handlePopupWindowClosed(): Promise<void> {
    const cur = this.active;
    if (!cur) return;
    this.active = null;
    this.resolveWaiters(cur.waiters, { cancel: true });
    this.startNextQueued();
  }

  handleTabClosed(tabId: number): void {
    const nextQueue: ActiveHttpAuthGroup[] = [];
    for (const group of this.queue) {
      const kept: AuthWaiter[] = [];
      const dropped: AuthWaiter[] = [];
      for (const w of group.waiters) {
        if (w.tabId === tabId) dropped.push(w);
        else kept.push(w);
      }
      if (dropped.length > 0) this.resolveWaiters(dropped, { cancel: true });
      if (kept.length > 0) {
        group.waiters = kept;
        nextQueue.push(group);
      }
    }
    this.queue = nextQueue;

    if (this.active) {
      const kept: AuthWaiter[] = [];
      const dropped: AuthWaiter[] = [];
      for (const w of this.active.waiters) {
        if (w.tabId === tabId) dropped.push(w);
        else kept.push(w);
      }
      if (dropped.length > 0) {
        this.resolveWaiters(dropped, { cancel: true });
        this.active.waiters = kept;
        if (this.active.waiters.length === 0) {
          this.active = null;
          if (!this.startNextQueued()) void this.closePopup();
        }
      }
    }
  }

  async abortAll(): Promise<void> {
    const cur = this.active;
    const queued = this.queue;
    this.active = null;
    this.queue = [];
    if (cur) this.resolveWaiters(cur.waiters, { cancel: true });
    for (const group of queued) this.resolveWaiters(group.waiters, { cancel: true });
    this.observedBasic.clear();
    this.bypassedRequests.clear();
    this.recentSuccesses.clear();
    await this.clearAllSubmitted();
    try {
      await this.closePopup();
    } catch {
      /* ignore */
    }
  }
}
