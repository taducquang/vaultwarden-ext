import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  HttpAuthManager,
  normalizeCaptureUrl,
  parseBasicAuthHeader,
  sameHttpAuthHost,
  type HttpAuthSuccessCapture,
} from '../src/background/httpAuthManager';
import {
  clearHttpAuthPopupWindowId,
  closeHttpAuthPopup,
  openHttpAuthPopup,
} from '../src/background/popout';
import { evaluateCapturedLogin } from '../src/background/savePrompt';
import { SessionManager } from '../src/background/sessionManager';
import { api } from '../src/shared/api';
import { MemoryKvStore, Storage } from '../src/shared/storage';
import type { DecryptedLogin } from '../src/shared/types';
import { FakeVaultwarden } from './helpers/fakeServer';

function authDetails(
  overrides: Partial<chrome.webRequest.WebAuthenticationChallengeDetails> & {
    initiator?: string;
    documentUrl?: string;
    originUrl?: string;
  } = {},
): chrome.webRequest.WebAuthenticationChallengeDetails {
  return {
    requestId: 'req-1',
    url: 'https://design.xn--yia.net/',
    method: 'GET',
    frameId: 0,
    parentFrameId: -1,
    tabId: 12,
    type: 'main_frame',
    timeStamp: Date.now(),
    statusLine: 'HTTP/1.1 401 Unauthorized',
    statusCode: 401,
    scheme: 'Basic',
    realm: 'OpenDesign',
    challenger: { host: 'design.xn--yia.net', port: 443 },
    isProxy: false,
    ...overrides,
  };
}

function sendHeadersDetails(
  overrides: Partial<chrome.webRequest.WebRequestHeadersDetails> = {},
): chrome.webRequest.WebRequestHeadersDetails {
  return {
    requestId: 'hdr-1',
    url: 'https://design.xn--yia.net/api/me',
    method: 'GET',
    frameId: 0,
    parentFrameId: -1,
    tabId: 12,
    type: 'xmlhttprequest',
    timeStamp: Date.now(),
    documentId: 'doc-1',
    documentLifecycle: 'active',
    frameType: 'outermost_frame',
    requestHeaders: [],
    ...overrides,
  };
}

function encodeBasic(user: string, pass: string): string {
  return `Basic ${Buffer.from(`${user}:${pass}`, 'utf8').toString('base64')}`;
}

async function createUnlockedEnv() {
  const server = await FakeVaultwarden.create();
  server.install();
  await server.addLogin({
    id: 'vw-login',
    name: 'Vaultwarden',
    username: 'vault-user',
    password: 'vault-password',
    uri: 'https://vw.xn--yia.net/',
  });
  await server.addLogin({
    id: 'auth-login',
    name: 'AuthGate',
    username: 'auth-user',
    password: 'auth-password',
    uri: 'https://auth.xn--yia.net/',
  });

  const storage = new Storage(new MemoryKvStore());
  const sm = new SessionManager({ api, storage });
  return { server, storage, sm };
}

describe('HTTP auth pure helpers', () => {
  it('parses Basic Authorization headers (ASCII, UTF-8, colons in password, case-insensitivity)', () => {
    expect(parseBasicAuthHeader(encodeBasic('open-design', 'secret-token'))).toEqual({
      username: 'open-design',
      password: 'secret-token',
    });
    expect(parseBasicAuthHeader(encodeBasic('admin', 'p@ss:with:colons'))).toEqual({
      username: 'admin',
      password: 'p@ss:with:colons',
    });
    expect(parseBasicAuthHeader(encodeBasic('người-dùng', 'mật:khẩu'))).toEqual({
      username: 'người-dùng',
      password: 'mật:khẩu',
    });
    expect(parseBasicAuthHeader(`basic   ${Buffer.from('u:p').toString('base64')}  `)).toEqual({
      username: 'u',
      password: 'p',
    });
    expect(parseBasicAuthHeader('Bearer eyJhbGciOiJIUzI1NiJ9')).toBeNull();
    expect(parseBasicAuthHeader('Basic ')).toBeNull();
    expect(parseBasicAuthHeader('Basic !!!invalid!!!')).toBeNull();
    expect(parseBasicAuthHeader(`Basic ${Buffer.from('no-colon-here').toString('base64')}`)).toBeNull();
  });

  it('normalizes capture URLs by stripping credentials/query/hash and subresource paths', () => {
    expect(normalizeCaptureUrl('https://u:p@design.xn--yia.net/app?foo=bar#hash', 'main_frame')).toBe(
      'https://design.xn--yia.net/app',
    );
    expect(normalizeCaptureUrl('https://design.xn--yia.net/', 'main_frame')).toBe(
      'https://design.xn--yia.net',
    );
    expect(normalizeCaptureUrl('https://design.xn--yia.net/favicon.ico?v=2', 'image')).toBe(
      'https://design.xn--yia.net',
    );
    expect(normalizeCaptureUrl('https://design.xn--yia.net/api/me', 'xmlhttprequest')).toBe(
      'https://design.xn--yia.net',
    );
  });

  it('matches only exact hostnames (ignoring leading www.) and never sibling subdomains', () => {
    const base: DecryptedLogin = {
      id: '1',
      name: 'VW',
      username: 'u',
      password: 'p',
      totp: '',
      notes: '',
      uris: [{ uri: 'https://vw.xn--yia.net/login', match: null }],
      folderId: null,
      organizationId: null,
      favorite: false,
    };
    expect(sameHttpAuthHost(base, 'vw.xn--yia.net')).toBe(true);
    expect(sameHttpAuthHost(base, 'www.vw.xn--yia.net')).toBe(true);
    expect(sameHttpAuthHost(base, 'design.xn--yia.net')).toBe(false);
  });
});

describe('HttpAuthManager end-to-end', () => {
  it('falls back to native dialog when locked, proxy, tabId < 0, own server URL, or never-save host', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    const openPopup = vi.fn(async () => true);
    const mgr = new HttpAuthManager({ sm, storage, openPopup });

    // Locked vault
    expect(await mgr.handleAuthRequired(authDetails())).toEqual({});
    expect(openPopup).not.toHaveBeenCalled();

    // Unlock vault
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    // Proxy auth
    expect(await mgr.handleAuthRequired(authDetails({ isProxy: true }))).toEqual({});
    // Non-tab request
    expect(await mgr.handleAuthRequired(authDetails({ tabId: -1 }))).toEqual({});
    // Own Vaultwarden server origin
    expect(await mgr.handleAuthRequired(authDetails({ url: `${server.url}/api/sync` }))).toEqual({});
    // Non-http scheme
    expect(await mgr.handleAuthRequired(authDetails({ url: 'chrome://settings' }))).toEqual({});
    // Never-save host with no saved candidate
    await storage.addNeverSaveHost('design.xn--yia.net');
    expect(await mgr.handleAuthRequired(authDetails())).toEqual({});

    expect(openPopup).not.toHaveBeenCalled();
  });

  it('captures new HTTP Basic Auth login on design.xn--yia.net with no sibling subdomain leakage', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const captures: HttpAuthSuccessCapture[] = [];
    const openPopup = vi.fn(async () => true);
    const closePopup = vi.fn(async () => undefined);
    const getTabWindowId = vi.fn(async () => 42);
    const mgr = new HttpAuthManager({
      sm,
      storage,
      openPopup,
      closePopup,
      getTabWindowId,
      onAuthSuccess: (cap) => {
        captures.push(cap);
      },
    });

    const authPromise = mgr.handleAuthRequired(authDetails({ requestId: 'od-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('od-1'));

    const prompt = mgr.getPendingPrompt()!;
    expect(prompt.host).toBe('design.xn--yia.net');
    expect(prompt.realm).toBe('OpenDesign');
    expect(prompt.candidates).toEqual([]); // vw.xn--yia.net and auth.xn--yia.net must NOT leak
    expect(openPopup).toHaveBeenCalledWith('od-1', 42);

    const resolved = await mgr.resolveDecision({
      requestId: 'od-1',
      decision: 'submit',
      username: 'open-design',
      password: 'od-api-token-value',
    });
    expect(resolved).toEqual({ ok: true, hasNext: false });
    expect(closePopup).toHaveBeenCalledTimes(1);
    expect(await authPromise).toEqual({
      authCredentials: { username: 'open-design', password: 'od-api-token-value' },
    });
    expect(captures).toHaveLength(0); // not saved until server accepts

    // Server responds 302 redirect then 200 completed -> captured exactly once
    await mgr.handleResponse({ requestId: 'od-1', statusCode: 302 }, false);
    await mgr.handleResponse({ requestId: 'od-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(1);
    expect(captures[0]).toMatchObject({
      captureUrl: 'https://design.xn--yia.net',
      host: 'design.xn--yia.net',
      realm: 'OpenDesign',
      username: 'open-design',
      password: 'od-api-token-value',
      tabId: 12,
      windowId: 42,
    });

    // Feed into evaluateCapturedLogin -> creates save prompt
    const savePrompt = evaluateCapturedLogin(
      {
        url: captures[0].captureUrl,
        title: captures[0].realm,
        username: captures[0].username,
        password: captures[0].password,
      },
      sm.getLogins(),
      await storage.getNeverSaveHosts(),
      1000,
      'save-1',
    );
    expect(savePrompt).toEqual({
      id: 'save-1',
      mode: 'create',
      name: 'design.xn--yia.net',
      host: 'design.xn--yia.net',
      url: 'https://design.xn--yia.net',
      username: 'open-design',
      password: 'od-api-token-value',
      at: 1000,
    });
  });

  it('never saves rejected credentials on 401 retry and re-prompts with error + prefilled username', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const captures: HttpAuthSuccessCapture[] = [];
    const openPopup = vi.fn(async () => true);
    const closePopup = vi.fn(async () => undefined);
    const mgr = new HttpAuthManager({
      sm,
      storage,
      openPopup,
      closePopup,
      onAuthSuccess: (c) => {
        captures.push(c);
      },
    });

    // Attempt 1 with wrong password
    const p1 = mgr.handleAuthRequired(authDetails({ requestId: 'retry-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.attempt).toBe(1));
    await mgr.resolveDecision({
      requestId: 'retry-1',
      decision: 'submit',
      username: 'open-design',
      password: 'wrong-password',
    });
    expect(await p1).toEqual({
      authCredentials: { username: 'open-design', password: 'wrong-password' },
    });

    // Server returns 401 and fires onAuthRequired again for same requestId
    await mgr.handleResponse({ requestId: 'retry-1', statusCode: 401 }, false);
    const p2 = mgr.handleAuthRequired(authDetails({ requestId: 'retry-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.attempt).toBe(2));

    const retryPrompt = mgr.getPendingPrompt()!;
    expect(retryPrompt.prefillUsername).toBe('open-design');
    expect(retryPrompt.errorMessage).toMatch(/incorrect/i);
    expect(captures).toHaveLength(0);

    // Attempt 2 with correct password
    await mgr.resolveDecision({
      requestId: 'retry-1',
      decision: 'submit',
      username: 'open-design',
      password: 'right-password',
    });
    expect(await p2).toEqual({
      authCredentials: { username: 'open-design', password: 'right-password' },
    });

    await mgr.handleResponse({ requestId: 'retry-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(1);
    expect(captures[0].password).toBe('right-password');
  });

  it('supports signing in with a saved login candidate (no duplicate prompt) and password rotation (update prompt)', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await server.addLogin({
      id: 'od-saved',
      name: 'OpenDesign',
      username: 'open-design',
      password: 'saved-password',
      uri: 'https://design.xn--yia.net/',
    });
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const captures: HttpAuthSuccessCapture[] = [];
    const mgr = new HttpAuthManager({
      sm,
      storage,
      openPopup: vi.fn(async () => true),
      closePopup: vi.fn(async () => undefined),
      onAuthSuccess: (c) => {
        captures.push(c);
      },
    });

    // Sign in using saved candidate loginId
    const pSaved = mgr.handleAuthRequired(authDetails({ requestId: 'saved-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.candidates).toHaveLength(1));
    expect(mgr.getPendingPrompt()!.candidates).toEqual([
      { loginId: 'od-saved', name: 'OpenDesign', username: 'open-design' },
    ]);
    await mgr.resolveDecision({ requestId: 'saved-1', decision: 'submit', loginId: 'od-saved' });
    expect(await pSaved).toEqual({
      authCredentials: { username: 'open-design', password: 'saved-password' },
    });
    await mgr.handleResponse({ requestId: 'saved-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(1);
    expect(
      evaluateCapturedLogin(
        { url: captures[0].captureUrl, username: captures[0].username, password: captures[0].password },
        sm.getLogins(),
        [],
      ),
    ).toBeNull();

    // Rotate password on same host & username -> offers update prompt
    const pRotate = mgr.handleAuthRequired(authDetails({ requestId: 'rotate-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('rotate-1'));
    await mgr.resolveDecision({
      requestId: 'rotate-1',
      decision: 'submit',
      username: 'open-design',
      password: 'new-rotated-password',
    });
    await pRotate;
    await mgr.handleResponse({ requestId: 'rotate-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);
    expect(
      evaluateCapturedLogin(
        { url: captures[1].captureUrl, username: captures[1].username, password: captures[1].password },
        sm.getLogins(),
        [],
        2000,
        'upd-1',
      ),
    ).toMatchObject({
      id: 'upd-1',
      mode: 'update',
      existingLoginId: 'od-saved',
      password: 'new-rotated-password',
    });
  });

  it('coalesces parallel challenges for the same host+realm and queues distinct hosts FIFO', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const captures: HttpAuthSuccessCapture[] = [];
    const openPopup = vi.fn(async () => true);
    const closePopup = vi.fn(async () => undefined);
    const mgr = new HttpAuthManager({
      sm,
      storage,
      openPopup,
      closePopup,
      onAuthSuccess: (c) => {
        captures.push(c);
      },
    });

    const pA1 = mgr.handleAuthRequired(authDetails({ requestId: 'a1', url: 'https://design.xn--yia.net/' }));
    const pA2 = mgr.handleAuthRequired(
      authDetails({ requestId: 'a2', url: 'https://design.xn--yia.net/api/me', type: 'xmlhttprequest' }),
    );
    const pB1 = mgr.handleAuthRequired(
      authDetails({
        requestId: 'b1',
        url: 'https://staging.example.com/',
        realm: 'Staging',
        challenger: { host: 'staging.example.com', port: 443 },
      }),
    );

    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('a1'));
    expect(openPopup).toHaveBeenCalledTimes(1);

    const r1 = await mgr.resolveDecision({
      requestId: 'a1',
      decision: 'submit',
      username: 'open-design',
      password: 'tok',
    });
    expect(r1).toEqual({ ok: true, hasNext: true });
    expect(closePopup).not.toHaveBeenCalled(); // stays open for queued host B
    expect(await pA1).toEqual({ authCredentials: { username: 'open-design', password: 'tok' } });
    expect(await pA2).toEqual({ authCredentials: { username: 'open-design', password: 'tok' } });

    // Coalesced requests both complete 200 -> only one save capture
    await mgr.handleResponse({ requestId: 'a1', statusCode: 200 }, true);
    await mgr.handleResponse({ requestId: 'a2', statusCode: 200 }, true);
    expect(captures).toHaveLength(1);

    // Queued host B is now active
    expect(mgr.getPendingPrompt()?.requestId).toBe('b1');
    expect(mgr.getPendingPrompt()?.host).toBe('staging.example.com');
    const r2 = await mgr.resolveDecision({
      requestId: 'b1',
      decision: 'submit',
      username: 'stage',
      password: 'pw2',
    });
    expect(r2).toEqual({ ok: true, hasNext: false });
    expect(closePopup).toHaveBeenCalledTimes(1);
    expect(await pB1).toEqual({ authCredentials: { username: 'stage', password: 'pw2' } });
    await mgr.handleResponse({ requestId: 'b1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);
  });

  it('settles waiters cleanly on fallback, cancel, popup close, tab close, abortAll, and openPopup failure', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const openPopup = vi.fn(async () => true);
    const closePopup = vi.fn(async () => undefined);
    const mgr = new HttpAuthManager({ sm, storage, openPopup, closePopup });

    // Fallback bypasses retry for that requestId
    const pFb = mgr.handleAuthRequired(authDetails({ requestId: 'fb-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('fb-1'));
    await mgr.resolveDecision({ requestId: 'fb-1', decision: 'fallback' });
    expect(await pFb).toEqual({});
    expect(await mgr.handleAuthRequired(authDetails({ requestId: 'fb-1' }))).toEqual({});

    // Cancel
    const pCancel = mgr.handleAuthRequired(authDetails({ requestId: 'c-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('c-1'));
    await mgr.resolveDecision({ requestId: 'c-1', decision: 'cancel' });
    expect(await pCancel).toEqual({ cancel: true });

    // Popup closed via X
    const pWin = mgr.handleAuthRequired(authDetails({ requestId: 'w-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('w-1'));
    await mgr.handlePopupWindowClosed();
    expect(await pWin).toEqual({ cancel: true });

    // Tab closed
    const pTab = mgr.handleAuthRequired(authDetails({ requestId: 't-1', tabId: 77 }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('t-1'));
    mgr.handleTabClosed(77);
    expect(await pTab).toEqual({ cancel: true });
    expect(mgr.getPendingPrompt()).toBeNull();

    // abortAll cancels active + queued
    const pAb1 = mgr.handleAuthRequired(authDetails({ requestId: 'ab-1' }));
    const pAb2 = mgr.handleAuthRequired(
      authDetails({ requestId: 'ab-2', url: 'https://other.example/', realm: 'Other' }),
    );
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('ab-1'));
    await mgr.abortAll();
    expect(await pAb1).toEqual({ cancel: true });
    expect(await pAb2).toEqual({ cancel: true });

    // openPopup returns false -> falls back to native browser prompt
    openPopup.mockResolvedValueOnce(false);
    const pFail = mgr.handleAuthRequired(authDetails({ requestId: 'fail-1' }));
    expect(await pFail).toEqual({});
    expect(mgr.getPendingPrompt()).toBeNull();
  });

  it('never captures unchallenged Authorization: Basic headers (e.g. Binance -> api.saasexch.co or cached replays)', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const captures: HttpAuthSuccessCapture[] = [];
    const mgr = new HttpAuthManager({
      sm,
      storage,
      openPopup: vi.fn(async () => true),
      closePopup: vi.fn(async () => undefined),
      onAuthSuccess: (c) => {
        captures.push(c);
      },
    });

    // Third-party JS API call with hardcoded Basic Auth client key (Binance -> api.saasexch.co)
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'binance-saas-1',
        url: 'https://api.saasexch.co/v1/event',
        type: 'xmlhttprequest',
        requestHeaders: [
          { name: 'Authorization', value: encodeBasic('1285184811', 'mwwWSlynDvu0dmzqOWt4HmkHafh6defk') },
        ],
      }),
    );
    await mgr.handleResponse({ requestId: 'binance-saas-1', statusCode: 200 }, true);

    // First-party unchallenged Authorization: Basic header (telemetry or cached Basic Auth replay)
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'cached-1',
        url: 'https://design.xn--yia.net/api/me',
        type: 'xmlhttprequest',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'cached-token') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'cached-1', statusCode: 200 }, true);

    expect(captures).toHaveLength(0);
  });

  it('captures Authorization: Basic headers only after native-dialog fallback and handles retries/errors/redirects/dedupe', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const captures: HttpAuthSuccessCapture[] = [];
    const openPopup = vi.fn(async () => true);
    const getTabWindowId = vi.fn(async () => 42);
    const mgr = new HttpAuthManager({
      sm,
      storage,
      openPopup,
      closePopup: vi.fn(async () => undefined),
      getTabWindowId,
      onAuthSuccess: (c) => {
        captures.push(c);
      },
    });

    // 1. User chooses native browser prompt ("fallback") -> wrong pw -> 401 retry -> right pw -> 200
    const pFb = mgr.handleAuthRequired(authDetails({ requestId: 'fb-ok-1' }));
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('fb-ok-1'));
    await mgr.resolveDecision({ requestId: 'fb-ok-1', decision: 'fallback' });
    expect(await pFb).toEqual({});

    // Attempt 1 with wrong password, then 401 retry (both handleResponse and bypassed handleAuthRequired)
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-ok-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'authorization', value: encodeBasic('open-design', 'wrong-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-ok-1', statusCode: 401 }, false);
    expect(await mgr.handleAuthRequired(authDetails({ requestId: 'fb-ok-1' }))).toEqual({});

    // Attempt 2 with wrong password cleared directly by bypassed handleAuthRequired retry
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-ok-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'wrong-pw-2') }],
      }),
    );
    expect(await mgr.handleAuthRequired(authDetails({ requestId: 'fb-ok-1' }))).toEqual({});

    // Attempt 3 with right password -> 200 OK -> captured once with realm, captureUrl, and windowId
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-ok-1',
        url: 'https://design.xn--yia.net/api/me',
        type: 'xmlhttprequest',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'right-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-ok-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(1);
    expect(captures[0]).toMatchObject({
      captureUrl: 'https://design.xn--yia.net',
      host: 'design.xn--yia.net',
      realm: 'OpenDesign',
      username: 'open-design',
      password: 'right-pw',
      windowId: 42,
    });

    // Subsequent browser-cached Basic Auth request on a new requestId -> NOT captured
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'cached-after-1',
        url: 'https://design.xn--yia.net/api/me',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'another-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'cached-after-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(1);

    // 2. openPopup returns false -> automatic native fallback -> captures on 200
    openPopup.mockResolvedValueOnce(false);
    const pAuto = mgr.handleAuthRequired(authDetails({ requestId: 'fb-auto-1' }));
    expect(await pAuto).toEqual({});
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-auto-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'auto-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-auto-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);
    expect(captures[1]).toMatchObject({
      captureUrl: 'https://design.xn--yia.net',
      realm: 'OpenDesign',
      username: 'open-design',
      password: 'auto-pw',
      windowId: 42,
    });

    // Duplicate within dedupe window -> ignored
    openPopup.mockResolvedValueOnce(false);
    await mgr.handleAuthRequired(authDetails({ requestId: 'fb-dup-1' }));
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-dup-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'auto-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-dup-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);

    // 3. Network error -> cleared, never captured
    openPopup.mockResolvedValueOnce(false);
    await mgr.handleAuthRequired(authDetails({ requestId: 'fb-err-1' }));
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-err-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'err-pw') }],
      }),
    );
    mgr.handleError('fb-err-1');
    await mgr.handleResponse({ requestId: 'fb-err-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);

    // 4. Final 401 cancel -> cleared, never captured
    openPopup.mockResolvedValueOnce(false);
    await mgr.handleAuthRequired(authDetails({ requestId: 'fb-cancel-1' }));
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-cancel-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'cancel-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-cancel-1', statusCode: 401 }, true);
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-cancel-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('open-design', 'after-cancel') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-cancel-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);

    // 5. Cross-origin redirect on same requestId -> never captured
    openPopup.mockResolvedValueOnce(false);
    await mgr.handleAuthRequired(authDetails({ requestId: 'fb-redir-1' }));
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-redir-1',
        url: 'https://other.example.com/callback',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('u', 'cross-origin-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-redir-1', statusCode: 302 }, false);
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'fb-redir-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('u', 'after-redir-pw') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'fb-redir-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);

    // 6. Own Vaultwarden server origin -> ignored
    mgr.handleSendHeaders(
      sendHeadersDetails({
        requestId: 'own-1',
        url: `${server.url}/api/sync`,
        requestHeaders: [{ name: 'Authorization', value: encodeBasic('u', 'p') }],
      }),
    );
    await mgr.handleResponse({ requestId: 'own-1', statusCode: 200 }, true);
    expect(captures).toHaveLength(2);
  });

  it('ignores cross-origin subresource/subframe onAuthRequired challenges while allowing main_frame and same-origin subresources', async () => {
    const { server, storage, sm } = await createUnlockedEnv();
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const openPopup = vi.fn(async () => true);
    let currentTabUrl = 'https://www.binance.com/en/support/announcement/detail/60289d5c650a4a4096e81b987004b86e';
    const mgr = new HttpAuthManager({
      sm,
      storage,
      openPopup,
      closePopup: vi.fn(async () => undefined),
      getTabUrl: async () => currentTabUrl,
    });

    // Cross-origin xmlhttprequest, image, and sub_frame with initiator
    for (const type of ['xmlhttprequest', 'image', 'sub_frame'] as const) {
      expect(
        await mgr.handleAuthRequired(
          authDetails({
            requestId: `xo-${type}`,
            url: 'https://api.saasexch.co/v1/event',
            type,
            initiator: 'https://www.binance.com',
            challenger: { host: 'api.saasexch.co', port: 443 },
          }),
        ),
      ).toEqual({});
    }

    // Cross-origin subresource without initiator (blocked via getTabUrl)
    expect(
      await mgr.handleAuthRequired(
        authDetails({
          requestId: 'xo-taburl',
          url: 'https://api.saasexch.co/v1/event',
          type: 'xmlhttprequest',
          challenger: { host: 'api.saasexch.co', port: 443 },
        }),
      ),
    ).toEqual({});

    // Third-party iframe calling its own origin while tab is Binance (blocked via getTabUrl)
    expect(
      await mgr.handleAuthRequired(
        authDetails({
          requestId: 'xo-iframe-api',
          url: 'https://widget.thirdparty.com/api',
          type: 'xmlhttprequest',
          initiator: 'https://widget.thirdparty.com',
          challenger: { host: 'widget.thirdparty.com', port: 443 },
        }),
      ),
    ).toEqual({});

    // Opaque initiator ("null") on a subresource
    expect(
      await mgr.handleAuthRequired(
        authDetails({
          requestId: 'xo-opaque',
          url: 'https://api.saasexch.co/v1/event',
          type: 'xmlhttprequest',
          initiator: 'null',
          challenger: { host: 'api.saasexch.co', port: 443 },
        }),
      ),
    ).toEqual({});

    expect(openPopup).not.toHaveBeenCalled();

    // main_frame navigation to another origin MUST still open popup even if tab.url/initiator is Binance
    const pMain = mgr.handleAuthRequired(
      authDetails({
        requestId: 'main-nav-1',
        url: 'https://design.xn--yia.net/',
        type: 'main_frame',
        initiator: 'https://www.binance.com',
      }),
    );
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('main-nav-1'));
    expect(openPopup).toHaveBeenCalledTimes(1);
    await mgr.resolveDecision({ requestId: 'main-nav-1', decision: 'cancel' });
    await pMain;

    // Same-origin xmlhttprequest MUST still open popup
    currentTabUrl = 'https://design.xn--yia.net/';
    const pSame = mgr.handleAuthRequired(
      authDetails({
        requestId: 'same-xhr-1',
        url: 'https://design.xn--yia.net/api/me',
        type: 'xmlhttprequest',
        initiator: 'https://design.xn--yia.net',
      }),
    );
    await vi.waitFor(() => expect(mgr.getPendingPrompt()?.requestId).toBe('same-xhr-1'));
    expect(openPopup).toHaveBeenCalledTimes(2);
    await mgr.resolveDecision({ requestId: 'same-xhr-1', decision: 'cancel' });
    await pSame;
  });
});

describe('HTTP Auth popup window helpers', () => {
  const origChrome = (globalThis as Record<string, unknown>).chrome;

  afterEach(async () => {
    await closeHttpAuthPopup();
    if (origChrome === undefined) delete (globalThis as Record<string, unknown>).chrome;
    else (globalThis as Record<string, unknown>).chrome = origChrome;
  });

  function installMockChrome() {
    const session = new Map<string, unknown>();
    const windows = new Map<
      number,
      { id: number; left: number; top: number; width: number; tabs?: Array<{ id: number; url: string }> }
    >();
    windows.set(10, { id: 10, left: 100, top: 50, width: 1200 });
    let nextWinId = 200;
    let nextTabId = 600;

    const createWindow = vi.fn(async (opts: Record<string, unknown>) => {
      const id = nextWinId++;
      const tab = { id: nextTabId++, url: String(opts.url ?? '') };
      windows.set(id, {
        id,
        left: Number(opts.left ?? 0),
        top: Number(opts.top ?? 0),
        width: Number(opts.width ?? 400),
        tabs: [tab],
      });
      return { id, tabs: [tab] };
    });
    const getWindow = vi.fn(async (id: number) => {
      const w = windows.get(id);
      if (!w) throw new Error('No window');
      return w;
    });
    const updateWindow = vi.fn(async () => ({}));
    const removeWindow = vi.fn(async (id: number) => {
      windows.delete(id);
    });
    const updateTab = vi.fn(async (tabId: number, props: { url?: string }) => {
      for (const w of windows.values()) {
        const t = w.tabs?.find((x) => x.id === tabId);
        if (t && props.url) t.url = props.url;
      }
      return {};
    });

    (globalThis as Record<string, unknown>).chrome = {
      runtime: { getURL: (p: string) => `chrome-extension://test-id/${p}` },
      storage: {
        session: {
          get: async (k: string) => (session.has(k) ? { [k]: session.get(k) } : {}),
          set: async (obj: Record<string, unknown>) => {
            for (const [k, v] of Object.entries(obj)) session.set(k, v);
          },
          remove: async (k: string) => {
            session.delete(k);
          },
        },
      },
      windows: {
        create: createWindow,
        get: getWindow,
        getLastFocused: vi.fn(async () => windows.get(10)),
        update: updateWindow,
        remove: removeWindow,
      },
      tabs: { update: updateTab },
    };

    return { createWindow, updateWindow, removeWindow, updateTab, windows };
  }

  it('opens, reuses, tracks removal, retries without bounds, and closes cleanly', async () => {
    const mocks = installMockChrome();

    expect(await openHttpAuthPopup('r1', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(1);
    expect(mocks.createWindow).toHaveBeenCalledWith(
      expect.objectContaining({
        url: 'chrome-extension://test-id/popup/index.html?window=1&popup=1&view=httpauth&req=r1',
        type: 'popup',
        width: 400,
        height: 440,
        focused: true,
      }),
    );

    expect(await openHttpAuthPopup('r2', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(1);
    expect(mocks.updateTab).toHaveBeenCalledWith(
      600,
      { url: 'chrome-extension://test-id/popup/index.html?window=1&popup=1&view=httpauth&req=r2' },
    );

    expect(await clearHttpAuthPopupWindowId(999)).toBe(false);
    expect(await clearHttpAuthPopupWindowId(200)).toBe(true);
    mocks.windows.delete(200);

    mocks.createWindow.mockRejectedValueOnce(new Error('Invalid bounds'));
    expect(await openHttpAuthPopup('r3', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(3);
    const retryArg = mocks.createWindow.mock.calls[2][0] as Record<string, unknown>;
    expect(retryArg.left).toBeUndefined();
    expect(retryArg.top).toBeUndefined();

    await closeHttpAuthPopup();
    expect(mocks.removeWindow).toHaveBeenCalledWith(201);
  });
});

describe('popup radio choice styles', () => {
  it('resets width on radio inputs so labels inside .passkey-choice are never crushed', () => {
    const css = readFileSync(join(__dirname, '..', 'src', 'popup', 'styles.css'), 'utf8');
    expect(css).toMatch(/input\[type=['"]radio['"]\][^{]*\{[^}]*width:\s*auto/);
  });
});
