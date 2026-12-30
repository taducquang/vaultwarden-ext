import { ext, isFirefox } from '../shared/browser';
import { VaultAuthError, VaultTwoFactorRequiredError } from '../shared/api';
import { api } from '../shared/api';
import { ExtensionKvStore, Storage } from '../shared/storage';
import { matchLogins } from '../shared/uriMatch';
import type { BgMessage, PendingSavePrompt } from '../shared/types';
import { registerCommands } from './commands';
import { rebuildContextMenu, registerContextMenuClicks } from './contextMenu';
import {
  clearHttpAuthPopupWindowId,
  clearPasskeyPopupWindowId,
  clearPopoutTabId,
  clearSavePopupWindowId,
  closeSavePromptPopup,
  openPopoutWindow,
  openSavePromptPopup,
} from './popout';
import { HttpAuthManager } from './httpAuthManager';
import { PasskeyManager } from './passkeyManager';
import { BrowserUpdateApplier } from './updateApplier';
import {
  SAVE_NOTIF_PREFIX,
  SavePromptStore,
  clearSaveNotification,
  evaluateCapturedLogin,
  showSaveNotification,
} from './savePrompt';
import { SessionManager } from './sessionManager';
import { flashBadge, refreshBadge, runAction, type ActionDeps } from './tabActions';
import { TabLoginStore } from './tabState';
import { UpdateManager } from './updateManager';

const SYNC_ALARM = 'vw-sync';
const UPDATE_ALARM = 'vw-update-check';

function detectDevice(): { deviceType: number; deviceName: string } {
  const ua = navigator.userAgent;
  if (/Firefox\//.test(ua)) return { deviceType: 3, deviceName: 'Firefox (Vaultwarden Ext)' };
  if (/Edg\//.test(ua)) return { deviceType: 5, deviceName: 'Edge (Vaultwarden Ext)' };
  return { deviceType: 2, deviceName: 'Chrome (Vaultwarden Ext)' };
}

const storage = new Storage(new ExtensionKvStore());
const device = detectDevice();

async function currentTab(): Promise<chrome.tabs.Tab | null> {
  const [tab] = await ext.tabs.query({ active: true, lastFocusedWindow: true });
  return tab ?? null;
}

const sm: SessionManager = new SessionManager({
  api,
  storage,
  ...device,
  onChange: () => {
    void (async () => {
      const tab = await currentTab();
      await rebuildContextMenu(deps, tab?.url);
      if (tab?.id) await refreshBadge(deps, tab.id, tab.url);
    })();
  },
});
const tabState = new TabLoginStore();
const savePrompts = new SavePromptStore();
const deps: ActionDeps = { sm, storage, tabState, savePrompts };
const passkeyManager = new PasskeyManager({
  sm,
  onSaved: () => {
    void (async () => {
      const tab = await currentTab();
      if (tab?.id) flashBadge(deps, { tabId: tab.id, url: tab.url ?? '' }, true);
    })();
  },
});
const httpAuthManager = new HttpAuthManager({
  sm,
  storage,
  onAuthSuccess: async (cap) => {
    await handleCapturedLogin(
      {
        type: 'CAPTURE_LOGIN',
        url: cap.captureUrl,
        title: cap.realm || cap.host,
        username: cap.username,
        password: cap.password,
      },
      { tab: { id: cap.tabId, windowId: cap.windowId, url: cap.url } as chrome.tabs.Tab },
    );
  },
});
const updateApplier = new BrowserUpdateApplier({
  getCurrentVersion: () => ext.runtime.getManifest().version,
});

const updater = new UpdateManager({
  storage,
  target: device.deviceType === 3 ? 'firefox' : 'chrome',
  getCurrentVersion: () => ext.runtime.getManifest().version,
  canAutoUpdate: () => {
    const m = ext.runtime.getManifest() as chrome.runtime.ManifestV3 & { update_url?: string };
    return Boolean(m.update_url) && typeof ext.runtime.requestUpdateCheck === 'function';
  },
});

async function applyBrowserUpdate(): Promise<{ ok: boolean; message?: string; error?: string }> {
  if (typeof ext.runtime.requestUpdateCheck !== 'function') {
    return { ok: false, error: 'In-browser auto-update is not available for unpacked installs.' };
  }
  return await updateApplier.apply();
}

async function refreshActiveTab() {
  const tab = await currentTab();
  await rebuildContextMenu(deps, tab?.url);
  if (tab?.id) await refreshBadge(deps, tab.id, tab.url);
}

async function acceptPendingSave(
  id: string,
  overrides: { name?: string; username?: string; password?: string; url?: string } = {},
) {
  await sm.hydrate();
  if (!sm.isUnlocked()) throw new Error('Vault is locked');
  const pending = await savePrompts.getPending();
  if (!pending || pending.id !== id) throw new Error('Save prompt expired');

  const name = (overrides.name ?? pending.name).trim() || pending.host;
  const username = (overrides.username ?? pending.username).trim();
  const password = overrides.password ?? pending.password;
  const url = (overrides.url ?? pending.url).trim();

  let saved;
  if (pending.mode === 'update' && pending.existingLoginId) {
    const existing = sm.getLogins().find((l) => l.id === pending.existingLoginId);
    if (existing) {
      saved = await sm.saveLogin({
        id: existing.id,
        name: overrides.name !== undefined ? name : existing.name,
        username: overrides.username !== undefined ? username : existing.username,
        password,
        totp: existing.totp,
        notes: existing.notes,
        uris: existing.uris,
        folderId: existing.folderId,
        favorite: existing.favorite,
      });
    }
  }
  if (!saved) {
    saved = await sm.saveLogin({
      name,
      username,
      password,
      totp: '',
      notes: '',
      uris: url ? [{ uri: url, match: null }] : [],
      folderId: null,
      favorite: false,
    });
  }

  await savePrompts.setPending(null);
  await clearSaveNotification(pending.id);
  await closeSavePromptPopup();
  const tab = await currentTab();
  if (tab?.id) flashBadge(deps, { tabId: tab.id, url: tab.url ?? '' }, true);
  return saved;
}

async function dismissPendingSave(id: string, neverForHost = false) {
  const pending = await savePrompts.getPending();
  if (pending && pending.id === id) {
    if (neverForHost) await storage.addNeverSaveHost(pending.host);
    await savePrompts.setPending(null);
  }
  await clearSaveNotification(id);
  await closeSavePromptPopup();
  await refreshActiveTab();
}

async function handleCapturedLogin(
  msg: Extract<BgMessage, { type: 'CAPTURE_LOGIN' }>,
  sender: chrome.runtime.MessageSender,
): Promise<PendingSavePrompt | null> {
  await sm.hydrate();
  if (!sm.isUnlocked()) return null;

  let username = msg.username.trim();
  if (!username && sender.tab?.id !== undefined) {
    username = await savePrompts.getStepUsername(sender.tab.id, msg.url);
  }

  const neverHosts = await storage.getNeverSaveHosts();
  const prompt = evaluateCapturedLogin(
    { url: msg.url, title: msg.title, username, password: msg.password },
    sm.getLogins(),
    neverHosts,
    undefined,
    undefined,
    sm.getServerUrl(),
  );
  if (!prompt) return null;

  const prev = await savePrompts.getPending();
  if (
    prev &&
    prev.host === prompt.host &&
    prev.username.toLowerCase() === prompt.username.toLowerCase() &&
    prev.password === prompt.password
  ) {
    return prev;
  }
  if (prev) await clearSaveNotification(prev.id);

  await savePrompts.setPending(prompt);
  const tabId = sender.tab?.id ?? (await currentTab())?.id;
  if (tabId !== undefined) await refreshBadge(deps, tabId, sender.tab?.url ?? msg.url);
  const popped = await openSavePromptPopup(prompt.id, sender.tab?.windowId);
  if (!popped) await showSaveNotification(prompt);
  return prompt;
}

// ---- listener registration (must be synchronous at top level for MV3 wake-ups) ----
registerContextMenuClicks(deps);
registerCommands(deps);

const HTTP_AUTH_FILTER: chrome.webRequest.RequestFilter = { urls: ['http://*/*', 'https://*/*'] };
if (ext.webRequest?.onAuthRequired) {
  if (isFirefox) {
    ext.webRequest.onAuthRequired.addListener(
      (details) => httpAuthManager.handleAuthRequired(details),
      HTTP_AUTH_FILTER,
      ['blocking'],
    );
  } else {
    ext.webRequest.onAuthRequired.addListener(
      (details, callback) => {
        httpAuthManager.handleAuthRequired(details).then(
          (res) => callback?.(res),
          () => callback?.({}),
        );
      },
      HTTP_AUTH_FILTER,
      ['asyncBlocking'],
    );
  }
}
if (ext.webRequest?.onSendHeaders) {
  const sendHeadersExtra: string[] = ['requestHeaders'];
  const extraHeadersOpt = (
    ext.webRequest as unknown as { OnSendHeadersOptions?: { EXTRA_HEADERS?: string } }
  ).OnSendHeadersOptions?.EXTRA_HEADERS;
  if (!isFirefox && extraHeadersOpt) sendHeadersExtra.push(extraHeadersOpt);
  ext.webRequest.onSendHeaders.addListener(
    (details) => httpAuthManager.handleSendHeaders(details),
    HTTP_AUTH_FILTER,
    sendHeadersExtra,
  );
}
if (ext.webRequest?.onResponseStarted) {
  ext.webRequest.onResponseStarted.addListener(
    (details) => {
      void httpAuthManager.handleResponse(details, false);
    },
    HTTP_AUTH_FILTER,
  );
}
if (ext.webRequest?.onBeforeRedirect) {
  ext.webRequest.onBeforeRedirect.addListener(
    (details) => {
      void httpAuthManager.handleResponse(details, false);
    },
    HTTP_AUTH_FILTER,
  );
}
if (ext.webRequest?.onCompleted) {
  ext.webRequest.onCompleted.addListener(
    (details) => {
      void httpAuthManager.handleResponse(details, true);
    },
    HTTP_AUTH_FILTER,
  );
}
if (ext.webRequest?.onErrorOccurred) {
  ext.webRequest.onErrorOccurred.addListener(
    (details) => httpAuthManager.handleError(details.requestId),
    HTTP_AUTH_FILTER,
  );
}
if (ext.runtime?.onConnect) {
  ext.runtime.onConnect.addListener(() => {
    /* keepalive port while HTTP auth prompt window is open */
  });
}

if (ext.notifications?.onButtonClicked) {
  ext.notifications.onButtonClicked.addListener((notifId, btnIndex) => {
    if (!notifId.startsWith(SAVE_NOTIF_PREFIX)) return;
    const id = notifId.slice(SAVE_NOTIF_PREFIX.length);
    void (async () => {
      if (btnIndex === 0) {
        try {
          await acceptPendingSave(id);
        } catch {
          if (!(await openSavePromptPopup(id))) await openPopoutWindow('save');
        }
      } else {
        await dismissPendingSave(id, false);
      }
    })();
  });
}

if (ext.notifications?.onClicked) {
  ext.notifications.onClicked.addListener((notifId) => {
    if (!notifId.startsWith(SAVE_NOTIF_PREFIX)) return;
    const id = notifId.slice(SAVE_NOTIF_PREFIX.length);
    void (async () => {
      await clearSaveNotification(id);
      if (!(await openSavePromptPopup(id))) await openPopoutWindow('save');
    })();
  });
}

if (ext.runtime.onUpdateAvailable) {
  ext.runtime.onUpdateAvailable.addListener((details) => {
    void updateApplier.onUpdateAvailable(details.version);
  });
}

ext.runtime.onInstalled.addListener(() => {
  void updateApplier.clearState();
  void ext.alarms.create(SYNC_ALARM, { periodInMinutes: 15 });
  void ext.alarms.create(UPDATE_ALARM, { periodInMinutes: 360 });
  void refreshActiveTab();
  void updater.check();
});
ext.runtime.onStartup.addListener(() => {
  void ext.alarms.create(SYNC_ALARM, { periodInMinutes: 15 });
  void ext.alarms.create(UPDATE_ALARM, { periodInMinutes: 360 });
  void (async () => {
    await refreshActiveTab();
    void updater.check();
    try {
      await sm.hydrate();
      if (sm.isUnlocked()) await sm.sync();
    } catch {
      /* state is exposed through the popup */
    }
  })();
});

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === UPDATE_ALARM) {
    void updater.check();
    return;
  }
  if (alarm.name !== SYNC_ALARM) return;
  void (async () => {
    try {
      await sm.hydrate();
      if (sm.isUnlocked()) await sm.sync();
    } catch {
      /* ignore */
    }
  })();
});

ext.tabs.onActivated.addListener(() => void refreshActiveTab());
ext.tabs.onRemoved.addListener((tabId) => {
  void tabState.clearTab(tabId);
  void savePrompts.clearTab(tabId);
  void clearPopoutTabId(tabId);
  httpAuthManager.handleTabClosed(tabId);
});
if (ext.windows?.onRemoved) {
  ext.windows.onRemoved.addListener((windowId) => {
    void clearSavePopupWindowId(windowId);
    void (async () => {
      if (await clearPasskeyPopupWindowId(windowId)) {
        await passkeyManager.handlePopupWindowClosed();
      }
      if (await clearHttpAuthPopupWindowId(windowId)) {
        await httpAuthManager.handlePopupWindowClosed();
      }
    })();
  });
}
ext.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.url || change.status === 'complete') {
    void (async () => {
      await refreshBadge(deps, tabId, tab.url);
      if (tab.active) await rebuildContextMenu(deps, tab.url);
    })();
  }
});

function errorPayload(e: unknown) {
  if (e instanceof VaultTwoFactorRequiredError) return { ok: false, twoFactor: true, providers: e.providers, error: e.message };
  if (e instanceof VaultAuthError) return { ok: false, error: e.message };
  return { ok: false, error: e instanceof Error ? e.message : String(e) };
}

async function handle(msg: BgMessage, sender: chrome.runtime.MessageSender): Promise<unknown> {
  await sm.hydrate();
  switch (msg.type) {
    case 'GET_STATE':
      return { ok: true, state: await sm.getPublicState() };
    case 'LOGIN':
      try {
        await sm.login(msg);
        return { ok: true, state: await sm.getPublicState() };
      } catch (e) {
        return errorPayload(e);
      }
    case 'SAVE_LOGIN_HINTS':
      await storage.setLastLoginHints(msg.serverUrl.trim(), msg.email.trim());
      return { ok: true };
    case 'SEND_TWO_FACTOR_EMAIL':
      try {
        await sm.sendEmailTwoFactor(msg);
        return { ok: true };
      } catch (e) {
        return errorPayload(e);
      }
    case 'LOGOUT':
      await savePrompts.setPending(null);
      await closeSavePromptPopup();
      await passkeyManager.abort();
      await httpAuthManager.abortAll();
      await sm.logout();
      return { ok: true, state: await sm.getPublicState() };
    case 'SYNC':
      try {
        const synced = await sm.sync();
        return { ok: true, synced, state: await sm.getPublicState() };
      } catch (e) {
        return { ...errorPayload(e), state: await sm.getPublicState() };
      }
    case 'GET_VAULT': {
      const v = sm.getVault();
      return { ok: true, logins: sm.getLogins(), folders: v.folders };
    }
    case 'GET_MATCHES':
      return { ok: true, matches: matchLogins(sm.getLogins(), msg.url).map((l) => l.id) };
    case 'SAVE_LOGIN':
      try {
        return { ok: true, login: await sm.saveLogin(msg.input) };
      } catch (e) {
        return errorPayload(e);
      }
    case 'DELETE_LOGIN':
      try {
        await sm.deleteLogin(msg.id);
        return { ok: true };
      } catch (e) {
        return errorPayload(e);
      }
    case 'ACTION_ON_TAB': {
      const tab = await currentTab();
      if (!tab?.id) return { ok: false, error: 'No active tab' };
      const ok = await runAction(deps, msg.action, { tabId: tab.id, url: tab.url ?? '' }, { loginId: msg.loginId });
      return { ok };
    }
    case 'GET_UPDATE_STATE':
      return { ok: true, update: await updater.getState() };
    case 'CHECK_UPDATES':
      return { ok: true, update: await updater.check({ force: true }) };
    case 'APPLY_UPDATE':
      return await applyBrowserUpdate();
    case 'SET_AUTO_UPDATE_CHECK':
      return { ok: true, update: await updater.setAutoCheck(msg.enabled) };
    case 'DISMISS_UPDATE':
      return { ok: true, update: await updater.dismiss(msg.version) };
    case 'CAPTURE_STEP_USERNAME':
      if (sender.tab?.id !== undefined) {
        await savePrompts.rememberStepUsername(sender.tab.id, msg.url, msg.username);
      }
      return { ok: true };
    case 'CAPTURE_LOGIN':
      await handleCapturedLogin(msg, sender);
      return { ok: true };
    case 'GET_PENDING_SAVE':
      return { ok: true, pendingSave: await savePrompts.getPending() };
    case 'ACCEPT_PENDING_SAVE':
      try {
        const login = await acceptPendingSave(msg.id, msg);
        return { ok: true, login };
      } catch (e) {
        return errorPayload(e);
      }
    case 'DISMISS_PENDING_SAVE':
      await dismissPendingSave(msg.id, !!msg.neverForHost);
      return { ok: true };
    case 'GET_NEVER_SAVE_HOSTS':
      return { ok: true, neverSaveHosts: await storage.getNeverSaveHosts() };
    case 'REMOVE_NEVER_SAVE_HOST':
      return { ok: true, neverSaveHosts: await storage.removeNeverSaveHost(msg.host) };
    case 'OPEN_POPOUT':
      return { ok: await openPopoutWindow(msg.view ?? 'login') };
    case 'PASSKEY_CREATE':
      return await passkeyManager.handleCreate(msg.requestId, msg.options, sender);
    case 'PASSKEY_GET':
      return await passkeyManager.handleGet(msg.requestId, msg.options, sender);
    case 'PASSKEY_ABORT':
      await passkeyManager.abort(msg.requestId);
      return { ok: true };
    case 'GET_PENDING_PASSKEY':
      return { ok: true, pendingPasskey: passkeyManager.getPendingPrompt() };
    case 'RESOLVE_PENDING_PASSKEY':
      return await passkeyManager.resolveDecision(msg);
    case 'GET_PENDING_HTTP_AUTH':
      return { ok: true, pendingHttpAuth: httpAuthManager.getPendingPrompt() };
    case 'RESOLVE_PENDING_HTTP_AUTH':
      return await httpAuthManager.resolveDecision(msg);
  }
}

ext.runtime.onMessage.addListener((raw: unknown, sender, sendResponse) => {
  const msg = raw as BgMessage;
  if (!msg || typeof (msg as { type?: unknown }).type !== 'string') return false;
  handle(msg, sender).then(sendResponse, (e) => sendResponse(errorPayload(e)));
  return true;
});

// Initial paint after service-worker wake-up.
void refreshActiveTab();
