import { ext } from '../shared/browser';
import { VaultAuthError, VaultTwoFactorRequiredError } from '../shared/api';
import { api } from '../shared/api';
import { ExtensionKvStore, Storage } from '../shared/storage';
import { matchLogins } from '../shared/uriMatch';
import type { BgMessage } from '../shared/types';
import { registerCommands } from './commands';
import { rebuildContextMenu, registerContextMenuClicks } from './contextMenu';
import { SessionManager } from './sessionManager';
import { refreshBadge, runAction, type ActionDeps } from './tabActions';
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
const deps: ActionDeps = { sm, storage, tabState };
const updater = new UpdateManager({
  storage,
  target: device.deviceType === 3 ? 'firefox' : 'chrome',
  getCurrentVersion: () => ext.runtime.getManifest().version,
});

async function refreshActiveTab() {
  const tab = await currentTab();
  await rebuildContextMenu(deps, tab?.url);
  if (tab?.id) await refreshBadge(deps, tab.id, tab.url);
}

// ---- listener registration (must be synchronous at top level for MV3 wake-ups) ----
registerContextMenuClicks(deps);
registerCommands(deps);

ext.runtime.onInstalled.addListener(() => {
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
ext.tabs.onRemoved.addListener((tabId) => void tabState.clearTab(tabId));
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

async function handle(msg: BgMessage): Promise<unknown> {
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
    case 'LOGOUT':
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
    case 'SET_AUTO_UPDATE_CHECK':
      return { ok: true, update: await updater.setAutoCheck(msg.enabled) };
    case 'DISMISS_UPDATE':
      return { ok: true, update: await updater.dismiss(msg.version) };
  }
}

ext.runtime.onMessage.addListener((raw: unknown, _sender, sendResponse) => {
  const msg = raw as BgMessage;
  if (!msg || typeof (msg as { type?: unknown }).type !== 'string') return false;
  // Content-script messages never use these types, so only handle known popup RPCs.
  handle(msg).then(sendResponse, (e) => sendResponse(errorPayload(e)));
  return true;
});

// Initial paint after service-worker wake-up.
void refreshActiveTab();
