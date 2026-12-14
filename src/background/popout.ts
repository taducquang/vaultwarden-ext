import { ext } from '../shared/browser';

const POPOUT_TAB_KEY = 'vwPopoutTabId';
let memTabId: number | null = null;

async function getStoredTabId(): Promise<number | null> {
  if (ext?.storage?.session) {
    try {
      const r = (await ext.storage.session.get(POPOUT_TAB_KEY)) as Record<string, unknown>;
      if (typeof r?.[POPOUT_TAB_KEY] === 'number') memTabId = r[POPOUT_TAB_KEY] as number;
    } catch {
      /* fallback */
    }
  }
  return memTabId;
}

async function setStoredTabId(id: number | null): Promise<void> {
  memTabId = id;
  if (ext?.storage?.session) {
    try {
      if (id === null) await ext.storage.session.remove(POPOUT_TAB_KEY);
      else await ext.storage.session.set({ [POPOUT_TAB_KEY]: id });
    } catch {
      /* ignore */
    }
  }
}

/**
 * Opens (or focuses if already open) the extension UI in a dedicated normal
 * browser tab so clicking outside or switching tabs never closes it.
 */
export async function openPopoutWindow(view: 'login' | 'save' | 'vault' = 'login'): Promise<boolean> {
  const url = ext.runtime.getURL(`popup/index.html?window=1&view=${encodeURIComponent(view)}`);

  const existingId = await getStoredTabId();
  if (existingId !== null && ext.tabs?.get) {
    try {
      const tab = await ext.tabs.get(existingId);
      if (tab?.id !== undefined) {
        const updateProps: chrome.tabs.UpdateProperties = { active: true };
        if (tab.url !== url) updateProps.url = url;
        await ext.tabs.update(tab.id, updateProps);
        if (tab.windowId !== undefined && ext.windows?.update) {
          await ext.windows.update(tab.windowId, { focused: true }).catch(() => undefined);
        }
        return true;
      }
    } catch {
      await setStoredTabId(null);
    }
  }

  try {
    const tab = await ext.tabs.create({ url, active: true });
    if (tab?.id !== undefined) {
      await setStoredTabId(tab.id);
      return true;
    }
  } catch {
    /* ignore */
  }
  return false;
}

export async function clearPopoutTabId(tabId: number): Promise<void> {
  const current = await getStoredTabId();
  if (current === tabId) await setStoredTabId(null);
}
