import { ext } from '../shared/browser';

const POPOUT_KEY = 'vwPopoutWindowId';
let memWindowId: number | null = null;

async function getStoredWindowId(): Promise<number | null> {
  if (ext?.storage?.session) {
    try {
      const r = (await ext.storage.session.get(POPOUT_KEY)) as Record<string, unknown>;
      if (typeof r?.[POPOUT_KEY] === 'number') memWindowId = r[POPOUT_KEY] as number;
    } catch {
      /* fallback */
    }
  }
  return memWindowId;
}

async function setStoredWindowId(id: number | null): Promise<void> {
  memWindowId = id;
  if (ext?.storage?.session) {
    try {
      if (id === null) await ext.storage.session.remove(POPOUT_KEY);
      else await ext.storage.session.set({ [POPOUT_KEY]: id });
    } catch {
      /* ignore */
    }
  }
}

/**
 * Opens (or focuses if already open) a persistent standalone extension window
 * that does NOT dismiss when clicking outside or switching apps/tabs.
 */
export async function openPopoutWindow(view: 'login' | 'save' | 'vault' = 'login'): Promise<boolean> {
  const url = ext.runtime.getURL(`popup/index.html?window=1&view=${encodeURIComponent(view)}`);
  const width = view === 'save' ? 400 : 420;
  const height = view === 'save' ? 440 : 620;

  const existingId = await getStoredWindowId();
  if (existingId !== null && ext.windows?.get) {
    try {
      const win = await ext.windows.get(existingId, { populate: true });
      if (win?.id !== undefined) {
        const tab = win.tabs?.[0];
        if (tab?.id && tab.url !== url) {
          await ext.tabs.update(tab.id, { url });
        }
        await ext.windows.update(win.id, { focused: true });
        return true;
      }
    } catch {
      await setStoredWindowId(null);
    }
  }

  if (ext.windows?.create) {
    try {
      const win = await ext.windows.create({ url, type: 'popup', width, height, focused: true });
      if (win?.id !== undefined) {
        await setStoredWindowId(win.id);
        return true;
      }
    } catch {
      /* fall through to tab fallback */
    }
  }

  try {
    await ext.tabs.create({ url });
    return true;
  } catch {
    return false;
  }
}

export async function clearPopoutWindowId(windowId: number): Promise<void> {
  const current = await getStoredWindowId();
  if (current === windowId) await setStoredWindowId(null);
}
