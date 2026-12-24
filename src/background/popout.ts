import { ext } from '../shared/browser';

function getApi(): typeof chrome | undefined {
  const g = globalThis as unknown as { browser?: typeof chrome; chrome?: typeof chrome };
  return ext ?? g.browser ?? g.chrome;
}

const POPOUT_TAB_KEY = 'vwPopoutTabId';
const SAVE_POPUP_WIN_KEY = 'vwSavePopupWindowId';
const PASSKEY_POPUP_WIN_KEY = 'vwPasskeyPopupWindowId';
const HTTP_AUTH_POPUP_WIN_KEY = 'vwHttpAuthPopupWindowId';
const SAVE_POPUP_WIDTH = 380;
const SAVE_POPUP_HEIGHT = 390;
const PASSKEY_POPUP_WIDTH = 400;
const PASSKEY_POPUP_HEIGHT = 430;
const HTTP_AUTH_POPUP_WIDTH = 400;
const HTTP_AUTH_POPUP_HEIGHT = 440;

let memTabId: number | null = null;
let memSaveWindowId: number | null = null;
let memPasskeyWindowId: number | null = null;
let memHttpAuthWindowId: number | null = null;
let savePopupInFlight: Promise<boolean> | null = null;
let passkeyPopupInFlight: Promise<boolean> | null = null;
let httpAuthPopupInFlight: Promise<boolean> | null = null;

async function getSessionNumber(key: string, mem: number | null): Promise<number | null> {
  const api = getApi();
  if (api?.storage?.session) {
    try {
      const r = (await api.storage.session.get(key)) as Record<string, unknown>;
      if (typeof r?.[key] === 'number') return r[key] as number;
      if (r && !(key in r)) return null;
    } catch {
      /* fallback */
    }
  }
  return mem;
}

async function setSessionNumber(key: string, id: number | null): Promise<void> {
  const api = getApi();
  if (api?.storage?.session) {
    try {
      if (id === null) await api.storage.session.remove(key);
      else await api.storage.session.set({ [key]: id });
    } catch {
      /* ignore */
    }
  }
}

async function getStoredTabId(): Promise<number | null> {
  memTabId = await getSessionNumber(POPOUT_TAB_KEY, memTabId);
  return memTabId;
}

async function setStoredTabId(id: number | null): Promise<void> {
  memTabId = id;
  await setSessionNumber(POPOUT_TAB_KEY, id);
}

async function getStoredSaveWindowId(): Promise<number | null> {
  memSaveWindowId = await getSessionNumber(SAVE_POPUP_WIN_KEY, memSaveWindowId);
  return memSaveWindowId;
}

async function setStoredSaveWindowId(id: number | null): Promise<void> {
  memSaveWindowId = id;
  await setSessionNumber(SAVE_POPUP_WIN_KEY, id);
}

async function getStoredPasskeyWindowId(): Promise<number | null> {
  memPasskeyWindowId = await getSessionNumber(PASSKEY_POPUP_WIN_KEY, memPasskeyWindowId);
  return memPasskeyWindowId;
}

async function setStoredPasskeyWindowId(id: number | null): Promise<void> {
  memPasskeyWindowId = id;
  await setSessionNumber(PASSKEY_POPUP_WIN_KEY, id);
}

async function getStoredHttpAuthWindowId(): Promise<number | null> {
  memHttpAuthWindowId = await getSessionNumber(HTTP_AUTH_POPUP_WIN_KEY, memHttpAuthWindowId);
  return memHttpAuthWindowId;
}

async function setStoredHttpAuthWindowId(id: number | null): Promise<void> {
  memHttpAuthWindowId = id;
  await setSessionNumber(HTTP_AUTH_POPUP_WIN_KEY, id);
}

/**
 * Opens (or focuses if already open) the extension UI in a dedicated normal
 * browser tab so clicking outside or switching tabs never closes it.
 */
export async function openPopoutWindow(view: 'login' | 'save' | 'vault' = 'login'): Promise<boolean> {
  const api = getApi();
  if (!api?.runtime?.getURL) return false;
  const url = api.runtime.getURL(`popup/index.html?window=1&view=${encodeURIComponent(view)}`);

  const existingId = await getStoredTabId();
  if (existingId !== null && api.tabs?.get) {
    try {
      const tab = await api.tabs.get(existingId);
      if (tab?.id !== undefined) {
        const updateProps: chrome.tabs.UpdateProperties = { active: true };
        if (tab.url !== url) updateProps.url = url;
        await api.tabs.update(tab.id, updateProps);
        if (tab.windowId !== undefined && api.windows?.update) {
          await api.windows.update(tab.windowId, { focused: true }).catch(() => undefined);
        }
        return true;
      }
    } catch {
      await setStoredTabId(null);
    }
  }

  try {
    const tab = await api.tabs.create({ url, active: true });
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

async function computeSavePopupBounds(
  anchorWindowId?: number,
): Promise<{ left: number; top: number } | null> {
  const api = getApi();
  if (!api?.windows) return null;
  try {
    const anchor =
      anchorWindowId !== undefined && api.windows.get
        ? await api.windows.get(anchorWindowId)
        : api.windows.getLastFocused
          ? await api.windows.getLastFocused()
          : null;
    if (
      anchor &&
      typeof anchor.left === 'number' &&
      typeof anchor.top === 'number' &&
      typeof anchor.width === 'number'
    ) {
      const left = Math.max(0, Math.round(anchor.left + Math.max(0, anchor.width - SAVE_POPUP_WIDTH - 24)));
      const top = Math.max(0, Math.round(anchor.top + 84));
      return { left, top };
    }
  } catch {
    /* ignore */
  }
  return null;
}

async function openSavePromptPopupInternal(promptId: string, anchorWindowId?: number): Promise<boolean> {
  const api = getApi();
  if (!api?.windows?.create || !api?.runtime?.getURL) return false;
  const url = api.runtime.getURL(
    `popup/index.html?window=1&popup=1&view=save&prompt=${encodeURIComponent(promptId)}`,
  );

  // Reuse an already-open save popup window instead of spawning duplicates.
  const existingWinId = await getStoredSaveWindowId();
  if (existingWinId !== null && api.windows.get) {
    try {
      const win = await api.windows.get(existingWinId, { populate: true });
      if (win?.id !== undefined) {
        const firstTab = win.tabs?.[0];
        if (firstTab?.id !== undefined && firstTab.url !== url && api.tabs?.update) {
          await api.tabs.update(firstTab.id, { url });
        }
        if (api.windows.update) {
          await api.windows.update(win.id, { focused: true, drawAttention: true }).catch(() => undefined);
        }
        return true;
      }
    } catch {
      await setStoredSaveWindowId(null);
    }
  }

  const bounds = await computeSavePopupBounds(anchorWindowId);
  const baseOpts: chrome.windows.CreateData = {
    url,
    type: 'popup',
    width: SAVE_POPUP_WIDTH,
    height: SAVE_POPUP_HEIGHT,
    focused: true,
  };

  try {
    const created = await api.windows.create(bounds ? { ...baseOpts, ...bounds } : baseOpts);
    if (created?.id !== undefined) {
      await setStoredSaveWindowId(created.id);
      return true;
    }
  } catch {
    if (bounds) {
      try {
        const created = await api.windows.create(baseOpts);
        if (created?.id !== undefined) {
          await setStoredSaveWindowId(created.id);
          return true;
        }
      } catch {
        /* ignore */
      }
    }
  }
  return false;
}

/**
 * Automatically opens a compact floating browser popup window asking the user
 * whether to save or update the captured login. Single-flight to avoid
 * duplicate windows when submit/click/pagehide fire back-to-back.
 */
export async function openSavePromptPopup(promptId: string, anchorWindowId?: number): Promise<boolean> {
  if (savePopupInFlight) {
    await savePopupInFlight.catch(() => false);
  }
  const run = openSavePromptPopupInternal(promptId, anchorWindowId);
  savePopupInFlight = run;
  try {
    return await run;
  } finally {
    if (savePopupInFlight === run) savePopupInFlight = null;
  }
}

export async function closeSavePromptPopup(): Promise<void> {
  const id = await getStoredSaveWindowId();
  if (id === null) return;
  await setStoredSaveWindowId(null);
  const api = getApi();
  if (api?.windows?.remove) {
    try {
      await api.windows.remove(id);
    } catch {
      /* window may already be closed */
    }
  }
}

export async function clearSavePopupWindowId(windowId: number): Promise<void> {
  const current = await getStoredSaveWindowId();
  if (current === windowId) await setStoredSaveWindowId(null);
}

async function openPasskeyPopupInternal(requestId: string, anchorWindowId?: number): Promise<boolean> {
  const api = getApi();
  if (!api?.windows?.create || !api?.runtime?.getURL) return false;
  const url = api.runtime.getURL(
    `popup/index.html?window=1&popup=1&view=passkey&req=${encodeURIComponent(requestId)}`,
  );

  const existingWinId = await getStoredPasskeyWindowId();
  if (existingWinId !== null && api.windows.get) {
    try {
      const win = await api.windows.get(existingWinId, { populate: true });
      if (win?.id !== undefined) {
        const firstTab = win.tabs?.[0];
        if (firstTab?.id !== undefined && firstTab.url !== url && api.tabs?.update) {
          await api.tabs.update(firstTab.id, { url });
        }
        if (api.windows.update) {
          await api.windows.update(win.id, { focused: true, drawAttention: true }).catch(() => undefined);
        }
        return true;
      }
    } catch {
      await setStoredPasskeyWindowId(null);
    }
  }

  const bounds = await computeSavePopupBounds(anchorWindowId);
  const baseOpts: chrome.windows.CreateData = {
    url,
    type: 'popup',
    width: PASSKEY_POPUP_WIDTH,
    height: PASSKEY_POPUP_HEIGHT,
    focused: true,
  };

  try {
    const created = await api.windows.create(bounds ? { ...baseOpts, ...bounds } : baseOpts);
    if (created?.id !== undefined) {
      await setStoredPasskeyWindowId(created.id);
      return true;
    }
  } catch {
    if (bounds) {
      try {
        const created = await api.windows.create(baseOpts);
        if (created?.id !== undefined) {
          await setStoredPasskeyWindowId(created.id);
          return true;
        }
      } catch {
        /* ignore */
      }
    }
  }
  return false;
}

export async function openPasskeyPopup(requestId: string, anchorWindowId?: number): Promise<boolean> {
  if (passkeyPopupInFlight) {
    await passkeyPopupInFlight.catch(() => false);
  }
  const run = openPasskeyPopupInternal(requestId, anchorWindowId);
  passkeyPopupInFlight = run;
  try {
    return await run;
  } finally {
    if (passkeyPopupInFlight === run) passkeyPopupInFlight = null;
  }
}

export async function closePasskeyPopup(): Promise<void> {
  const id = await getStoredPasskeyWindowId();
  if (id === null) return;
  await setStoredPasskeyWindowId(null);
  const api = getApi();
  if (api?.windows?.remove) {
    try {
      await api.windows.remove(id);
    } catch {
      /* window may already be closed */
    }
  }
}

/** Returns true if the removed window was our tracked passkey popup window. */
export async function clearPasskeyPopupWindowId(windowId: number): Promise<boolean> {
  const current = await getStoredPasskeyWindowId();
  if (current === windowId) {
    await setStoredPasskeyWindowId(null);
    return true;
  }
  return false;
}

async function openHttpAuthPopupInternal(requestId: string, anchorWindowId?: number): Promise<boolean> {
  const api = getApi();
  if (!api?.windows?.create || !api?.runtime?.getURL) return false;
  const url = api.runtime.getURL(
    `popup/index.html?window=1&popup=1&view=httpauth&req=${encodeURIComponent(requestId)}`,
  );

  const existingWinId = await getStoredHttpAuthWindowId();
  if (existingWinId !== null && api.windows.get) {
    try {
      const win = await api.windows.get(existingWinId, { populate: true });
      if (win?.id !== undefined) {
        const firstTab = win.tabs?.[0];
        if (firstTab?.id !== undefined && firstTab.url !== url && api.tabs?.update) {
          await api.tabs.update(firstTab.id, { url });
        }
        if (api.windows.update) {
          await api.windows.update(win.id, { focused: true, drawAttention: true }).catch(() => undefined);
        }
        return true;
      }
    } catch {
      await setStoredHttpAuthWindowId(null);
    }
  }

  const bounds = await computeSavePopupBounds(anchorWindowId);
  const baseOpts: chrome.windows.CreateData = {
    url,
    type: 'popup',
    width: HTTP_AUTH_POPUP_WIDTH,
    height: HTTP_AUTH_POPUP_HEIGHT,
    focused: true,
  };

  try {
    const created = await api.windows.create(bounds ? { ...baseOpts, ...bounds } : baseOpts);
    if (created?.id !== undefined) {
      await setStoredHttpAuthWindowId(created.id);
      return true;
    }
  } catch {
    if (bounds) {
      try {
        const created = await api.windows.create(baseOpts);
        if (created?.id !== undefined) {
          await setStoredHttpAuthWindowId(created.id);
          return true;
        }
      } catch {
        /* ignore */
      }
    }
  }
  return false;
}

export async function openHttpAuthPopup(requestId: string, anchorWindowId?: number): Promise<boolean> {
  if (httpAuthPopupInFlight) {
    await httpAuthPopupInFlight.catch(() => false);
  }
  const run = openHttpAuthPopupInternal(requestId, anchorWindowId);
  httpAuthPopupInFlight = run;
  try {
    return await run;
  } finally {
    if (httpAuthPopupInFlight === run) httpAuthPopupInFlight = null;
  }
}

export async function closeHttpAuthPopup(): Promise<void> {
  const id = await getStoredHttpAuthWindowId();
  if (id === null) return;
  await setStoredHttpAuthWindowId(null);
  const api = getApi();
  if (api?.windows?.remove) {
    try {
      await api.windows.remove(id);
    } catch {
      /* window may already be closed */
    }
  }
}

/** Returns true if the removed window was our tracked HTTP Auth popup window. */
export async function clearHttpAuthPopupWindowId(windowId: number): Promise<boolean> {
  const current = await getStoredHttpAuthWindowId();
  if (current === windowId) {
    await setStoredHttpAuthWindowId(null);
    return true;
  }
  return false;
}
