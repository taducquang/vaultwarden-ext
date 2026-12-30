import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  clearSavePopupWindowId,
  closeSavePromptPopup,
  openSavePromptPopup,
} from '../src/background/popout';
import { SavePromptStore, evaluateCapturedLogin } from '../src/background/savePrompt';
import { MemoryKvStore, Storage } from '../src/shared/storage';
import type { DecryptedLogin } from '../src/shared/types';

const login = (id: string, uri: string, username: string, password: string): DecryptedLogin => ({
  id,
  name: id,
  username,
  password,
  totp: '',
  notes: '',
  uris: [{ uri, match: null }],
  folderId: null,
  organizationId: null,
  favorite: false,
});

describe('evaluateCapturedLogin', () => {
  const existing = [
    login('proxyisp', 'https://proxyisp.net/vi/login', 'alice@example.com', 'old-pass'),
    login('other', 'https://other.org/', 'bob@example.com', 'bob-pass'),
  ];

  it('creates a save prompt for a new account on proxyisp.net/vi/login and strips query params', () => {
    const prompt = evaluateCapturedLogin(
      {
        url: 'https://proxyisp.net/vi/login?next=/dashboard&token=secret',
        username: 'newuser@example.com',
        password: 'fresh-password',
      },
      existing,
      [],
      1000,
      'p1',
    );
    expect(prompt).toEqual({
      id: 'p1',
      mode: 'create',
      name: 'proxyisp.net',
      host: 'proxyisp.net',
      url: 'https://proxyisp.net/vi/login',
      username: 'newuser@example.com',
      password: 'fresh-password',
      at: 1000,
    });
  });

  it('does not prompt when the exact username and password are already saved', () => {
    const prompt = evaluateCapturedLogin(
      {
        url: 'https://proxyisp.net/vi/login',
        username: 'ALICE@EXAMPLE.COM',
        password: 'old-pass',
      },
      existing,
      [],
    );
    expect(prompt).toBeNull();
  });

  it('offers an update prompt when an existing account logs in with a new password', () => {
    const prompt = evaluateCapturedLogin(
      {
        url: 'https://proxyisp.net/vi/login',
        username: 'alice@example.com',
        password: 'new-rotated-password',
      },
      existing,
      [],
      2000,
      'p2',
    );
    expect(prompt).toMatchObject({
      id: 'p2',
      mode: 'update',
      existingLoginId: 'proxyisp',
      name: 'proxyisp',
      username: 'alice@example.com',
      password: 'new-rotated-password',
    });
  });

  it('creates a new login instead of overwriting when registering with the same email on a different subdomain', () => {
    const prompt = evaluateCapturedLogin(
      {
        url: 'https://panel.proxyisp.net/register',
        username: 'alice@example.com',
        password: 'panel-specific-password',
      },
      existing,
      [],
      3000,
      'p-sub',
    );
    expect(prompt).toMatchObject({
      id: 'p-sub',
      mode: 'create',
      name: 'panel.proxyisp.net',
      host: 'panel.proxyisp.net',
      username: 'alice@example.com',
      password: 'panel-specific-password',
    });
  });

  it('respects never-save hosts, empty passwords, and non-web URLs', () => {
    expect(
      evaluateCapturedLogin(
        { url: 'https://proxyisp.net/vi/login', username: 'u', password: 'p' },
        [],
        ['proxyisp.net'],
      ),
    ).toBeNull();
    expect(
      evaluateCapturedLogin({ url: 'https://proxyisp.net/vi/login', username: 'u', password: '' }, [], []),
    ).toBeNull();
    expect(
      evaluateCapturedLogin({ url: 'chrome://extensions', username: 'u', password: 'p' }, [], []),
    ).toBeNull();
  });

  it('never prompts on the configured Vaultwarden server origin, while allowing sibling subdomains and other ports', () => {
    expect(
      evaluateCapturedLogin(
        { url: 'https://vw.xn--yia.net/#/vault', username: 'MetaWallet', password: 'secret-value' },
        [],
        [],
        1000,
        'vw1',
        'https://vw.xn--yia.net',
      ),
    ).toBeNull();

    expect(
      evaluateCapturedLogin(
        { url: 'https://vw.xn--yia.net/#/sends', username: 'MetaWallet', password: 'secret-value' },
        [],
        [],
        1000,
        'vw2',
        'https://vw.xn--yia.net/#/login',
      ),
    ).toBeNull();

    // Sibling subdomain must still prompt
    expect(
      evaluateCapturedLogin(
        { url: 'https://design.xn--yia.net/login', username: 'alice', password: 'pw' },
        [],
        [],
        1000,
        'sib1',
        'https://vw.xn--yia.net',
      ),
    ).toMatchObject({ id: 'sib1', host: 'design.xn--yia.net' });

    // Different port must still prompt
    expect(
      evaluateCapturedLogin(
        { url: 'http://localhost:3000/login', username: 'alice', password: 'pw' },
        [],
        [],
        1000,
        'port1',
        'http://localhost:8080',
      ),
    ).toMatchObject({ id: 'port1', host: 'localhost:3000' });
  });
});

describe('SavePromptStore & never-save storage', () => {
  it('stores pending prompt with TTL and remembers Step-1 usernames per tab/origin', async () => {
    const store = new SavePromptStore();
    const t0 = 50_000;
    await store.rememberStepUsername(7, 'https://vw.xn--yia.net/#/login', 'alice@example.com', t0);
    expect(await store.getStepUsername(7, 'https://vw.xn--yia.net/#/password', t0 + 5_000)).toBe('alice@example.com');
    expect(await store.getStepUsername(8, 'https://vw.xn--yia.net/#/password', t0 + 5_000)).toBe('');
    expect(await store.getStepUsername(7, 'https://vw.xn--yia.net/#/password', t0 + 11 * 60 * 1000)).toBe('');

    const prompt = evaluateCapturedLogin(
      { url: 'https://proxyisp.net/vi/login', username: 'me@x.io', password: 'pw' },
      [],
      [],
      t0,
      'p3',
    )!;
    await store.setPending(prompt);
    expect((await store.getPending(t0 + 1000))?.id).toBe('p3');
    expect(await store.getPending(t0 + 11 * 60 * 1000)).toBeNull();

    await store.clearTab(7);
    expect(await store.getStepUsername(7, 'https://vw.xn--yia.net/', t0 + 1000)).toBe('');
  });

  it('adds and removes never-save hosts cleanly', async () => {
    const storage = new Storage(new MemoryKvStore());
    expect(await storage.getNeverSaveHosts()).toEqual([]);
    expect(await storage.addNeverSaveHost('ProxyISP.net')).toEqual(['proxyisp.net']);
    expect(await storage.addNeverSaveHost('proxyisp.net')).toEqual(['proxyisp.net']);
    expect(await storage.addNeverSaveHost('a.example.com')).toEqual(['a.example.com', 'proxyisp.net']);
    expect(await storage.removeNeverSaveHost('proxyisp.net')).toEqual(['a.example.com']);
  });
});

describe('automatic save-login popup window', () => {
  const origChrome = (globalThis as Record<string, unknown>).chrome;

  afterEach(async () => {
    await closeSavePromptPopup();
    if (origChrome === undefined) delete (globalThis as Record<string, unknown>).chrome;
    else (globalThis as Record<string, unknown>).chrome = origChrome;
  });

  function installMockChrome() {
    const session = new Map<string, unknown>();
    const windows = new Map<number, { id: number; left: number; top: number; width: number; tabs?: Array<{ id: number; url: string }> }>();
    windows.set(10, { id: 10, left: 100, top: 50, width: 1200 });
    let nextWinId = 100;
    let nextTabId = 500;

    const createWindow = vi.fn(async (opts: Record<string, unknown>) => {
      const id = nextWinId++;
      const tab = { id: nextTabId++, url: String(opts.url ?? '') };
      windows.set(id, {
        id,
        left: Number(opts.left ?? 0),
        top: Number(opts.top ?? 0),
        width: Number(opts.width ?? 380),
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

  it('opens a positioned popup window, reuses it for updated prompts, and closes cleanly', async () => {
    const mocks = installMockChrome();

    expect(await openSavePromptPopup('p1', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(1);
    expect(mocks.createWindow).toHaveBeenCalledWith(
      expect.objectContaining({
        url: 'chrome-extension://test-id/popup/index.html?window=1&popup=1&view=save&prompt=p1',
        type: 'popup',
        width: 380,
        height: 390,
        focused: true,
        left: 100 + (1200 - 380 - 24),
        top: 50 + 84,
      }),
    );

    // Second prompt updates & focuses the existing popup instead of opening a duplicate window
    expect(await openSavePromptPopup('p2', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(1);
    expect(mocks.updateTab).toHaveBeenCalledWith(
      500,
      { url: 'chrome-extension://test-id/popup/index.html?window=1&popup=1&view=save&prompt=p2' },
    );
    expect(mocks.updateWindow).toHaveBeenCalledWith(100, { focused: true, drawAttention: true });

    // Closing removes the tracked popup window
    await closeSavePromptPopup();
    expect(mocks.removeWindow).toHaveBeenCalledWith(100);
    expect(mocks.windows.has(100)).toBe(false);

    // After manual close via windows.onRemoved, a subsequent prompt opens a fresh window
    expect(await openSavePromptPopup('p3', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(2);
    await clearSavePopupWindowId(101);
    mocks.windows.delete(101);
    expect(await openSavePromptPopup('p4', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(3);
  });

  it('retries without left/top bounds if the platform rejects positioned popup creation', async () => {
    const mocks = installMockChrome();
    mocks.createWindow.mockRejectedValueOnce(new Error('Invalid bounds'));

    expect(await openSavePromptPopup('p-fallback', 10)).toBe(true);
    expect(mocks.createWindow).toHaveBeenCalledTimes(2);
    const retryArg = mocks.createWindow.mock.calls[1][0] as Record<string, unknown>;
    expect(retryArg.type).toBe('popup');
    expect(retryArg.left).toBeUndefined();
    expect(retryArg.top).toBeUndefined();
  });
});
