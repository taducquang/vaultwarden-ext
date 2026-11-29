import { ext } from '../shared/browser';
import { generatePassword } from '../shared/passwordGen';
import { matchLogins } from '../shared/uriMatch';
import { generateTotp } from '../shared/totp';
import type { ContentAction, ContentMessage, ContentResult, DecryptedLogin } from '../shared/types';
import type { SessionManager } from './sessionManager';
import type { Storage } from '../shared/storage';

export interface TabTarget {
  tabId: number;
  url: string;
  frameId?: number;
}

export interface ActionDeps {
  sm: SessionManager;
  storage: Storage;
}

const BADGE_GREEN = '#2e9e5b';
const BADGE_RED = '#d14343';
const BADGE_ORANGE = '#e08a1e';

export async function sendToTab(tabId: number, msg: ContentMessage, frameId?: number): Promise<ContentResult | null> {
  const opts = frameId !== undefined ? { frameId } : undefined;
  const attempt = async () => (await ext.tabs.sendMessage(tabId, msg, opts as chrome.tabs.MessageSendOptions)) as ContentResult | undefined;
  try {
    return (await attempt()) ?? null;
  } catch (e) {
    const m = e instanceof Error ? e.message : String(e);
    if (!/receiving end does not exist|could not establish connection/i.test(m)) return null;
  }
  // Tab was open before the extension was installed/updated: inject, then retry once.
  try {
    await ext.scripting.executeScript({ target: { tabId, allFrames: true }, files: ['content.js'] });
    return (await attempt()) ?? null;
  } catch {
    return null;
  }
}

async function setBadge(tabId: number, text: string, color: string) {
  try {
    await ext.action.setBadgeBackgroundColor({ tabId, color });
    await ext.action.setBadgeText({ tabId, text });
  } catch {
    /* tab may be gone */
  }
}

/** Show the number of matching logins (or a lock hint) on the toolbar icon. */
export async function refreshBadge(deps: ActionDeps, tabId: number, url: string | undefined) {
  await deps.sm.hydrate();
  if (!deps.sm.isUnlocked()) {
    const state = await deps.sm.getPublicState();
    await setBadge(tabId, state.status === 'logged_out' ? '' : '!', BADGE_ORANGE);
    return;
  }
  const n = url ? matchLogins(deps.sm.getLogins(), url).length : 0;
  await setBadge(tabId, n > 0 ? String(n) : '', '#4a6cf7');
}

export function flashBadge(deps: ActionDeps, target: TabTarget, ok: boolean) {
  void setBadge(target.tabId, ok ? '✓' : '!', ok ? BADGE_GREEN : BADGE_RED);
  setTimeout(() => void refreshBadge(deps, target.tabId, target.url), 1500);
}

async function openPopupFallback() {
  try {
    await ext.action.openPopup();
  } catch {
    /* not supported in this context */
  }
}

export function pickLogin(logins: DecryptedLogin[], url: string, loginId?: string, index = 0): DecryptedLogin | null {
  if (loginId) return logins.find((l) => l.id === loginId) ?? null;
  const matches = matchLogins(logins, url);
  if (matches.length === 0) return null;
  return matches[index % matches.length];
}

/** Executes one user-triggered action (context menu, shortcut, popup) on a tab. */
export async function runAction(
  deps: ActionDeps,
  action: ContentAction,
  target: TabTarget,
  opts: { loginId?: string; index?: number } = {},
): Promise<boolean> {
  await deps.sm.hydrate();
  if (!deps.sm.isUnlocked() && action !== 'GENERATE_FILL' && action !== 'GENERATE_COPY') {
    flashBadge(deps, target, false);
    await openPopupFallback();
    return false;
  }

  let ok = false;
  switch (action) {
    case 'AUTOFILL_LOGIN': {
      const login = pickLogin(deps.sm.getLogins(), target.url, opts.loginId, opts.index);
      if (login) {
        const r = await sendToTab(target.tabId, { type: 'AUTOFILL_LOGIN', username: login.username, password: login.password }, target.frameId);
        ok = !!r?.ok;
      }
      break;
    }
    case 'FILL_USERNAME':
    case 'FILL_PASSWORD': {
      const login = pickLogin(deps.sm.getLogins(), target.url, opts.loginId, opts.index);
      if (login) {
        const msg: ContentMessage =
          action === 'FILL_USERNAME' ? { type: 'FILL_USERNAME', value: login.username } : { type: 'FILL_PASSWORD', value: login.password };
        ok = !!(await sendToTab(target.tabId, msg, target.frameId))?.ok;
      }
      break;
    }
    case 'FILL_TOTP':
    case 'COPY_TOTP': {
      const login = pickLogin(deps.sm.getLogins(), target.url, opts.loginId, opts.index);
      const code = login?.totp ? await generateTotp(login.totp) : null;
      if (code) {
        if (action === 'FILL_TOTP') {
          const filled = !!(await sendToTab(target.tabId, { type: 'FILL_TOTP', value: code.code }, target.frameId))?.ok;
          // Also copy so it can be pasted if the page has an unusual field.
          const copied = !!(await sendToTab(target.tabId, { type: 'COPY_TEXT', value: code.code }, 0))?.ok;
          ok = filled || copied;
        } else {
          ok = !!(await sendToTab(target.tabId, { type: 'COPY_TEXT', value: code.code }, 0))?.ok;
        }
      }
      break;
    }
    case 'GENERATE_FILL':
    case 'GENERATE_COPY': {
      const pw = generatePassword(await deps.storage.getGenOptions());
      let filled = false;
      if (action === 'GENERATE_FILL') {
        filled = !!(await sendToTab(target.tabId, { type: 'FILL_GENERATED_PASSWORD', value: pw }, target.frameId))?.ok;
      }
      const copied = !!(await sendToTab(target.tabId, { type: 'COPY_TEXT', value: pw }, 0))?.ok;
      ok = filled || copied;
      break;
    }
  }
  flashBadge(deps, target, ok);
  return ok;
}
