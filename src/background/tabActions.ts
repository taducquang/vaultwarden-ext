import { ext } from '../shared/browser';
import { generatePassword } from '../shared/passwordGen';
import { matchLogins } from '../shared/uriMatch';
import { generateTotp } from '../shared/totp';
import type { ContentAction, ContentMessage, ContentResult, DecryptedLogin } from '../shared/types';
import type { SessionManager } from './sessionManager';
import type { Storage } from '../shared/storage';
import { openPopoutWindow } from './popout';
import type { SavePromptStore } from './savePrompt';
import { resolveAutofillLogin, resolveTotpLogin, stepFromFilled, type TabLoginStore } from './tabState';

export interface TabTarget {
  tabId: number;
  url: string;
  frameId?: number;
}

export interface ActionDeps {
  sm: SessionManager;
  storage: Storage;
  tabState: TabLoginStore;
  savePrompts?: SavePromptStore;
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

/** Show the number of matching logins (or a pending save '+' / lock hint) on the toolbar icon. */
export async function refreshBadge(deps: ActionDeps, tabId: number, url: string | undefined) {
  await deps.sm.hydrate();
  if (!deps.sm.isUnlocked()) {
    const state = await deps.sm.getPublicState();
    await setBadge(tabId, state.status === 'logged_out' ? '' : '!', BADGE_ORANGE);
    return;
  }
  const pending = deps.savePrompts ? await deps.savePrompts.getPending() : null;
  if (pending) {
    await setBadge(tabId, '+', BADGE_GREEN);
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
  if (await openPopoutWindow('login')) return;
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
  opts: { loginId?: string; index?: number; allowCycle?: boolean; fromContextMenu?: boolean } = {},
): Promise<boolean> {
  await deps.sm.hydrate();
  if (!deps.sm.isUnlocked() && action !== 'GENERATE_FILL' && action !== 'GENERATE_COPY') {
    flashBadge(deps, target, false);
    await openPopupFallback();
    return false;
  }

  let ok = false;
  const logins = deps.sm.getLogins();
  switch (action) {
    case 'AUTOFILL_LOGIN': {
      let login: DecryptedLogin | null = null;
      if (opts.loginId || opts.index !== undefined) {
        login = pickLogin(logins, target.url, opts.loginId, opts.index);
      } else {
        const matches = matchLogins(logins, target.url);
        if (matches.length > 0) {
          const candidateUsernames = [...new Set(matches.map((m) => m.username.trim()).filter(Boolean))];
          const inspected = await sendToTab(
            target.tabId,
            { type: 'INSPECT_LOGIN_CONTEXT', candidateUsernames },
            target.frameId,
          );
          if (inspected?.ok && inspected.context) {
            const prev = await deps.tabState.get(target.tabId, target.url);
            login = resolveAutofillLogin({
              matches,
              context: inspected.context,
              prev,
              allowCycle: !!opts.allowCycle,
            });
          }
        }
      }
      if (login) {
        const r = await sendToTab(
          target.tabId,
          { type: 'AUTOFILL_LOGIN', username: login.username, password: login.password },
          target.frameId,
        );
        ok = !!r?.ok;
        if (ok) {
          const step = stepFromFilled(r?.filled) ?? 'both';
          await deps.tabState.set(target.tabId, target.url, { loginId: login.id, step, at: Date.now() });
        }
      }
      break;
    }
    case 'FILL_USERNAME':
    case 'FILL_PASSWORD': {
      let login = pickLogin(logins, target.url, opts.loginId, opts.index);
      if (!opts.loginId && opts.index === undefined && action === 'FILL_PASSWORD') {
        const matches = matchLogins(logins, target.url);
        const prev = await deps.tabState.get(target.tabId, target.url);
        if (prev) login = matches.find((m) => m.id === prev.loginId) ?? login;
      }
      if (login) {
        const preferContextTarget = !!opts.fromContextMenu;
        const msg: ContentMessage =
          action === 'FILL_USERNAME'
            ? { type: 'FILL_USERNAME', value: login.username, preferContextTarget }
            : { type: 'FILL_PASSWORD', value: login.password, preferContextTarget };
        ok = !!(await sendToTab(target.tabId, msg, target.frameId))?.ok;
        if (ok) {
          await deps.tabState.set(target.tabId, target.url, {
            loginId: login.id,
            step: action === 'FILL_USERNAME' ? 'username' : 'password',
            at: Date.now(),
          });
        }
      }
      break;
    }
    case 'FILL_TOTP':
    case 'COPY_TOTP': {
      let login: DecryptedLogin | null;
      if (opts.loginId || opts.index !== undefined) {
        login = pickLogin(logins, target.url, opts.loginId, opts.index);
      } else {
        const matches = matchLogins(logins, target.url);
        const prev = await deps.tabState.get(target.tabId, target.url);
        login = resolveTotpLogin(matches, prev);
      }
      const code = login?.totp ? await generateTotp(login.totp) : null;
      if (code && login) {
        if (action === 'FILL_TOTP') {
          const filled = !!(
            await sendToTab(
              target.tabId,
              { type: 'FILL_TOTP', value: code.code, preferContextTarget: !!opts.fromContextMenu },
              target.frameId,
            )
          )?.ok;
          // Also copy so it can be pasted if the page has an unusual field.
          const copied = !!(await sendToTab(target.tabId, { type: 'COPY_TEXT', value: code.code }, 0))?.ok;
          ok = filled || copied;
        } else {
          ok = !!(await sendToTab(target.tabId, { type: 'COPY_TEXT', value: code.code }, 0))?.ok;
        }
        if (ok) {
          await deps.tabState.set(target.tabId, target.url, { loginId: login.id, step: 'otp', at: Date.now() });
        }
      }
      break;
    }
    case 'GENERATE_FILL':
    case 'GENERATE_COPY': {
      const pw = generatePassword(await deps.storage.getGenOptions());
      let filled = false;
      if (action === 'GENERATE_FILL') {
        filled = !!(
          await sendToTab(
            target.tabId,
            { type: 'FILL_GENERATED_PASSWORD', value: pw, preferContextTarget: !!opts.fromContextMenu },
            target.frameId,
          )
        )?.ok;
      }
      const copied = !!(await sendToTab(target.tabId, { type: 'COPY_TEXT', value: pw }, 0))?.ok;
      ok = filled || copied;
      break;
    }
  }
  flashBadge(deps, target, ok);
  return ok;
}
