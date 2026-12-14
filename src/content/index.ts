import { ext } from '../shared/browser';
import type { ContentMessage, ContentResult } from '../shared/types';
import { autofillLogin, copyToClipboard, fillField, inspectLoginContext, isEditable } from './autofillEngine';

// Guard against double-injection (manifest content_script + programmatic injection).
const flag = '__vwExtContentLoaded';
const w = window as unknown as Record<string, unknown>;

if (!w[flag]) {
  w[flag] = true;

  // Passive: only remembers which element was right-clicked. Zero DOM mutation.
  let lastTarget: Element | null = null;
  document.addEventListener(
    'contextmenu',
    (e) => {
      const t = e.composedPath()[0];
      lastTarget = t instanceof Element ? t : null;
    },
    { capture: true, passive: true },
  );

  const currentTarget = (preferContextTarget = false): Element | null => {
    if (preferContextTarget) {
      const ctx = lastTarget;
      lastTarget = null;
      if (isEditable(ctx)) return ctx;
    }
    const active = document.activeElement;
    return isEditable(active) ? active : null;
  };

  /**
   * Messages are broadcast to every frame of the tab. A frame only answers when
   * it actually did something, so the answer from the frame holding the form wins.
   */
  ext.runtime.onMessage.addListener((raw: unknown, _sender, sendResponse) => {
    const msg = raw as ContentMessage;
    let ok = false;
    let filled: string[] | undefined;
    switch (msg?.type) {
      case 'INSPECT_LOGIN_CONTEXT': {
        const context = inspectLoginContext(msg.candidateUsernames ?? []);
        if (!context.hasUsername && !context.hasPassword && !context.hasOtp) return false;
        sendResponse({ ok: true, context } satisfies ContentResult);
        return false;
      }
      case 'AUTOFILL_LOGIN':
        filled = autofillLogin(msg.username, msg.password);
        ok = filled.length > 0;
        break;
      case 'FILL_USERNAME':
        ok = fillField(currentTarget(msg.preferContextTarget), 'username', msg.value);
        break;
      case 'FILL_PASSWORD':
      case 'FILL_GENERATED_PASSWORD':
        ok = fillField(currentTarget(msg.preferContextTarget), 'password', msg.value);
        break;
      case 'FILL_TOTP':
        ok = fillField(currentTarget(msg.preferContextTarget), 'otp', msg.value);
        break;
      case 'COPY_TEXT':
        copyToClipboard(msg.value).then((copied) => sendResponse({ ok: copied } satisfies ContentResult));
        return true; // async response
      default:
        return false;
    }
    if (!ok) return false; // stay silent so a frame that can fill gets to answer
    sendResponse({ ok, filled } satisfies ContentResult);
    return false;
  });
}
