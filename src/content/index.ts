import { ext } from '../shared/browser';
import type {
  BgMessage,
  ContentMessage,
  ContentResult,
  PasskeyBridgeReply,
  SerializedPasskeyCreateOptions,
  SerializedPasskeyGetOptions,
} from '../shared/types';
import {
  autofillLogin,
  copyToClipboard,
  extractSubmittedCredentials,
  fillField,
  fillGeneratedPassword,
  hasVisibleMaskedInput,
  inspectLoginContext,
  isEditable,
  isNonLoginSecretField,
  isNonUsernameField,
  isSearchField,
} from './autofillEngine';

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

  // Passive login-submission capture (zero DOM mutation, read-only listeners).
  const draft = { username: '', password: '' };
  let lastCaptureKey = '';
  let lastCaptureAt = 0;

  const notifyBg = (msg: BgMessage) => {
    try {
      const p = ext.runtime.sendMessage(msg) as Promise<unknown> | undefined;
      p?.catch(() => undefined);
    } catch {
      /* extension context may be reloading */
    }
  };

  const captureScopeFor = (el: Element): Element | Document =>
    el.closest('form, [role="dialog"], dialog') ?? document;

  const refreshDraft = (scope: Element | Document, editedInput?: HTMLInputElement) => {
    const creds = extractSubmittedCredentials(scope);
    if (!creds) {
      if (hasVisibleMaskedInput(scope) || editedInput?.type === 'password') {
        draft.password = '';
      }
      return;
    }
    if (creds.username) draft.username = creds.username;
    if (creds.password) draft.password = creds.password;
    else if (editedInput?.type === 'password') draft.password = '';
  };

  const sendCapture = (scope: Element | Document | null, allowStepUsername: boolean) => {
    if (!/^https?:/i.test(location.href)) return;
    const targetScope = scope ?? document;
    const extracted = extractSubmittedCredentials(targetScope);
    if (!extracted && hasVisibleMaskedInput(targetScope)) return;
    const username = (extracted?.username || draft.username).trim();
    const password = extracted?.password || draft.password;
    const now = Date.now();

    if (password) {
      const key = `pw|${location.origin}|${username}|${password}`;
      if (key === lastCaptureKey && now - lastCaptureAt < 3_000) return;
      lastCaptureKey = key;
      lastCaptureAt = now;
      notifyBg({
        type: 'CAPTURE_LOGIN',
        url: location.href,
        title: document.title || '',
        username,
        password,
      });
      return;
    }

    if (allowStepUsername && username) {
      const key = `step|${location.origin}|${username}`;
      if (key === lastCaptureKey && now - lastCaptureAt < 3_000) return;
      lastCaptureKey = key;
      lastCaptureAt = now;
      notifyBg({ type: 'CAPTURE_STEP_USERNAME', url: location.href, username });
    }
  };

  const NON_SUBMIT_ROLES = new Set(['combobox', 'tab', 'switch', 'menuitem', 'option']);
  const NON_SUBMIT_BTN_RE =
    /(show|hide|toggle|visibility|reveal|eye|cancel|back|forgot|reset|clear|close|copy|paste|generate|refresh|reload|test|fetch|load|check|verify|validate|delete|remove|revoke|disconnect|unlink|edit|dismiss|skip|help|info|menu|dropdown|select|choose|upload|download|export|import|print|share|search|filter|add.?header|add.?field|add.?key|add.?provider)/;
  const AUTH_SUBMIT_BTN_RE =
    /(log.?in|sign.?in|register|sign.?up|continue|next|unlock|authenticate|đăng nhập|tiếp tục)/;

  const isSubmitLikeButton = (btn: Element): boolean => {
    const role = (btn.getAttribute('role') ?? '').toLowerCase();
    if (
      btn.getAttribute('aria-haspopup') ||
      btn.hasAttribute('aria-expanded') ||
      NON_SUBMIT_ROLES.has(role)
    ) {
      return false;
    }
    const labelMeta = [
      btn.textContent ?? '',
      btn.getAttribute('aria-label') ?? '',
      btn.getAttribute('title') ?? '',
    ]
      .join(' ')
      .trim()
      .toLowerCase();
    const attrMeta = [
      labelMeta,
      btn.id,
      typeof btn.className === 'string' ? btn.className : '',
    ]
      .join(' ')
      .toLowerCase();
    if (NON_SUBMIT_BTN_RE.test(attrMeta)) return false;
    const tag = btn.tagName;
    const type = (btn.getAttribute('type') ?? '').toLowerCase();
    if (tag === 'INPUT' && type === 'submit') return true;
    if (tag === 'BUTTON' && type === 'submit') return true;
    return AUTH_SUBMIT_BTN_RE.test(labelMeta);
  };

  const onFieldEdit = (e: Event) => {
    const t = e.composedPath()[0];
    if (!(t instanceof HTMLInputElement)) return;
    if (['checkbox', 'radio', 'button', 'submit', 'reset', 'file', 'hidden'].includes(t.type)) return;
    refreshDraft(captureScopeFor(t), t);
  };

  document.addEventListener('input', onFieldEdit, { capture: true, passive: true });
  document.addEventListener('change', onFieldEdit, { capture: true, passive: true });
  document.addEventListener(
    'submit',
    (e) => {
      const form = e.target instanceof HTMLFormElement ? e.target : null;
      sendCapture(form, true);
    },
    { capture: true, passive: true },
  );
  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key !== 'Enter') return;
      const t = e.composedPath()[0];
      if (!(t instanceof HTMLInputElement)) return;
      if (isSearchField(t) || isNonLoginSecretField(t) || (!t.form && isNonUsernameField(t))) return;
      sendCapture(captureScopeFor(t), true);
    },
    { capture: true, passive: true },
  );
  document.addEventListener(
    'click',
    (e) => {
      const t = e.composedPath()[0];
      if (!(t instanceof Element)) return;
      const btn = t.closest('button, input[type="submit"], input[type="button"], [role="button"]');
      if (!btn || !isSubmitLikeButton(btn)) return;
      sendCapture(captureScopeFor(btn), true);
    },
    { capture: true, passive: true },
  );
  window.addEventListener(
    'pagehide',
    () => {
      if (draft.password) sendCapture(document, false);
    },
    { capture: true, passive: true },
  );

  // Relay passkey requests between MAIN-world interceptor (passkey.js) and background service worker.
  const PASSKEY_REQ = 'VW_EXT_PASSKEY_REQ_V1';
  const PASSKEY_ACK = 'VW_EXT_PASSKEY_ACK_V1';
  const PASSKEY_RES = 'VW_EXT_PASSKEY_RES_V1';
  const PASSKEY_ABORT = 'VW_EXT_PASSKEY_ABORT_V1';

  window.addEventListener('message', (event: MessageEvent) => {
    if (event.source !== window) return;
    const data = event.data as Record<string, unknown> | null;
    if (!data || typeof data !== 'object') return;
    const requestId = typeof data.requestId === 'string' ? data.requestId : '';
    if (!requestId) return;

    if (data.channel === PASSKEY_ABORT) {
      notifyBg({ type: 'PASSKEY_ABORT', requestId });
      return;
    }

    if (data.channel !== PASSKEY_REQ) return;
    const kind = data.kind;
    if (kind !== 'create' && kind !== 'get') return;

    // Immediately acknowledge receipt so passkey.js knows the extension bridge is alive.
    window.postMessage({ channel: PASSKEY_ACK, requestId }, '*');

    const msg: BgMessage =
      kind === 'create'
        ? { type: 'PASSKEY_CREATE', requestId, options: data.options as SerializedPasskeyCreateOptions }
        : { type: 'PASSKEY_GET', requestId, options: data.options as SerializedPasskeyGetOptions };

    void (async () => {
      let reply: PasskeyBridgeReply = { action: 'fallback' };
      try {
        const res = (await ext.runtime.sendMessage(msg)) as PasskeyBridgeReply | undefined;
        if (res && typeof res === 'object' && 'action' in res) reply = res;
      } catch {
        reply = { action: 'fallback' };
      }
      window.postMessage({ channel: PASSKEY_RES, requestId, reply }, '*');
    })();
  });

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
        ok = fillGeneratedPassword(currentTarget(msg.preferContextTarget), msg.value, {
          preferContextTarget: !!msg.preferContextTarget,
        });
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
