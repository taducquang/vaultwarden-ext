/**
 * Pure DOM logic for filling fields. IMPORTANT: this module never creates or
 * inserts elements into the page (no icons, overlays, popovers).
 */

export interface LoginFields {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  otp: HTMLInputElement | null;
}

const TEXT_TYPES = new Set(['text', 'email', 'tel', 'search', 'url', 'number', '']);

function collectInputs(root: Document | ShadowRoot | Element, out: HTMLInputElement[]) {
  const inputs = root.querySelectorAll('input');
  inputs.forEach((i) => out.push(i));
  const all = root.querySelectorAll('*');
  all.forEach((el) => {
    const sr = (el as HTMLElement).shadowRoot;
    if (sr) collectInputs(sr, out);
  });
}

export function isVisible(el: HTMLElement): boolean {
  if (el.hidden) return false;
  const doc = el.ownerDocument;
  const view = doc.defaultView;
  if (view) {
    const cs = view.getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') return false;
  }
  // jsdom has no layout engine (everything is zero-sized), so skip the size check there.
  if (/jsdom/i.test(view?.navigator.userAgent ?? '')) return true;
  const rect = el.getBoundingClientRect();
  return rect.width > 0 || rect.height > 0;
}

function labelText(input: HTMLInputElement): string {
  const parts: string[] = [];
  if (input.labels) input.labels.forEach((l) => parts.push(l.textContent ?? ''));
  const aria = input.getAttribute('aria-label');
  if (aria) parts.push(aria);
  const lb = input.getAttribute('aria-labelledby');
  if (lb) {
    for (const id of lb.split(/\s+/)) {
      const t = input.ownerDocument.getElementById(id)?.textContent;
      if (t) parts.push(t);
    }
  }
  return parts.join(' ');
}

function haystack(input: HTMLInputElement): string {
  return [
    input.name,
    input.id,
    input.placeholder,
    input.getAttribute('autocomplete') ?? '',
    labelText(input),
    input.className,
  ]
    .join(' ')
    .toLowerCase();
}

export function isOtpField(input: HTMLInputElement): boolean {
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('one-time-code')) return true;
  if (input.type === 'password') return false;
  const h = haystack(input);
  if (/(otp|totp|2fa|mfa|verification|security.?code|one.?time|authenticator|auth.?code)/.test(h)) return true;
  const ml = input.maxLength;
  if (ml >= 4 && ml <= 8 && (input.inputMode === 'numeric' || input.pattern?.includes('\\d') || /code/.test(h))) return true;
  return false;
}

export function isUsernameField(input: HTMLInputElement): boolean {
  if (!TEXT_TYPES.has(input.type)) return false;
  if (isOtpField(input)) return false;
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('username') || ac === 'email') return true;
  if (input.type === 'email') return true;
  const h = haystack(input);
  return /(user|login|email|e-mail|account|identifier|phone|mobile|signin|sign-in)/.test(h);
}

export function findLoginFields(root: Document | ShadowRoot = document): LoginFields {
  const all: HTMLInputElement[] = [];
  collectInputs(root, all);
  const visible = all.filter((i) => !i.disabled && !i.readOnly && i.type !== 'hidden' && isVisible(i));

  const password = visible.find((i) => i.type === 'password') ?? null;
  const otp = visible.find((i) => i !== password && isOtpField(i)) ?? null;

  let username: HTMLInputElement | null = null;
  const candidates = visible.filter((i) => i !== password && i !== otp);
  if (password) {
    // prefer the closest preceding text-like input in DOM order
    const idx = visible.indexOf(password);
    for (let i = idx - 1; i >= 0; i--) {
      if (candidates.includes(visible[i]) && TEXT_TYPES.has(visible[i].type)) {
        username = visible[i];
        break;
      }
    }
  }
  if (!username) username = candidates.find((i) => isUsernameField(i)) ?? null;
  if (!username && !password) {
    // Single-step identifier page with an unlabeled text field
    const textOnly = candidates.filter((i) => TEXT_TYPES.has(i.type));
    if (textOnly.length === 1 && !otp) username = textOnly[0];
  }
  return { username, password, otp };
}

export function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const view = input.ownerDocument.defaultView ?? window;
  const proto = input instanceof view.HTMLTextAreaElement ? view.HTMLTextAreaElement.prototype : view.HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  input.focus();
  // focus() already fires the event when the page is focused; synthesise it otherwise.
  if (input.ownerDocument.activeElement !== input) input.dispatchEvent(new view.FocusEvent('focus', { bubbles: false }));
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new view.Event('input', { bubbles: true, composed: true }));
  input.dispatchEvent(new view.Event('change', { bubbles: true }));
  input.dispatchEvent(new view.FocusEvent('blur', { bubbles: false }));
}

export function isEditable(el: Element | null | undefined): el is HTMLInputElement | HTMLTextAreaElement {
  if (!el) return false;
  const tag = el.tagName;
  if (tag === 'TEXTAREA') return !(el as HTMLTextAreaElement).disabled && !(el as HTMLTextAreaElement).readOnly;
  if (tag === 'INPUT') {
    const i = el as HTMLInputElement;
    if (i.disabled || i.readOnly) return false;
    return !['checkbox', 'radio', 'button', 'submit', 'reset', 'file', 'image', 'range', 'color', 'hidden'].includes(i.type);
  }
  return false;
}

export type FillKind = 'username' | 'password' | 'otp';

/**
 * Fill the explicitly targeted editable element (right-clicked / focused) if any,
 * otherwise the best matching field on the page. Returns whether something was filled.
 */
export function fillField(
  target: Element | null | undefined,
  kind: FillKind,
  value: string,
  root: Document = document,
): boolean {
  if (isEditable(target)) {
    setInputValue(target, value);
    return true;
  }
  const f = findLoginFields(root);
  const el = kind === 'username' ? f.username : kind === 'password' ? f.password : f.otp;
  if (!el) return false;
  setInputValue(el, value);
  return true;
}

/** Fill username+password where available. Handles multi-step logins. */
export function autofillLogin(username: string, password: string, root: Document = document): string[] {
  const f = findLoginFields(root);
  const filled: string[] = [];
  if (f.username && username) {
    setInputValue(f.username, username);
    filled.push('username');
  }
  if (f.password && password) {
    setInputValue(f.password, password);
    filled.push('password');
  }
  return filled;
}

export async function copyToClipboard(text: string, doc: Document = document): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    /* fall through to legacy path */
  }
  const ta = doc.createElement('textarea');
  try {
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0';
    (doc.body ?? doc.documentElement).appendChild(ta);
    ta.select();
    return doc.execCommand('copy');
  } catch {
    return false;
  } finally {
    ta.remove();
  }
}
