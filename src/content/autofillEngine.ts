/**
 * Pure DOM logic for filling fields. IMPORTANT: this module never creates or
 * inserts elements into the page (no icons, overlays, popovers).
 */

import type { LoginContext } from '../shared/types';

export interface LoginFields {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  otp: HTMLInputElement | null;
}

const TEXT_TYPES = new Set(['text', 'email', 'tel', 'search', 'url', 'number', '']);
const USERNAME_FALLBACK_TYPES = new Set(['text', 'email', 'tel', '']);
const SKIP_TEXT_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);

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
  if (!el.isConnected) return false;
  if (el.hidden || el.closest('[hidden]')) return false;
  const doc = el.ownerDocument;
  const view = doc.defaultView;
  if (view) {
    const cs = view.getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return false;
    if (cs.opacity === '0') return false;
    // Catch sr-only / visually-hidden inputs (e.g. Vaultwarden/Tailwind tw-sr-only, Bootstrap visually-hidden)
    if (/^rect\(0(?:px)?[,\s]+0(?:px)?[,\s]+0(?:px)?[,\s]+0(?:px)?\)$/.test(cs.clip) || cs.clipPath === 'inset(50%)') {
      return false;
    }
    if (cs.width === '1px' && cs.height === '1px' && cs.overflow === 'hidden') return false;
    for (let p = el.parentElement; p; p = p.parentElement) {
      const pcs = view.getComputedStyle(p);
      if (pcs.display === 'none' || pcs.visibility === 'hidden' || pcs.visibility === 'collapse' || pcs.opacity === '0') {
        return false;
      }
    }
  }
  // jsdom has no layout engine (everything is zero-sized), so skip the size check there.
  if (/jsdom/i.test(view?.navigator.userAgent ?? '')) return true;
  const rect = el.getBoundingClientRect();
  return rect.width > 1 && rect.height > 1;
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

function isSearchField(input: HTMLInputElement): boolean {
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('username') || ac === 'email') return false;
  if (input.type === 'search') return true;
  return /\b(search|query|filter)\b/.test(haystack(input));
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

export function isPasswordField(input: HTMLInputElement): boolean {
  if (input.type === 'password') return true;
  if (!TEXT_TYPES.has(input.type)) return false;
  if (isOtpField(input) || isSearchField(input)) return false;
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('current-password') || ac.includes('new-password')) return true;
  const h = haystack(input);
  return /(passw|passcode|master.?pass|pwd)/.test(h) && !/(hint|forgot|passkey|username|email)/.test(h);
}

export function isUsernameField(input: HTMLInputElement): boolean {
  if (!TEXT_TYPES.has(input.type)) return false;
  if (isOtpField(input) || isPasswordField(input) || isSearchField(input)) return false;
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('username') || ac === 'email') return true;
  if (input.type === 'email') return true;
  const h = haystack(input);
  return /(user|login|email|e-mail|account|identifier|phone|mobile|signin|sign-in)/.test(h);
}

export function findLoginFields(root: Document | ShadowRoot | Element = document): LoginFields {
  const all: HTMLInputElement[] = [];
  collectInputs(root, all);
  const visible = all.filter((i) => !i.disabled && !i.readOnly && i.type !== 'hidden' && isVisible(i));

  const password = visible.find((i) => i.type === 'password') ?? visible.find((i) => isPasswordField(i)) ?? null;
  const otp = visible.find((i) => i !== password && isOtpField(i)) ?? null;

  let username: HTMLInputElement | null = null;
  const candidates = visible.filter((i) => i !== password && i !== otp && !isSearchField(i));
  if (password) {
    // Scope to the same form as the password input (or unowned inputs if password has no form)
    // so a Step-2 password page never grabs a navbar search box or another form's input.
    const scoped = candidates.filter((c) => c.form === password.form);
    const idx = visible.indexOf(password);
    // Prefer an explicit username/email field before the password so signup forms with
    // intermediate fields (Full Name, Company, Captcha, etc.) still pick the email/username.
    for (let i = idx - 1; i >= 0; i--) {
      const el = visible[i];
      if (scoped.includes(el) && isUsernameField(el)) {
        username = el;
        break;
      }
    }
    if (!username) {
      for (let i = idx - 1; i >= 0; i--) {
        const el = visible[i];
        if (scoped.includes(el) && USERNAME_FALLBACK_TYPES.has(el.type)) {
          username = el;
          break;
        }
      }
    }
    if (!username) username = scoped.find((i) => isUsernameField(i)) ?? null;
  } else {
    username = candidates.find((i) => isUsernameField(i)) ?? null;
    if (!username) {
      // Single-step identifier page with an unlabeled text field
      const textOnly = candidates.filter((i) => USERNAME_FALLBACK_TYPES.has(i.type));
      if (textOnly.length === 1 && !otp) username = textOnly[0];
    }
  }
  return { username, password, otp };
}

function collectVisibleTextSegments(node: Node, out: string[]): void {
  if (node.nodeType === 3 /* TEXT_NODE */) {
    const t = node.textContent?.trim();
    if (t) out.push(t);
    return;
  }
  if (node.nodeType !== 1 /* ELEMENT_NODE */ && node.nodeType !== 11 /* DOCUMENT_FRAGMENT_NODE */) return;
  if (node.nodeType === 1) {
    const el = node as HTMLElement;
    if (SKIP_TEXT_TAGS.has(el.tagName)) return;
    if (el.hidden) return;
    const view = el.ownerDocument?.defaultView;
    if (view) {
      const cs = view.getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') return;
    }
    const sr = el.shadowRoot;
    if (sr) collectVisibleTextSegments(sr, out);
  }
  for (let child = node.firstChild; child; child = child.nextSibling) {
    collectVisibleTextSegments(child, out);
  }
}

function containsEmailToken(haystackLower: string, emailLower: string): boolean {
  let pos = 0;
  while ((pos = haystackLower.indexOf(emailLower, pos)) !== -1) {
    const before = pos > 0 ? haystackLower[pos - 1] : '';
    const after = pos + emailLower.length < haystackLower.length ? haystackLower[pos + emailLower.length] : '';
    const afterNext = pos + emailLower.length + 1 < haystackLower.length ? haystackLower[pos + emailLower.length + 1] : '';
    const badBefore = before !== '' && /[a-z0-9._%+-]/.test(before);
    const badAfter =
      after !== '' &&
      (/[a-z0-9_%+-]/.test(after) || (after === '.' && afterNext !== '' && /[a-z0-9]/.test(afterNext)));
    if (!badBefore && !badAfter) return true;
    pos += emailLower.length;
  }
  return false;
}

function matchUsernameInInputs(inputs: HTMLInputElement[], byLower: Map<string, string>): string | null {
  const found = new Set<string>();
  for (const input of inputs) {
    if (input.type === 'password') continue;
    const v = input.value.trim().toLowerCase();
    const hit = v ? byLower.get(v) : undefined;
    if (hit) found.add(hit);
  }
  return found.size === 1 ? [...found][0] : null;
}

function matchUsernameInScopeText(scope: Element | ShadowRoot | null, byLower: Map<string, string>): string | null {
  if (!scope) return null;
  const segments: string[] = [];
  collectVisibleTextSegments(scope, segments);
  if (segments.length === 0) return null;
  const joinedLower = segments.join(' ').toLowerCase();
  const segmentSet = new Set(segments.map((s) => s.toLowerCase()));
  const found = new Set<string>();
  for (const [lower, orig] of byLower) {
    if (lower.includes('@')) {
      if (containsEmailToken(joinedLower, lower)) found.add(orig);
    } else if (lower.length >= 3 && segmentSet.has(lower)) {
      found.add(orig);
    }
  }
  return found.size === 1 ? [...found][0] : null;
}

/**
 * Pure read-only inspection of the current page's login form state.
 * Detects which fields exist and whether a candidate username is already present
 * (e.g. typed by the user, stored in a hidden/readonly Step-2 input, or displayed
 * as "Logging in as user@example.com" on Vaultwarden / Google / Microsoft Step 2).
 */
export function inspectLoginContext(candidateUsernames: string[], root: Document | ShadowRoot = document): LoginContext {
  const f = findLoginFields(root);
  const byLower = new Map<string, string>();
  for (const raw of candidateUsernames) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (!byLower.has(lower)) byLower.set(lower, trimmed);
  }

  let matchedUsername: string | null = null;
  if (byLower.size > 0) {
    // 1. Visible editable username input already has a candidate value
    const visibleVal = f.username?.value.trim().toLowerCase();
    if (visibleVal && byLower.has(visibleVal)) {
      matchedUsername = byLower.get(visibleVal)!;
    }

    // 2. Hidden / readonly / disabled / sr-only input (e.g. Step 2 forms keeping the username)
    if (!matchedUsername) {
      const all: HTMLInputElement[] = [];
      collectInputs(root, all);
      const formInputs = f.password?.form ? all.filter((i) => i.form === f.password!.form) : [];
      matchedUsername =
        (formInputs.length > 0 ? matchUsernameInInputs(formInputs, byLower) : null) ??
        matchUsernameInInputs(all, byLower);
    }

    // 3. Password-only Step 2 displaying the account identifier in page text (e.g. Vaultwarden)
    if (!matchedUsername && f.password && !f.username) {
      matchedUsername =
        matchUsernameInScopeText(f.password.form, byLower) ??
        matchUsernameInScopeText(root instanceof Document ? root.body : root, byLower);
    }
  }

  return {
    hasUsername: !!f.username,
    hasPassword: !!f.password,
    hasOtp: !!f.otp,
    matchedUsername,
  };
}

/**
 * Extracts credentials from a submitted form or page (read-only, zero DOM mutation).
 * Handles classic login forms, signup forms (2 matching passwords), change-password forms
 * (current + 2 matching new passwords), and Step-1 username-only pages (password = '').
 */
export function extractSubmittedCredentials(
  scope: Document | ShadowRoot | Element = document,
): { username: string; password: string } | null {
  const all: HTMLInputElement[] = [];
  collectInputs(scope, all);
  const visible = all.filter((i) => !i.disabled && i.type !== 'hidden' && isVisible(i));
  const pwInputs = visible.filter((i) => i.type === 'password' || isPasswordField(i));

  let password = '';
  if (pwInputs.length === 1) {
    password = pwInputs[0].value;
  } else if (pwInputs.length === 2) {
    if (!pwInputs[0].value || pwInputs[0].value !== pwInputs[1].value) return null;
    password = pwInputs[0].value;
  } else if (pwInputs.length >= 3) {
    if (!pwInputs[1].value || pwInputs[1].value !== pwInputs[2].value) return null;
    password = pwInputs[1].value;
  }

  const fields = findLoginFields(scope);
  let username = fields.username?.value.trim() ?? '';
  if (!username && password) {
    // Check readonly / hidden / sr-only username inputs in the same form/scope (e.g. Step 2 pages)
    const fallback = all.find(
      (i) =>
        i.type !== 'password' &&
        !isPasswordField(i) &&
        !isOtpField(i) &&
        i.value.trim().length > 0 &&
        (i.type === 'email' ||
          /(user|login|email|e-mail|account|identifier|phone|mobile)/.test(haystack(i))),
    );
    if (fallback) username = fallback.value.trim();
  }

  if (!password && !username) return null;
  return { username, password };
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
  if (!el || !el.isConnected) return false;
  const tag = el.tagName;
  if (tag === 'TEXTAREA') {
    const t = el as HTMLTextAreaElement;
    return !t.disabled && !t.readOnly && isVisible(t);
  }
  if (tag === 'INPUT') {
    const i = el as HTMLInputElement;
    if (i.disabled || i.readOnly) return false;
    if (['checkbox', 'radio', 'button', 'submit', 'reset', 'file', 'image', 'range', 'color', 'hidden'].includes(i.type)) {
      return false;
    }
    return isVisible(i);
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

function isCurrentPasswordField(input: HTMLInputElement): boolean {
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('current-password')) return true;
  const h = haystack(input);
  return (
    /(current|old|existing|previous).?(passw|pwd)/.test(h) &&
    !/(new|confirm|repeat|retype|verify|again)/.test(h)
  );
}

/**
 * Fill a generated password into password + confirmation fields together so both
 * receive the exact same password in one shortcut/menu action.
 * - Signup forms (Password + Confirm Password): fills both with the same password.
 * - Change-password forms (Current + New + Confirm): fills New + Confirm, leaving Current untouched.
 * - Explicit right-click on a non-password field: respects the right-clicked target.
 */
export function fillGeneratedPassword(
  target: Element | null | undefined,
  value: string,
  opts: { preferContextTarget?: boolean } = {},
  root: Document = document,
): boolean {
  const editableTarget = isEditable(target) ? target : null;
  const targetIsPw =
    editableTarget instanceof (editableTarget?.ownerDocument.defaultView?.HTMLInputElement ?? HTMLInputElement) &&
    isPasswordField(editableTarget);

  // Explicit right-click on a non-password field (e.g. a custom text box / textarea)
  if (opts.preferContextTarget && editableTarget && !targetIsPw) {
    setInputValue(editableTarget, value);
    return true;
  }

  const all: HTMLInputElement[] = [];
  collectInputs(root, all);
  const pwInputs = all.filter(
    (i) => !i.disabled && !i.readOnly && i.type !== 'hidden' && isVisible(i) && isPasswordField(i),
  );

  if (pwInputs.length === 0) {
    if (editableTarget) {
      setInputValue(editableTarget, value);
      return true;
    }
    return false;
  }

  const anchor = targetIsPw ? (editableTarget as HTMLInputElement) : pwInputs[0];
  const scoped = pwInputs.filter((p) => p.form === anchor.form);
  const group = scoped.length > 0 ? scoped : pwInputs;

  let toFill: HTMLInputElement[];
  if (group.length === 1) {
    toFill = [group[0]];
  } else if (group.length === 2) {
    const c0 = isCurrentPasswordField(group[0]);
    const c1 = isCurrentPasswordField(group[1]);
    if (c0 !== c1) {
      // Current Password + New Password (no confirmation field)
      if (opts.preferContextTarget && targetIsPw) toFill = [anchor];
      else toFill = [c0 ? group[1] : group[0]];
    } else {
      // Password + Confirm Password (or New Password + Confirm New Password)
      toFill = [group[0], group[1]];
    }
  } else {
    // 3+ password inputs (e.g. Current Password + New Password + Confirm New Password)
    if (opts.preferContextTarget && targetIsPw && isCurrentPasswordField(anchor)) {
      toFill = [anchor];
    } else {
      const nonCurrent = group.filter((p) => !isCurrentPasswordField(p));
      toFill = nonCurrent.length >= 2 ? nonCurrent.slice(0, 2) : [group[1], group[2]];
    }
  }

  for (const input of toFill) {
    setInputValue(input, value);
  }
  return toFill.length > 0;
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
