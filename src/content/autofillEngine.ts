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

const TEXT_TYPES = new Set(['text', 'email', 'tel', 'search', 'number', '']);
const USERNAME_FALLBACK_TYPES = new Set(['text', 'email', 'tel', '']);
const SKIP_TEXT_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
const NON_COUNTED_INPUT_TYPES = new Set([
  'hidden',
  'checkbox',
  'radio',
  'button',
  'submit',
  'reset',
  'file',
  'image',
]);
const LABEL_LIKE_TAGS = new Set([
  'LABEL',
  'SPAN',
  'P',
  'DIV',
  'H1',
  'H2',
  'H3',
  'H4',
  'H5',
  'H6',
  'DT',
  'TH',
  'TD',
  'LEGEND',
  'STRONG',
  'B',
]);
const NEARBY_LABEL_STOP_TAGS = new Set([
  'BODY',
  'HTML',
  'FORM',
  'FIELDSET',
  'MAIN',
  'SECTION',
  'ARTICLE',
  'DIALOG',
  'NAV',
  'HEADER',
  'FOOTER',
  'TABLE',
  'TBODY',
  'TR',
]);

const URL_VALUE_RE =
  /^(https?|wss?|ftp|ssh|sftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/\S+/i;
const EXPLICIT_PASSWORD_AC_RE = /\b(current-password|new-password)\b/;
const EXPLICIT_PASSWORD_META_RE =
  /(passw|passphrase|passcode|master pass|\bpwd\b|mật khẩu|mat khau|contraseña|mot de passe|passwort|密码|パスワード|비밀번호)/;
const NON_LOGIN_PASSWORD_PREFIX_RE =
  /\b(smtp|imap|pop3|proxy|database|db|redis|mysql|postgres|postgresql|mongo|mongodb|ftp|sftp|ssh|s3|aws|cloud|webhook|bot|api|oauth|client|app|consumer|signing|encryption|decryption|keystore|certificate|cert|pfx|p12|gpg|pgp|wallet|seed|openai|anthropic|gemini|claude|deepseek|openrouter|groq|mistral|cohere|huggingface|stripe|twilio|sendgrid|mailgun|cloudflare|telegram|discord|slack|github|gitlab|jira|notion|airtable|supabase|firebase|algolia|sentry|datadog)\b.{0,20}\b(passw\w*|pwd|passphrase|secret|key|keys|token|tokens)\b/;
const NON_LOGIN_SECRET_META_RE =
  /\b(api key|apikey|access key|secret key|private key|public key|signing key|encryption key|license key|product key|activation key|ssh key|master key|client secret|app secret|consumer secret|webhook secret|signing secret|shared secret|oauth secret|api secret|access token|api token|auth token|bearer token|bot token|refresh token|session token|personal access token|webhook token|secret token|token|tokens|secret|secrets|key|keys|cvv2?|cvc|csc|card code|security code|card number|ssn|social security|tax id|iban|routing number|seed phrase|mnemonic|recovery phrase|recovery key|backup code|recovery code|api credentials?)\b/;
const API_KEY_PLACEHOLDER_RE =
  /(^|[\s("'`])(sk-[a-z0-9._-]*|pk_(?:live|test)|rk_(?:live|test)|ghp_|gho_|ghu_|ghs_|glpat-|xox[baprs]-|aiza|akia|hf_|gsk_|r8_|tvly-|pplx-|bearer\s)/i;
const NON_USERNAME_META_RE =
  /\b(url|uri|endpoint|base url|api url|server url|webhook|callback|redirect|host|hostname|domain|origin|server|port|path|prefix|proxy|gateway|provider|model|model name|model id|deployment|region|bucket|namespace|cluster|project|project id|workspace|organization|org id|tenant|client id|app id|application id|access key|api key|secret|token|key name|token name|label|title|description|note|notes|comment|prompt|system prompt|persona|avatar|icon|color|theme|language|locale|timezone|captcha|coupon|promo|voucher|referral|invite|code|otp|totp|cvv|cvc|card|iban|routing|ssn|address|city|zip|postal|country|state|amount|price|quantity|limit|timeout|max tokens|temperature)\b/;
const API_CONFIG_COMPANION_RE =
  /\b(base url|api url|server url|endpoint|webhook|callback|model|model name|model id|provider|client id|access key|api key|api host|gateway|bucket|region|smtp|imap|proxy|database|postgres|mysql|mongo|redis|mcp|deployment)\b/;
const NON_LOGIN_FORM_CONTEXT_RE =
  /\b(api key|api keys|api settings|api config|api configuration|api provider|ai provider|custom provider|model provider|llm provider|provider settings|endpoint|webhook|webhooks|integration|integrations|service account|smtp|proxy|database|storage|payment|billing|credit card|checkout|wallet|license|encryption|ssh key|access token|bot token|mcp server|developer settings)\b/;
const LOGIN_FORM_CONTEXT_RE =
  /\b(log in|sign in|login|signin|sign up|signup|register|create account|change password|update password|reset password|master password|unlock|authenticate)\b/;
const STRICT_NON_LOGIN_HEADING_RE =
  /\b(new item|add item|edit item|create item|new login|add login|edit login|save login|new send|add send|edit send|create send|new secret|add secret|edit secret|create secret|new credential|add credential|edit credential|create credential|new card|add card|edit card|new identity|add identity|edit identity|new ssh key|add ssh key|edit ssh key|add password|new password entry|edit password entry|vault item|api key|api keys|api settings|api config|api configuration|api provider|ai provider|custom provider|model provider|llm provider|provider settings|add provider|edit provider|smtp settings|smtp config|smtp server|add smtp|proxy settings|proxy config|add proxy|edit proxy|database settings|database connection|database config|add database|webhook settings|add webhook|edit webhook|mcp server|service account|oauth app|add integration|edit integration|credit card)\b/;
const AUTH_ACTION_HEADING_RE =
  /\b(log in|sign in|signin|sign up|signup|register|create account|change password|update password|reset password|master password|unlock|authenticate)\b/;
const NON_LOGIN_PATH_RE =
  /\/(api[-_]?keys?|integrations?|providers?|webhooks?|billing|checkout|payment|tokens?|secrets?|mcp|connectors?)\b/i;
const BW_VAULT_COMPONENT_SEL =
  'app-vault-add-edit, vault-add-edit, app-cipher-form, cipher-form, vault-cipher-form, app-send-add-edit, send-add-edit, bit-vault-add-edit';
const BW_ITEM_CONTROL_SEL =
  '[formcontrolname="folderId"], [formcontrolname="uris"], [formcontrolname="loginUri"], [formcontrolname="totp"], [id^="loginUri"], [id="loginTotp"], [name="loginTotp"]';
const VAULT_HASH_ROUTE_RE = /#\/(?:vault|sends|organizations\/[^/?#]+\/vault)(?:[/?#]|$)/i;
const VAULT_PATH_ROUTE_RE = /(?:^|#|\/)(?:vault|sends|organizations\/[^/?#]+\/vault)(?:[/?#]|$)/i;
const VAULT_AUTH_ROUTE_RE =
  /(?:^|#|\/)(?:login|sign[-_]?in|sign[-_]?up|register|lock|unlock|2fa|two[-_]?factor|change[-_]?password|set[-_]?password|reset[-_]?password)(?:[/?#]|$)/i;
const VAULT_MANAGER_TITLE_RE = /\b(bitwarden|vaultwarden|passbolt|keeweb|1password|proton pass)\b/i;
const VAULT_ITEM_FIELD_RE = /\b(uri|uris|login uri|website uri|website url|authenticator key|totp)\b/;
const VAULT_CONTAINER_SELECT_RE = /\b(folder|collection|vault|category|ownership)\b/;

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

function normalizeMetaText(raw: string): string {
  return raw
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/([0-9])([A-Z][a-z])/g, '$1 $2')
    .replace(/[_./-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function explicitLabelText(input: HTMLInputElement): string {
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

function isCountedInput(el: HTMLInputElement): boolean {
  return !NON_COUNTED_INPUT_TYPES.has((el.type ?? '').toLowerCase());
}

function isLabelLikeElement(el: Element): boolean {
  if (!LABEL_LIKE_TAGS.has(el.tagName)) return false;
  if (el.querySelector('input, select, textarea')) return false;
  const t = el.textContent?.trim() ?? '';
  return t.length >= 1 && t.length <= 80;
}

function nearbyLabelText(input: HTMLInputElement): string {
  const seen = new Set<string>();
  const parts: string[] = [];
  const addText = (raw: string | null | undefined) => {
    const t = raw?.trim() ?? '';
    if (!t || t.length > 80) return;
    const key = t.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    parts.push(t);
  };

  let cur: Element = input;
  for (let depth = 0; depth < 3; depth++) {
    const prev = cur.previousElementSibling;
    if (prev && isLabelLikeElement(prev)) addText(prev.textContent);
    const parent = cur.parentElement;
    if (!parent || NEARBY_LABEL_STOP_TAGS.has(parent.tagName)) break;
    const counted = Array.from(parent.querySelectorAll('input')).filter(isCountedInput);
    if (counted.length > 1) break;
    const labels = parent.querySelectorAll('label');
    for (const lbl of labels) {
      if (isLabelLikeElement(lbl)) addText(lbl.textContent);
    }
    cur = parent;
  }

  const td = input.closest('td');
  if (td) {
    const tdInputs = Array.from(td.querySelectorAll('input')).filter(isCountedInput);
    if (tdInputs.length <= 1) {
      const prev = td.previousElementSibling;
      if (prev && (prev.tagName === 'TH' || prev.tagName === 'TD') && isLabelLikeElement(prev)) {
        addText(prev.textContent);
      }
    }
  }

  return parts.join(' ');
}

function semanticMeta(input: HTMLInputElement): string {
  return normalizeMetaText(
    [
      input.name,
      input.id,
      input.placeholder,
      input.getAttribute('autocomplete') ?? '',
      input.getAttribute('title') ?? '',
      input.getAttribute('data-testid') ?? '',
      input.getAttribute('data-name') ?? '',
      input.getAttribute('data-field') ?? '',
      explicitLabelText(input),
      nearbyLabelText(input),
    ].join(' '),
  );
}

function haystack(input: HTMLInputElement): string {
  return `${semanticMeta(input)} ${normalizeMetaText(input.className)}`.trim();
}

function isUrlLikeValue(value: string): boolean {
  return URL_VALUE_RE.test(value.trim());
}

export function isNonLoginSecretField(input: HTMLInputElement): boolean {
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (EXPLICIT_PASSWORD_AC_RE.test(ac)) return false;
  if (/\b(one-time-code|cc-[a-z-]+)\b/.test(ac)) return true;
  if (API_KEY_PLACEHOLDER_RE.test(input.placeholder ?? '')) return true;
  const meta = semanticMeta(input);
  if (NON_LOGIN_PASSWORD_PREFIX_RE.test(meta)) return true;
  if (EXPLICIT_PASSWORD_META_RE.test(meta)) return false;
  return NON_LOGIN_SECRET_META_RE.test(meta);
}

export function isNonUsernameField(input: HTMLInputElement): boolean {
  if (input.type === 'url') return true;
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('username') || ac === 'email') return false;
  if (/\b(url|one-time-code|cc-[a-z-]+|postal-code|street-address|address-line\d|organization|country)\b/.test(ac)) {
    return true;
  }
  if (isNonLoginSecretField(input)) return true;
  if (/\bhttps?:\/\//i.test(input.placeholder ?? '')) return true;
  const meta = semanticMeta(input);
  if (!NON_USERNAME_META_RE.test(meta)) return false;
  return !(
    /\b(username|user name|email|e mail|login|signin|sign in)\b/.test(meta) &&
    !/\b(url|uri|endpoint|webhook|host|hostname|server|smtp|imap|proxy|database|db|redis|mysql|postgres|mongo|s3|aws|api)\b/.test(meta)
  );
}

export function isSearchField(input: HTMLInputElement): boolean {
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('username') || ac === 'email') return false;
  if (input.type === 'search') return true;
  return /\b(search|query|filter)\b/.test(haystack(input));
}

export function isOtpField(input: HTMLInputElement): boolean {
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('one-time-code')) return true;
  if (input.type === 'password') {
    const meta = semanticMeta(input);
    return (
      !EXPLICIT_PASSWORD_META_RE.test(meta) &&
      /(otp|totp|2fa|mfa|verification code|one time|authenticator|auth code|sms code)/.test(meta)
    );
  }
  const h = haystack(input);
  if (/(otp|totp|2fa|mfa|verification|security.?code|one.?time|authenticator|auth.?code)/.test(h)) return true;
  const ml = input.maxLength;
  if (ml >= 4 && ml <= 8 && (input.inputMode === 'numeric' || input.pattern?.includes('\\d') || /code/.test(h))) return true;
  return false;
}

export function isPasswordField(input: HTMLInputElement): boolean {
  if (isOtpField(input) || isNonLoginSecretField(input)) return false;
  if (input.type === 'password') return true;
  if (!TEXT_TYPES.has(input.type)) return false;
  if (isSearchField(input)) return false;
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('current-password') || ac.includes('new-password')) return true;
  const h = haystack(input);
  return /(passw|passcode|master.?pass|pwd)/.test(h) && !/(hint|forgot|passkey|username|email)/.test(h);
}

export function isUsernameField(input: HTMLInputElement): boolean {
  if (!TEXT_TYPES.has(input.type)) return false;
  if (isOtpField(input) || isPasswordField(input) || isSearchField(input)) return false;
  if (isNonUsernameField(input)) return false;
  const ac = (input.getAttribute('autocomplete') ?? '').toLowerCase();
  if (ac.includes('username') || ac === 'email') return true;
  if (input.type === 'email') return true;
  const h = haystack(input);
  return /(user|login|email|e-mail|account|identifier|phone|mobile|signin|sign-in)/.test(h);
}

export function hasVisibleMaskedInput(scope: Document | ShadowRoot | Element = document): boolean {
  const all: HTMLInputElement[] = [];
  collectInputs(scope, all);
  return all.some((i) => !i.disabled && i.type === 'password' && isVisible(i));
}

export function findLoginFields(root: Document | ShadowRoot | Element = document): LoginFields {
  const all: HTMLInputElement[] = [];
  collectInputs(root, all);
  const visible = all.filter((i) => !i.disabled && !i.readOnly && i.type !== 'hidden' && isVisible(i));

  const password =
    visible.find((i) => i.type === 'password' && isPasswordField(i)) ??
    visible.find((i) => isPasswordField(i)) ??
    null;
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
        if (
          scoped.includes(el) &&
          USERNAME_FALLBACK_TYPES.has(el.type) &&
          !isNonUsernameField(el) &&
          !isUrlLikeValue(el.value)
        ) {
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
      const textOnly = candidates.filter(
        (i) => USERNAME_FALLBACK_TYPES.has(i.type) && !isNonUsernameField(i) && !isUrlLikeValue(i.value),
      );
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
function selectMeta(sel: HTMLSelectElement): string {
  const parts: string[] = [sel.name, sel.id, sel.getAttribute('aria-label') ?? ''];
  if (sel.labels) sel.labels.forEach((l) => parts.push(l.textContent ?? ''));
  const lb = sel.getAttribute('aria-labelledby');
  if (lb) {
    for (const id of lb.split(/\s+/)) {
      const t = sel.ownerDocument.getElementById(id)?.textContent;
      if (t) parts.push(t);
    }
  }
  return normalizeMetaText(parts.join(' '));
}

function containerHeadingText(container: Element): string {
  return normalizeMetaText(
    Array.from(container.querySelectorAll('h1, h2, h3, h4, legend, [role="heading"]'))
      .map((el) => el.textContent?.trim() ?? '')
      .filter((t) => t.length > 0 && t.length <= 120)
      .join(' '),
  );
}

function isVaultItemEditorContext(
  scope: Document | ShadowRoot | Element,
  pwInput: HTMLInputElement,
  allInputs: HTMLInputElement[],
  hasExplicitPwAc: boolean,
): boolean {
  if (pwInput.closest(BW_VAULT_COMPONENT_SEL)) return true;

  const doc = scope instanceof Document ? scope : scope.ownerDocument;
  const loc = doc?.defaultView?.location;
  const route = `${loc?.pathname ?? ''} ${loc?.hash ?? ''}`;
  if (route.trim() && !VAULT_AUTH_ROUTE_RE.test(route)) {
    if (VAULT_HASH_ROUTE_RE.test(route)) return true;
    if (
      VAULT_PATH_ROUTE_RE.test(route) &&
      (VAULT_MANAGER_TITLE_RE.test(doc?.title ?? '') || Boolean(doc?.querySelector('app-root, bit-dialog')))
    ) {
      return true;
    }
  }

  const container =
    pwInput.closest('form, [role="dialog"], dialog') ??
    (scope instanceof Element ? scope : null);
  if (!container) return false;

  if (container.querySelector(BW_ITEM_CONTROL_SEL)) return true;

  const containerInputs = allInputs.filter((i) => container.contains(i));
  const hasVaultItemField = containerInputs.some((i) => VAULT_ITEM_FIELD_RE.test(semanticMeta(i)));
  if (hasVaultItemField) {
    if (container.querySelector('textarea')) return true;
    const selects = container.querySelectorAll('select');
    for (const sel of selects) {
      if (VAULT_CONTAINER_SELECT_RE.test(selectMeta(sel))) return true;
    }
  }

  if (!hasExplicitPwAc) {
    const headingText = containerHeadingText(container);
    if (
      headingText &&
      STRICT_NON_LOGIN_HEADING_RE.test(headingText) &&
      !AUTH_ACTION_HEADING_RE.test(headingText)
    ) {
      return true;
    }
  }

  return false;
}

export function extractSubmittedCredentials(
  scope: Document | ShadowRoot | Element = document,
): { username: string; password: string } | null {
  const all: HTMLInputElement[] = [];
  collectInputs(scope, all);
  const visible = all.filter((i) => !i.disabled && i.type !== 'hidden' && isVisible(i));
  const rawMasked = visible.filter((i) => i.type === 'password');
  const pwInputs = visible.filter((i) => isPasswordField(i));

  if (rawMasked.length > 0 && pwInputs.length === 0) return null;

  let password = '';
  let primaryPwInput: HTMLInputElement | null = null;
  if (pwInputs.length === 1) {
    primaryPwInput = pwInputs[0];
    password = primaryPwInput.value;
  } else if (pwInputs.length === 2) {
    if (!pwInputs[0].value || pwInputs[0].value !== pwInputs[1].value) return null;
    primaryPwInput = pwInputs[0];
    password = primaryPwInput.value;
  } else if (pwInputs.length >= 3) {
    if (!pwInputs[1].value || pwInputs[1].value !== pwInputs[2].value) return null;
    primaryPwInput = pwInputs[1];
    password = primaryPwInput.value;
  }

  const fields = findLoginFields(scope);
  let username = fields.username?.value.trim() ?? '';
  let usedHiddenUsername = false;
  if (!username && password) {
    // Check readonly / hidden / sr-only username inputs in the same form/scope (e.g. Step 2 pages)
    const fallback = all.find(
      (i) =>
        i.type !== 'password' &&
        !isPasswordField(i) &&
        !isOtpField(i) &&
        !isNonUsernameField(i) &&
        i.value.trim().length > 0 &&
        !isUrlLikeValue(i.value) &&
        (i.type === 'email' ||
          /(user|login|email|e-mail|account|identifier|phone|mobile)/.test(haystack(i))),
    );
    if (fallback) {
      username = fallback.value.trim();
      usedHiddenUsername = true;
    }
  }
  if (isUrlLikeValue(username)) username = '';

  if (password && primaryPwInput) {
    const pwAc = (primaryPwInput.getAttribute('autocomplete') ?? '').toLowerCase();
    const hasExplicitPwAc = EXPLICIT_PASSWORD_AC_RE.test(pwAc);
    if (isVaultItemEditorContext(scope, primaryPwInput, all, hasExplicitPwAc)) return null;
  }

  if (password && pwInputs.length === 1) {
    const pwInput = pwInputs[0];
    const pwAc = (pwInput.getAttribute('autocomplete') ?? '').toLowerCase();
    const pwMeta = semanticMeta(pwInput);
    const hasExplicitPwAc = EXPLICIT_PASSWORD_AC_RE.test(pwAc);
    const hasExplicitPwMeta =
      EXPLICIT_PASSWORD_META_RE.test(pwMeta) && !NON_LOGIN_PASSWORD_PREFIX_RE.test(pwMeta);
    const hasExplicitUser = Boolean(
      (fields.username && isUsernameField(fields.username) && !isUrlLikeValue(fields.username.value)) ||
        usedHiddenUsername,
    );

    const otherInputs = visible.filter(
      (i) => i !== pwInput && (pwInput.form ? i.form === pwInput.form : true),
    );
    // Guard 1: companion URL or API-config input without an explicit username/password signal
    const hasApiConfigCompanion = otherInputs.some(
      (i) =>
        i.type === 'url' ||
        isUrlLikeValue(i.value) ||
        /\bhttps?:\/\//i.test(i.placeholder ?? '') ||
        API_CONFIG_COMPANION_RE.test(semanticMeta(i)),
    );
    if (hasApiConfigCompanion && !hasExplicitUser && !hasExplicitPwAc) return null;

    // Guard 2: non-login form/dialog heading without login heading or explicit username/password signal
    const container =
      pwInput.closest('form, [role="dialog"], dialog') ??
      (scope instanceof Element ? scope : null);
    if (container && !hasExplicitUser && !hasExplicitPwAc) {
      const headingText = containerHeadingText(container);
      if (
        headingText &&
        NON_LOGIN_FORM_CONTEXT_RE.test(headingText) &&
        !LOGIN_FORM_CONTEXT_RE.test(headingText)
      ) {
        return null;
      }
    }

    // Guard 3: API/config-only URL path or hash route without explicit login signals
    const doc = scope instanceof Document ? scope : scope.ownerDocument;
    const loc = doc?.defaultView?.location;
    const route = `${loc?.pathname ?? ''} ${loc?.hash ?? ''}`;
    if (
      route.trim() &&
      NON_LOGIN_PATH_RE.test(route) &&
      !hasExplicitUser &&
      !hasExplicitPwAc &&
      !hasExplicitPwMeta
    ) {
      return null;
    }
  }

  if (!password) {
    if (!username || isUrlLikeValue(username)) return null;
  }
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
