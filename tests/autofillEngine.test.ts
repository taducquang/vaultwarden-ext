// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
import {
  autofillLogin,
  copyToClipboard,
  extractSubmittedCredentials,
  fillField,
  fillGeneratedPassword,
  findLoginFields,
  inspectLoginContext,
  setInputValue,
} from '../src/content/autofillEngine';

const html = (s: string) => {
  document.body.innerHTML = s;
};
const $ = <T extends HTMLElement>(sel: string) => document.querySelector(sel) as T;

/** Records every node ever added to the document – the zero-overlay guarantee. */
function watchMutations() {
  const added: Node[] = [];
  const mo = new MutationObserver((recs) => recs.forEach((r) => r.addedNodes.forEach((n) => added.push(n))));
  mo.observe(document, { childList: true, subtree: true });
  return { added, stop: () => mo.disconnect(), takeRecords: () => mo.takeRecords().forEach((r) => r.addedNodes.forEach((n) => added.push(n))) };
}

describe('field detection', () => {
  it('finds username + password in a classic form', () => {
    html('<form><input id="u" name="username"><input id="p" type="password"><button>Go</button></form>');
    const f = findLoginFields();
    expect(f.username?.id).toBe('u');
    expect(f.password?.id).toBe('p');
    expect(f.otp).toBeNull();
  });

  it('uses the text field before the password even without telling names', () => {
    html('<form><input id="x" name="field1"><input id="p" type="password"></form>');
    expect(findLoginFields().username?.id).toBe('x');
  });

  it('google-style step 1: email only (no password yet)', () => {
    html('<div><label for="e">Email or phone</label><input id="e" type="email" name="identifier" autocomplete="username"></div>');
    const f = findLoginFields();
    expect(f.username?.id).toBe('e');
    expect(f.password).toBeNull();
  });

  it('google-style step 2: password only', () => {
    html('<input type="email" name="identifier" style="display:none"><input id="p" type="password" name="Passwd">');
    const f = findLoginFields();
    expect(f.password?.id).toBe('p');
    expect(f.username).toBeNull(); // hidden identifier is ignored
  });

  it('ignores hidden, disabled and read-only inputs', () => {
    html('<input type="hidden" name="user"><input disabled name="login"><input readonly name="email"><input id="p" type="password">');
    expect(findLoginFields().username).toBeNull();
  });

  it('detects OTP fields', () => {
    html('<input id="o" autocomplete="one-time-code" inputmode="numeric" maxlength="6">');
    expect(findLoginFields().otp?.id).toBe('o');
    html('<label>Authenticator code <input id="o2" name="totp"></label>');
    expect(findLoginFields().otp?.id).toBe('o2');
    html('<input id="o3" name="verification_code">');
    expect(findLoginFields().otp?.id).toBe('o3');
  });

  it('looks inside open shadow roots', () => {
    html('<div id="host"></div>');
    const root = $('#host').attachShadow({ mode: 'open' });
    root.innerHTML = '<input id="u" type="email"><input id="p" type="password">';
    const f = findLoginFields();
    expect(f.username?.id).toBe('u');
    expect(f.password?.id).toBe('p');
  });

  it('ignores sr-only / opacity:0 / hidden-ancestor username inputs on Step 2', () => {
    html(`
      <form>
        <input id="sr" type="email" autocomplete="username" style="width:1px;height:1px;overflow:hidden;clip:rect(0px, 0px, 0px, 0px)">
        <div style="display:none"><input id="anc" type="email" name="email"></div>
        <div style="opacity:0"><input id="op" type="text" name="username"></div>
        <input id="p" type="password" id="login_input_master-password">
      </form>
    `);
    const f = findLoginFields();
    expect(f.username).toBeNull();
    expect(f.password?.id).toBe('p');
  });

  it('still treats a revealed password input (type=text) as password, never username', () => {
    html('<form><input id="login_input_master-password" type="text" autocomplete="current-password"></form>');
    const f = findLoginFields();
    expect(f.username).toBeNull();
    expect(f.password?.id).toBe('login_input_master-password');
    expect(autofillLogin('alice@example.com', 's3cret')).toEqual(['password']);
    expect($<HTMLInputElement>('#login_input_master-password').value).toBe('s3cret');
  });

  it('does not grab a navbar search box or another form input on a Step-2 password page', () => {
    html(`
      <form id="nav"><input id="q" type="search" placeholder="Search"></form>
      <form id="login"><input id="p" type="password" name="masterPassword"></form>
      <form id="newsletter"><input id="sub" type="email" name="email"></form>
    `);
    const f = findLoginFields();
    expect(f.username).toBeNull();
    expect(f.password?.id).toBe('p');
    expect(autofillLogin('alice@example.com', 's3cret')).toEqual(['password']);
    expect($<HTMLInputElement>('#q').value).toBe('');
    expect($<HTMLInputElement>('#sub').value).toBe('');
    expect($<HTMLInputElement>('#p').value).toBe('s3cret');
  });
});

describe('inspectLoginContext (read-only Step 2 username matching)', () => {
  it('detects the displayed email on Vaultwarden-style Step 2 pages without mutating DOM', () => {
    html(`
      <form>
        <p><span>Logging in as</span><span>bob@example.com</span> on vw.xn--yia.net</p>
        <input id="p" type="password" autocomplete="current-password">
      </form>
      <script>var decoy = "alice@example.com";</script>
    `);
    const w = watchMutations();
    const ctx = inspectLoginContext(['alice@example.com', 'bob@example.com', 'carol@example.com']);
    w.takeRecords();
    w.stop();
    expect(w.added).toEqual([]);
    expect(ctx).toEqual({
      hasUsername: false,
      hasPassword: true,
      hasOtp: false,
      matchedUsername: 'bob@example.com',
    });
  });

  it('detects username from a hidden or sr-only input on Step 2', () => {
    html(`
      <form>
        <input type="hidden" name="username" value="carol@example.com">
        <input id="p" type="password">
      </form>
    `);
    const ctx = inspectLoginContext(['alice@example.com', 'carol@example.com']);
    expect(ctx.hasUsername).toBe(false);
    expect(ctx.hasPassword).toBe(true);
    expect(ctx.matchedUsername).toBe('carol@example.com');
  });

  it('detects typed username in a combined form', () => {
    html('<form><input id="u" type="email" value="bob@example.com"><input id="p" type="password"></form>');
    const ctx = inspectLoginContext(['alice@example.com', 'bob@example.com']);
    expect(ctx).toEqual({
      hasUsername: true,
      hasPassword: true,
      hasOtp: false,
      matchedUsername: 'bob@example.com',
    });
  });

  it('avoids substring false positives and ignores unrelated prose for non-email usernames', () => {
    html(`
      <form>
        <p>Logging in as mybob@example.com. Contact admin for help.</p>
        <input id="p" type="password">
      </form>
    `);
    const ctx = inspectLoginContext(['bob@example.com', 'admin']);
    expect(ctx.matchedUsername).toBeNull();
  });

  it('matches exact leaf-element text for non-email usernames on Step 2', () => {
    html(`
      <form>
        <div>Signing in as <strong>myhandle</strong></div>
        <input id="p" type="password">
      </form>
    `);
    const ctx = inspectLoginContext(['otheruser', 'myhandle']);
    expect(ctx.matchedUsername).toBe('myhandle');
  });

  it('returns null when multiple distinct candidate usernames appear on the page', () => {
    html(`
      <form>
        <p>Switch between alice@example.com and bob@example.com</p>
        <input id="p" type="password">
      </form>
    `);
    const ctx = inspectLoginContext(['alice@example.com', 'bob@example.com']);
    expect(ctx.matchedUsername).toBeNull();
  });
});

describe('extractSubmittedCredentials (passive login capture)', () => {
  it('captures email + password from a standard login form', () => {
    html('<form id="f"><input type="email" name="email" value="me@proxyisp.net"><input type="password" name="password" value="s3cret!"></form>');
    expect(extractSubmittedCredentials($('#f'))).toEqual({ username: 'me@proxyisp.net', password: 's3cret!' });
  });

  it('handles signup forms (2 matching passwords) and ignores mismatched confirmations', () => {
    html('<form id="f"><input type="email" value="new@x.io"><input type="password" value="pw1"><input type="password" value="pw1"></form>');
    expect(extractSubmittedCredentials($('#f'))).toEqual({ username: 'new@x.io', password: 'pw1' });

    html('<form id="f"><input type="email" value="new@x.io"><input type="password" value="pw1"><input type="password" value="pw2"></form>');
    expect(extractSubmittedCredentials($('#f'))).toBeNull();
  });

  it('picks the explicit email/username field on signup forms that have name/company/captcha inputs before password', () => {
    html(`
      <form id="reg">
        <input type="email" name="email" value="signup@example.com">
        <input type="text" name="fullName" value="Jane Doe">
        <input type="text" name="invite_code" value="INV-999">
        <input type="password" name="password" value="Str0ng!Pass">
        <input type="password" name="confirmPassword" value="Str0ng!Pass">
      </form>
    `);
    expect(extractSubmittedCredentials($('#reg'))).toEqual({
      username: 'signup@example.com',
      password: 'Str0ng!Pass',
    });
  });

  it('captures Step 1 username-only submissions and Step 2 hidden-username + password submissions', () => {
    html('<form id="s1"><input type="email" name="identifier" value="step1@x.io"></form>');
    expect(extractSubmittedCredentials($('#s1'))).toEqual({ username: 'step1@x.io', password: '' });

    html('<form id="s2"><input type="hidden" name="username" value="step1@x.io"><input type="password" value="my-pw"></form>');
    expect(extractSubmittedCredentials($('#s2'))).toEqual({ username: 'step1@x.io', password: 'my-pw' });
  });
});

describe('filling', () => {
  it('autofillLogin fills both fields of a combined form', () => {
    html('<form><input id="u" type="email"><input id="p" type="password"></form>');
    expect(autofillLogin('me@x.io', 's3cret')).toEqual(['username', 'password']);
    expect($<HTMLInputElement>('#u').value).toBe('me@x.io');
    expect($<HTMLInputElement>('#p').value).toBe('s3cret');
  });

  it('autofillLogin fills only the username on an email-only step', () => {
    html('<input id="e" type="email" autocomplete="username">');
    expect(autofillLogin('me@x.io', 's3cret')).toEqual(['username']);
    expect($<HTMLInputElement>('#e').value).toBe('me@x.io');
  });

  it('autofillLogin fills only the password on a password-only step', () => {
    html('<input id="p" type="password">');
    expect(autofillLogin('me@x.io', 's3cret')).toEqual(['password']);
  });

  it('returns nothing when there is no form', () => {
    html('<p>nothing here</p>');
    expect(autofillLogin('a', 'b')).toEqual([]);
  });

  it('fillField targets the right-clicked input, whatever it is', () => {
    html('<input id="u" type="email"><input id="weird" name="zzz"><input id="p" type="password">');
    expect(fillField($('#weird'), 'password', 'abc')).toBe(true);
    expect($<HTMLInputElement>('#weird').value).toBe('abc');
    expect($<HTMLInputElement>('#p').value).toBe('');
  });

  it('fillField falls back to the detected field when the target is not editable', () => {
    html('<div id="d"></div><input id="u" type="email"><input id="p" type="password">');
    expect(fillField($('#d'), 'password', 'abc')).toBe(true);
    expect($<HTMLInputElement>('#p').value).toBe('abc');
    expect(fillField(null, 'username', 'me')).toBe(true);
    expect($<HTMLInputElement>('#u').value).toBe('me');
    html('<p>none</p>');
    expect(fillField(null, 'otp', '123456')).toBe(false);
  });

  it('works with textareas and fires input + change events (framework friendly)', () => {
    html('<input id="u" type="email"><textarea id="t"></textarea>');
    const events: string[] = [];
    for (const type of ['focus', 'input', 'change', 'blur']) $('#u').addEventListener(type, () => events.push(type));
    setInputValue($<HTMLInputElement>('#u'), 'x@y.z');
    expect(events).toEqual(['focus', 'input', 'change', 'blur']);
    setInputValue($<HTMLTextAreaElement>('#t'), 'note');
    expect($<HTMLTextAreaElement>('#t').value).toBe('note');
  });

  it('bypasses framework value trackers by using the native setter', () => {
    html('<input id="u" type="text" name="user">');
    const input = $<HTMLInputElement>('#u');
    // Simulate React: instance-level value property shadows the prototype one
    let tracked = '';
    Object.defineProperty(input, 'value', { get: () => tracked, set: (v) => { /* swallowed */ void v; }, configurable: true });
    const seen: string[] = [];
    input.addEventListener('input', () => seen.push(Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.get!.call(input)));
    setInputValue(input, 'native');
    expect(seen).toEqual(['native']);
  });
});

describe('zero page overlay guarantee', () => {
  it('never adds a single node to the page while detecting and filling', () => {
    html('<form><input id="u" type="email"><input id="p" type="password"><input id="o" autocomplete="one-time-code"></form>');
    const before = document.body.querySelectorAll('*').length;
    const w = watchMutations();
    findLoginFields();
    autofillLogin('a@b.c', 'pw');
    fillField($('#o'), 'otp', '123456');
    fillField(null, 'username', 'z');
    w.takeRecords();
    w.stop();
    expect(w.added).toEqual([]);
    expect(document.body.querySelectorAll('*').length).toBe(before);
  });

  it('the content script only attaches a passive contextmenu listener', async () => {
    const stub = {
      runtime: { onMessage: { addListener: vi.fn() } },
    };
    (globalThis as unknown as { chrome: unknown }).chrome = stub;
    const spy = vi.spyOn(document, 'addEventListener');
    html('<input id="u">');
    const before = document.documentElement.outerHTML;
    const w = watchMutations();
    await import('../src/content/index');
    w.takeRecords();
    w.stop();
    expect(w.added).toEqual([]);
    expect(document.documentElement.outerHTML).toBe(before);
    expect(stub.runtime.onMessage.addListener).toHaveBeenCalledTimes(1);
    const ctx = spy.mock.calls.find((c) => c[0] === 'contextmenu');
    expect(ctx?.[2]).toMatchObject({ passive: true });
    // the injected listener answers with a fill only when it did something
    const listener = stub.runtime.onMessage.addListener.mock.calls[0][0] as (m: unknown, s: unknown, r: (x: unknown) => void) => boolean;
    const respond = vi.fn();
    listener({ type: 'AUTOFILL_LOGIN', username: 'u', password: 'p' }, {}, respond);
    expect(respond).toHaveBeenCalledWith({ ok: true, filled: ['username'] });
    const silent = vi.fn();
    html('<p>no fields</p>');
    listener({ type: 'AUTOFILL_LOGIN', username: 'u', password: 'p' }, {}, silent);
    expect(silent).not.toHaveBeenCalled();
  });
});

describe('clipboard', () => {
  it('uses navigator.clipboard when available', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    expect(await copyToClipboard('abc')).toBe(true);
    expect(writeText).toHaveBeenCalledWith('abc');
  });

  it('falls back to execCommand and removes its temporary textarea', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: vi.fn().mockRejectedValue(new Error('denied')) }, configurable: true });
    const exec = vi.fn().mockReturnValue(true);
    (document as unknown as { execCommand: unknown }).execCommand = exec;
    html('<p>page</p>');
    const before = document.body.innerHTML;
    expect(await copyToClipboard('abc')).toBe(true);
    expect(exec).toHaveBeenCalledWith('copy');
    expect(document.body.innerHTML).toBe(before);
  });

  it('cleans up even if the fallback throws', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: vi.fn().mockRejectedValue(new Error('denied')) }, configurable: true });
    (document as unknown as { execCommand: unknown }).execCommand = () => { throw new Error('nope'); };
    html('<p>page</p>');
    const before = document.body.innerHTML;
    expect(await copyToClipboard('abc')).toBe(false);
    expect(document.body.innerHTML).toBe(before);
  });
});

describe('fillGeneratedPassword', () => {
  it('fills both Password and Confirm Password with the exact same password in one press (even when focused on Password, Confirm, or another field)', () => {
    html(`
      <form>
        <input id="first" name="firstName" type="text" placeholder="John" />
        <input id="last" name="lastName" type="text" placeholder="Doe" />
        <input id="email" name="email" type="email" placeholder="email@dokploy.com" />
        <label for="pw">Password</label>
        <input id="pw" name="password" type="password" />
        <label for="cpw">Confirm Password</label>
        <input id="cpw" name="confirmPassword" type="password" />
      </form>
    `);

    // Pressed while focused on Password
    expect(fillGeneratedPassword($('#pw'), 'GenPass#111')).toBe(true);
    expect($<HTMLInputElement>('#pw').value).toBe('GenPass#111');
    expect($<HTMLInputElement>('#cpw').value).toBe('GenPass#111');
    expect($<HTMLInputElement>('#last').value).toBe('');

    // Pressed again while focused on Confirm Password -> updates BOTH to the same new password
    expect(fillGeneratedPassword($('#cpw'), 'GenPass#222')).toBe(true);
    expect($<HTMLInputElement>('#pw').value).toBe('GenPass#222');
    expect($<HTMLInputElement>('#cpw').value).toBe('GenPass#222');

    // Pressed via shortcut while focused on Last Name -> fills Password + Confirm, never overwrites Last Name
    expect(fillGeneratedPassword($('#last'), 'GenPass#333')).toBe(true);
    expect($<HTMLInputElement>('#last').value).toBe('');
    expect($<HTMLInputElement>('#pw').value).toBe('GenPass#333');
    expect($<HTMLInputElement>('#cpw').value).toBe('GenPass#333');
  });

  it('fills both fields even when passwords are unmasked as type="text"', () => {
    html(`
      <form>
        <label for="pw">Password</label>
        <input id="pw" name="password" type="text" />
        <label for="cpw">Confirm Password</label>
        <input id="cpw" name="confirmPassword" type="text" />
      </form>
    `);
    expect(fillGeneratedPassword($('#pw'), 'ShownPass!99')).toBe(true);
    expect($<HTMLInputElement>('#pw').value).toBe('ShownPass!99');
    expect($<HTMLInputElement>('#cpw').value).toBe('ShownPass!99');
  });

  it('fills New + Confirm on 3-field change-password forms without overwriting Current Password', () => {
    html(`
      <form>
        <input id="cur" autocomplete="current-password" type="password" value="OldPass!1" />
        <input id="npw" autocomplete="new-password" type="password" />
        <input id="ncpw" name="confirmNewPassword" type="password" />
      </form>
    `);
    expect(fillGeneratedPassword($('#npw'), 'FreshPass!2')).toBe(true);
    expect($<HTMLInputElement>('#cur').value).toBe('OldPass!1');
    expect($<HTMLInputElement>('#npw').value).toBe('FreshPass!2');
    expect($<HTMLInputElement>('#ncpw').value).toBe('FreshPass!2');
  });

  it('respects explicit right-click (preferContextTarget) on a non-password field', () => {
    html(`
      <form>
        <input id="custom" name="secretToken" type="text" />
        <input id="pw" name="password" type="password" />
      </form>
    `);
    expect(fillGeneratedPassword($('#custom'), 'TokenPass!7', { preferContextTarget: true })).toBe(true);
    expect($<HTMLInputElement>('#custom').value).toBe('TokenPass!7');
    expect($<HTMLInputElement>('#pw').value).toBe('');
  });
});
