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

  it('ignores API key, Base URL, client secret, webhook secret, SMTP, CVV, and masked OTP fields', () => {
    // Unassociated React/Tailwind Base URL + API Key with wrapped password input
    html(`
      <form>
        <div><label>Base URL</label><input id="base" type="text" value="https://magpie.xn--yia.net"></div>
        <div><label>API Key</label><div><input id="key" type="password" value="sk-12345"></div></div>
      </form>
    `);
    expect(findLoginFields()).toEqual({ username: null, password: null, otp: null });

    // Placeholders only (no labels/names)
    html(`
      <form>
        <input placeholder="https://api.openai.com/v1" value="https://magpie.xn--yia.net">
        <input type="password" placeholder="sk-..." value="my-secret">
      </form>
    `);
    expect(findLoginFields()).toEqual({ username: null, password: null, otp: null });

    // Masked OTP and 2FA code
    html('<input id="otp1" type="password" autocomplete="one-time-code" value="123456">');
    expect(findLoginFields().password).toBeNull();
    expect(findLoginFields().otp?.id).toBe('otp1');

    html('<label>2FA Code</label><input id="otp2" type="password" value="654321">');
    expect(findLoginFields().password).toBeNull();
    expect(findLoginFields().otp?.id).toBe('otp2');

    // Vaultwarden Master Password must still be detected as password (not "master key")
    html('<form><label>Master Password</label><input id="mp" type="password"></form>');
    expect(findLoginFields().password?.id).toBe('mp');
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

  it('rejects app.mypersonas.net-style API key & Base URL configuration forms', () => {
    // Unassociated React/Tailwind labels
    html(`
      <form id="f1">
        <div><label>Base URL</label><input type="text" value="https://magpie.xn--yia.net"></div>
        <div><label>API Key</label><div><input type="password" value="sk-proj-secret"></div></div>
      </form>
    `);
    expect(extractSubmittedCredentials($('#f1'))).toBeNull();

    // Placeholders only
    html(`
      <form id="f2">
        <input placeholder="https://api.openai.com/v1" value="https://magpie.xn--yia.net">
        <input type="password" placeholder="sk-..." value="custom-key-123">
      </form>
    `);
    expect(extractSubmittedCredentials($('#f2'))).toBeNull();

    // Zero labels, names, or placeholders — URL value in companion input
    html(`
      <form id="f3">
        <input value="https://magpie.xn--yia.net">
        <input type="password" value="custom-api-key">
      </form>
    `);
    expect(extractSubmittedCredentials($('#f3'))).toBeNull();

    // Standalone API key field
    html('<form id="f4"><label>OpenAI API Key</label><input type="password" value="sk-proj-abc"></form>');
    expect(extractSubmittedCredentials($('#f4'))).toBeNull();

    // Non-login dialog/form heading with generic text + masked input
    html(`
      <form id="f5">
        <h2>Custom API Provider</h2>
        <input value="Magpie">
        <input type="password" value="mykey123">
      </form>
    `);
    expect(extractSubmittedCredentials($('#f5'))).toBeNull();

    // Table layout API key row
    html(`
      <form id="f6">
        <table><tr><th>API Key</th><td><input type="password" value="tbl-secret"></td></tr></table>
      </form>
    `);
    expect(extractSubmittedCredentials($('#f6'))).toBeNull();
  });

  it('rejects Client Secret, Webhook Signing Secret, SMTP, CVV, and masked OTP forms', () => {
    html(`
      <form id="oauth">
        <label>Client ID</label><input value="cid-123">
        <label>Client Secret</label><input type="password" value="csec-456">
      </form>
    `);
    expect(extractSubmittedCredentials($('#oauth'))).toBeNull();

    html(`
      <form id="wh">
        <label>Webhook URL</label><input type="url" value="https://hooks.example.com/in">
        <label>Signing Secret</label><input type="password" value="whsec_abc">
      </form>
    `);
    expect(extractSubmittedCredentials($('#wh'))).toBeNull();

    html(`
      <form id="smtp">
        <label>SMTP Host</label><input value="smtp.example.com">
        <label>SMTP Username</label><input value="mailer">
        <label>SMTP Password</label><input type="password" value="smtp-pass">
      </form>
    `);
    expect(extractSubmittedCredentials($('#smtp'))).toBeNull();

    html(`
      <form id="card">
        <label>Card Number</label><input value="4111111111111111">
        <label>CVV</label><input type="password" value="123">
      </form>
    `);
    expect(extractSubmittedCredentials($('#card'))).toBeNull();

    html('<form id="otp1"><input type="password" autocomplete="one-time-code" value="123456"></form>');
    expect(extractSubmittedCredentials($('#otp1'))).toBeNull();

    html('<form id="otp2"><label>2FA Code</label><input type="password" value="654321"></form>');
    expect(extractSubmittedCredentials($('#otp2'))).toBeNull();
  });

  it('still captures self-hosted login with Server URL, change-password, unlabeled login, and Master Password', () => {
    html(`
      <form id="selfhosted">
        <label>Server URL</label><input type="url" value="https://vw.xn--yia.net">
        <label>Email</label><input type="email" name="email" value="alice@example.com">
        <label>Password</label><input type="password" name="password" value="s3cret">
      </form>
    `);
    expect(extractSubmittedCredentials($('#selfhosted'))).toEqual({
      username: 'alice@example.com',
      password: 's3cret',
    });

    html(`
      <form id="chpw">
        <input type="password" autocomplete="current-password" value="old-pw">
        <input type="password" autocomplete="new-password" value="new-pw">
        <input type="password" name="confirm" value="new-pw">
      </form>
    `);
    expect(extractSubmittedCredentials($('#chpw'))).toEqual({ username: '', password: 'new-pw' });

    html('<form id="unlabeled"><input id="x" name="field1" value="alice"><input id="p" type="password" value="pw"></form>');
    expect(extractSubmittedCredentials($('#unlabeled'))).toEqual({ username: 'alice', password: 'pw' });

    html('<form id="master"><label>Master Password</label><input type="password" value="vault-master-pw"></form>');
    expect(extractSubmittedCredentials($('#master'))).toEqual({ username: '', password: 'vault-master-pw' });
  });

  it('rejects Vaultwarden/Bitwarden and generic password-manager item-editor forms and external-service dialogs', () => {
    // Vaultwarden/Bitwarden "New login" modal (e.g. MetaWallet) with explicit Username + Password
    html(`
      <form id="bw-modal" role="dialog">
        <h2>New login</h2>
        <label>Item name</label><input type="text" value="MetaWallet">
        <label>Username</label><input type="text" name="username" value="MetaWallet">
        <label>Password</label><input id="bw-pw" type="password" name="password" value="SuperSecret#1">
        <label>URI 1</label><input type="text" value="https://metawallet.example">
        <label>Notes</label><textarea></textarea>
        <button type="submit">Save</button>
      </form>
    `);
    expect(extractSubmittedCredentials($('#bw-modal'))).toBeNull();
    // Password generator (Alt+Shift+G) MUST still work on Vaultwarden's item password input
    expect(fillGeneratedPassword($('#bw-pw'), 'GenItemPw!99')).toBe(true);
    expect($<HTMLInputElement>('#bw-pw').value).toBe('GenItemPw!99');

    // Localized (Vietnamese) Vaultwarden modal with Angular formControlName attributes
    html(`
      <app-vault-add-edit>
        <form id="bw-vi">
          <h2>Mục đăng nhập mới</h2>
          <select formcontrolname="folderId"><option>No folder</option></select>
          <input type="text" name="username" value="MetaWallet">
          <input type="password" name="password" value="ViSecret#2">
          <input type="text" formcontrolname="uris" value="https://metawallet.example">
        </form>
      </app-vault-add-edit>
    `);
    expect(extractSubmittedCredentials($('#bw-vi'))).toBeNull();

    // Language-independent Bitwarden formControlName="totp" without app-vault-add-edit wrapper
    html(`
      <form id="bw-ctrl">
        <h2>Nouvelle entrée</h2>
        <input type="text" name="username" value="MetaWallet">
        <input type="password" name="password" value="FrSecret#3">
        <input type="text" formcontrolname="totp" value="JBSWY3DPEHPK3PXP">
      </form>
    `);
    expect(extractSubmittedCredentials($('#bw-ctrl'))).toBeNull();

    // Generic password-manager item form (URI + Folder select + Username + Password)
    html(`
      <form id="generic-pm">
        <h2>Credentials</h2>
        <label for="f-sel">Folder</label><select id="f-sel"><option>Personal</option></select>
        <label>Username</label><input type="text" name="username" value="MetaWallet">
        <label>Password</label><input type="password" name="password" value="GenSecret#4">
        <label>Website URI</label><input type="text" value="https://metawallet.example">
      </form>
    `);
    expect(extractSubmittedCredentials($('#generic-pm'))).toBeNull();

    // External-service dialogs with plain Username + Password
    html(`
      <form id="proxy-dlg">
        <h2>Add Proxy</h2>
        <label>Username</label><input type="text" name="username" value="proxyuser">
        <label>Password</label><input type="password" name="password" value="proxypass">
      </form>
    `);
    expect(extractSubmittedCredentials($('#proxy-dlg'))).toBeNull();

    html(`
      <form id="smtp-dlg">
        <h2>SMTP Settings</h2>
        <label>Username</label><input type="text" name="username" value="mailer">
        <label>Password</label><input type="password" name="password" value="smtppass">
      </form>
    `);
    expect(extractSubmittedCredentials($('#smtp-dlg'))).toBeNull();

    // Hash-routed Vaultwarden pages (#/vault, #/organizations/org-1/vault, #/sends)
    const origHref = location.href;
    try {
      html(`
        <form id="plain-vault-form">
          <input type="text" name="username" value="MetaWallet">
          <input type="password" name="password" value="HashSecret#5">
        </form>
      `);
      for (const hash of ['#/vault', '#/organizations/org-1/vault', '#/sends']) {
        history.replaceState(null, '', `/${hash}`);
        expect(extractSubmittedCredentials($('#plain-vault-form')), hash).toBeNull();
      }

      // Vaultwarden/Bitwarden #/login page on another instance MUST still capture
      history.replaceState(null, '', '/#/login');
      expect(extractSubmittedCredentials($('#plain-vault-form'))).toEqual({
        username: 'MetaWallet',
        password: 'HashSecret#5',
      });
    } finally {
      history.replaceState(null, '', origHref);
    }

    // Legitimate site with heading "My Wallet" + Email + Password MUST still capture
    html(`
      <form id="wallet-login">
        <h2>My Wallet</h2>
        <label>Email</label><input type="email" name="email" value="alice@example.com">
        <label>Password</label><input type="password" name="password" value="WalletPass!1">
      </form>
    `);
    expect(extractSubmittedCredentials($('#wallet-login'))).toEqual({
      username: 'alice@example.com',
      password: 'WalletPass!1',
    });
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
      runtime: {
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn(() => Promise.resolve({ ok: true })),
      },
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

  it('does not emit CAPTURE_LOGIN for API key forms on Save, unlabeled icon button, Enter, or pagehide, but emits for real logins', () => {
    const sendMessage = (
      globalThis as unknown as { chrome: { runtime: { sendMessage: ReturnType<typeof vi.fn> } } }
    ).chrome.runtime.sendMessage;
    sendMessage.mockClear();

    const capturedLogins = () =>
      sendMessage.mock.calls.filter(
        (call) => (call[0] as { type?: string } | undefined)?.type === 'CAPTURE_LOGIN',
      );

    // Real login submission via button[type="button"] "Sign in" MUST emit CAPTURE_LOGIN
    html(`
      <form id="login-form">
        <input id="email" type="email" name="email" value="alice@example.com">
        <input id="pw" type="password" name="password" value="ValidPass!1">
        <button id="signin" type="button">Sign in</button>
      </form>
    `);
    $('#pw').dispatchEvent(new Event('input', { bubbles: true }));
    $('#signin').click();
    expect(capturedLogins()).toHaveLength(1);
    expect(capturedLogins()[0][0]).toMatchObject({
      type: 'CAPTURE_LOGIN',
      username: 'alice@example.com',
      password: 'ValidPass!1',
    });

    // Switching to an API key form must clear draft and NEVER emit CAPTURE_LOGIN
    sendMessage.mockClear();
    html(`
      <form id="api-form">
        <div><label>Base URL</label><input id="base" value="https://magpie.xn--yia.net"></div>
        <div><label>API Key</label><input id="k" type="password" value="sk-live-secret"></div>
        <button id="save">Save</button>
        <button id="icon"><svg></svg></button>
        <button id="submit-api" type="submit">Apply</button>
      </form>
    `);
    $('#base').dispatchEvent(new Event('input', { bubbles: true }));
    $('#base').dispatchEvent(new Event('change', { bubbles: true }));
    $('#k').dispatchEvent(new Event('input', { bubbles: true }));
    $('#k').dispatchEvent(new Event('change', { bubbles: true }));
    $('#save').click();
    $('#icon').click();
    $('#submit-api').click();
    $('#k').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    window.dispatchEvent(new Event('pagehide'));
    expect(capturedLogins()).toHaveLength(0);

    // Second real login with different password still emits cleanly on form submit
    html(`
      <form id="login-form-2">
        <input id="email2" type="email" name="email" value="bob@example.com">
        <input id="pw2" type="password" name="password" value="OtherPass!2">
        <button type="submit">Continue</button>
      </form>
    `);
    $('#login-form-2').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(capturedLogins()).toHaveLength(1);
    expect(capturedLogins()[0][0]).toMatchObject({
      type: 'CAPTURE_LOGIN',
      username: 'bob@example.com',
      password: 'OtherPass!2',
    });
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
