// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
import { autofillLogin, copyToClipboard, fillField, findLoginFields, setInputValue } from '../src/content/autofillEngine';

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
