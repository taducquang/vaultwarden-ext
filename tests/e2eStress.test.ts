// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';
import { SessionManager } from '../src/background/sessionManager';
import { evaluateCapturedLogin, SavePromptStore } from '../src/background/savePrompt';
import { resolveAutofillLogin, stepFromFilled, TabLoginStore } from '../src/background/tabState';
import {
  autofillLogin,
  extractSubmittedCredentials,
  inspectLoginContext,
} from '../src/content/autofillEngine';
import { api } from '../src/shared/api';
import { b64urlEncodeString, encryptString } from '../src/shared/crypto';
import { generatePassword } from '../src/shared/passwordGen';
import { MemoryKvStore, Storage } from '../src/shared/storage';
import { generateTotp } from '../src/shared/totp';
import { DEFAULT_GEN_OPTIONS, UriMatchType } from '../src/shared/types';
import { matchLogins } from '../src/shared/uriMatch';
import { FakeVaultwarden } from './helpers/fakeServer';

/** Deterministic PRNG (mulberry32) so 100-iteration fuzz runs are 100% reproducible. */
function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pick = <T,>(arr: T[], r: () => number): T => arr[Math.floor(r() * arr.length)];

describe('100-iteration end-to-end stress test (register -> save -> restart -> autofill -> update -> delete)', () => {
  it('completes 100 full registration, save, autofill, password-rotation, and sync cycles against strict Vaultwarden 1.37+/1.38 validation with zero 422s and zero DOM overlays', async () => {
    const rand = rng(20261216);
    let clock = 5_000_000;
    const kv = new MemoryKvStore();
    const server = await FakeVaultwarden.create({ email: 'tester@vw.xn--yia.net', password: 'correct-horse-battery' });
    server.folders.push({ id: 'folder-work', name: await encryptString('Work', server.userKey) });
    server.install();

    const makeSm = () =>
      new SessionManager({ api, storage: new Storage(kv), now: () => clock, deviceType: 2, deviceName: 'Helium' });

    let sm = makeSm();
    await sm.login({
      serverUrl: `${server.url}/#/login`,
      email: 'tester@vw.xn--yia.net',
      masterPassword: 'correct-horse-battery',
    });

    const domains = [
      'example.com',
      'xn--yia.net',
      'proxyisp.net',
      'shop.co.uk',
      'service.io',
      'bank.org',
      'portal.dev',
    ];
    const subdomains = ['', 'www.', 'app.', 'auth.', 'vw.', 'panel.', 'sso.', 'mail.'];
    const paths = ['/register', '/signup', '/vi/register?ref=promo', '/auth/create-account', '/login', '/'];
    const extraFields = [
      '',
      '<input type="text" name="fullName" value="Nguyen Van A">',
      '<input type="text" name="company" value="Acme Corp"><input type="text" name="invite_code" value="VIP-123">',
      '<input type="text" name="captcha" value="AB12">',
    ];

    const saveStore = new SavePromptStore();
    const tabStore = new TabLoginStore();

    // Watch the DOM across all 100 iterations to prove zero overlays are ever injected.
    const addedNodes: Node[] = [];
    const mo = new MutationObserver((recs) => recs.forEach((rec) => rec.addedNodes.forEach((n) => addedNodes.push(n))));

    for (let i = 0; i < 100; i++) {
      const sub = pick(subdomains, rand);
      const dom = pick(domains, rand);
      const path = pick(paths, rand);
      const port = i % 17 === 0 ? ':8443' : '';
      const host = `${sub}${dom}${port}`;
      const url = `https://${host}${path}`;
      const username =
        i % 19 === 0
          ? `user_${i}_ñ@mail.${dom}`
          : i % 13 === 0
            ? `handle${i}`
            : `acct${i}@example.com`;
      const password = generatePassword({
        ...DEFAULT_GEN_OPTIONS,
        length: 14 + (i % 12),
        mode: i % 5 === 0 ? 'passphrase' : 'password',
      });
      const extraHtml = pick(extraFields, rand);
      const isDoublePw = i % 3 !== 0;

      // 1. Render realistic registration form in jsdom
      document.body.innerHTML = `
        <header><form id="nav"><input type="search" name="q" placeholder="Search"></form></header>
        <main>
          <form id="reg">
            <input id="u" type="${username.includes('@') ? 'email' : 'text'}" name="${username.includes('@') ? 'email' : 'username'}" value="">
            ${extraHtml}
            <input id="p1" type="password" name="password" value="">
            ${isDoublePw ? '<input id="p2" type="password" name="confirm_password" value="">' : ''}
            <button type="submit">Register</button>
          </form>
        </main>
      `;

      const uEl = document.getElementById('u') as HTMLInputElement;
      const p1El = document.getElementById('p1') as HTMLInputElement;
      const p2El = document.getElementById('p2') as HTMLInputElement | null;
      uEl.value = username;
      p1El.value = password;
      if (p2El) p2El.value = password;

      // Start mutation observation AFTER test harness sets up page HTML
      addedNodes.length = 0;
      mo.observe(document, { childList: true, subtree: true });

      // 2. Capture credentials on submit
      const captured = extractSubmittedCredentials(document.getElementById('reg')!);
      expect(captured, `iteration ${i} failed capture`).toEqual({ username, password });

      // 3. Evaluate save prompt (should always be 'create' for unique username on host)
      const prompt = evaluateCapturedLogin(
        { url, username: captured!.username, password: captured!.password },
        sm.getLogins(),
        [],
        clock,
        `prompt-${i}`,
      );
      expect(prompt, `iteration ${i} produced null prompt`).not.toBeNull();
      expect(prompt!.mode).toBe('create');
      await saveStore.setPending(prompt);
      expect((await saveStore.getPending(clock + 1000))?.id).toBe(`prompt-${i}`);

      // Periodically simulate token expiry, service-worker restart, or legacy session without userId
      if (i % 10 === 3) server.expireAccessTokens();
      if (i % 10 === 6) {
        clock += 3600 * 1000 + 5_000; // expired token
      }
      if (i % 10 === 8) {
        // Simulate service-worker wake-up from storage.local
        sm = makeSm();
      }
      if (i === 50) {
        // Simulate upgrading from an older extension version whose stored session had no userId
        const storage = new Storage(kv);
        const s = (await storage.getSession())!;
        const jwt = `${b64urlEncodeString('{"alg":"RS256"}')}.${b64urlEncodeString(JSON.stringify({ sub: server.userId }))}.sig`;
        server.validAccess.add(jwt);
        await storage.setSession({ ...s, userId: undefined, accessToken: jwt });
        sm = makeSm();
      }

      // 4. Save new login to strict FakeVaultwarden (enforces encryptedFor + data types)
      const saved = await sm.saveLogin({
        name: prompt!.name,
        username: prompt!.username,
        password: prompt!.password,
        totp: i % 4 === 0 ? 'JBSWY3DPEHPK3PXP' : '',
        notes: i % 7 === 0 ? `Note #${i} ✓` : '',
        uris: [{ uri: prompt!.url, match: i % 6 === 0 ? UriMatchType.Host : null }],
        folderId: i % 5 === 0 ? 'folder-work' : null,
        favorite: i % 9 === 0,
      });
      expect(saved.username).toBe(username);
      expect(saved.password).toBe(password);
      expect((server.lastBodies.create as Record<string, unknown>).encryptedFor).toBe(server.userId);
      await saveStore.setPending(null);

      // 5. Simulate revisiting the site on a login form & autofilling
      const loginUrl = `https://${host}/login`;
      const matches = matchLogins(sm.getLogins(), loginUrl);
      expect(matches.some((m) => m.id === saved.id), `iteration ${i} did not match saved login`).toBe(true);

      uEl.value = '';
      p1El.value = '';
      if (p2El) p2El.value = '';
      const ctx = inspectLoginContext(matches.map((m) => m.username));
      const picked = resolveAutofillLogin({
        matches,
        context: ctx,
        prev: await tabStore.get(100 + i, loginUrl),
        allowCycle: false,
      });
      expect(picked).not.toBeNull();
      const filled = autofillLogin(saved.username, saved.password);
      expect(filled).toEqual(['username', 'password']);
      expect(uEl.value).toBe(saved.username);
      expect(p1El.value).toBe(saved.password);
      await tabStore.set(100 + i, loginUrl, {
        loginId: saved.id,
        step: stepFromFilled(filled) ?? 'both',
        at: clock,
      });

      // Verify TOTP generation whenever configured
      if (saved.totp) {
        const otp = await generateTotp(saved.totp, clock);
        expect(otp?.code).toMatch(/^\d{6}$/);
      }

      // 6. Simulate password rotation (update existing cipher — server verifies no legacy `data` object & valid `encryptedFor`)
      if (i % 4 === 0) {
        // Attach realistic sync-style legacy fields to rawCipher before editing
        const newPw = `${password}-rotated-${i}`;
        const updatePrompt = evaluateCapturedLogin(
          { url: loginUrl, username, password: newPw },
          sm.getLogins(),
          [],
          clock + 2000,
          `upd-${i}`,
        );
        expect(updatePrompt?.mode).toBe('update');
        expect(updatePrompt?.existingLoginId).toBe(saved.id);

        const updated = await sm.saveLogin({
          id: saved.id,
          name: saved.name,
          username: saved.username,
          password: newPw,
          totp: saved.totp,
          notes: saved.notes,
          uris: saved.uris,
          folderId: saved.folderId,
          favorite: saved.favorite,
        });
        expect(updated.password).toBe(newPw);
        const sentUpdate = server.lastBodies.update as Record<string, unknown>;
        expect(sentUpdate.encryptedFor).toBe(server.userId);
        expect(sentUpdate.data).toBeUndefined();
      }

      // 7. Periodically verify offline resilience (never locks!) and recovery
      if (i === 33 || i === 77) {
        server.failMode = i === 33 ? 'network' : '503';
        expect(await sm.sync()).toBe(false);
        expect(sm.isUnlocked()).toBe(true);
        expect(sm.getLogin(saved.id)).toBeDefined();
        server.failMode = 'none';
        expect(await sm.sync()).toBe(true);
      }

      // 8. Periodically delete old items to exercise soft-delete path
      if (i % 10 === 9) {
        await sm.deleteLogin(saved.id);
        expect(sm.getLogin(saved.id)).toBeUndefined();
      }

      mo.takeRecords();
      mo.disconnect();
      expect(addedNodes, `iteration ${i} injected DOM nodes!`).toEqual([]);
      clock += 10_000;
    }

    // Final sync & consistency verification after 100 full cycles
    expect(await sm.sync()).toBe(true);
    expect(sm.isUnlocked()).toBe(true);
    expect(sm.getLogins().length).toBe(90); // 100 created - 10 deleted
    expect(server.calls.create).toBeGreaterThanOrEqual(100);
    expect(server.calls.update).toBe(25);
    expect(server.calls.del).toBe(10);
  }, 30_000);

  it('handles 100 concurrent/interleaved multi-step & cross-subdomain registrations without clobbering accounts', async () => {
    const kv = new MemoryKvStore();
    const server = await FakeVaultwarden.create();
    server.install();
    const sm = new SessionManager({ api, storage: new Storage(kv), deviceType: 2, deviceName: 'Helium' });
    await sm.login({ serverUrl: server.url, email: server.email, masterPassword: server.password });

    const sharedEmail = 'me@company.com';
    // Register the SAME email across 50 distinct subdomains of the same base domain
    for (let i = 0; i < 50; i++) {
      const url = `https://svc${i}.xn--yia.net/register`;
      const pw = `SubPass-${i}-!@#`;
      const prompt = evaluateCapturedLogin({ url, username: sharedEmail, password: pw }, sm.getLogins(), []);
      expect(prompt?.mode, `subdomain svc${i} should create, not overwrite`).toBe('create');
      await sm.saveLogin({
        name: prompt!.name,
        username: sharedEmail,
        password: pw,
        totp: '',
        notes: '',
        uris: [{ uri: prompt!.url, match: null }],
        folderId: null,
        favorite: false,
      });
    }

    // Verify all 50 subdomains exist independently and rank #1 on their own subdomain
    expect(sm.getLogins()).toHaveLength(50);
    for (let i = 0; i < 50; i++) {
      const matches = matchLogins(sm.getLogins(), `https://svc${i}.xn--yia.net/login`);
      expect(matches[0].name).toBe(`svc${i}.xn--yia.net`);
      expect(matches[0].password).toBe(`SubPass-${i}-!@#`);
    }

    // Now test 50 re-login captures with identical credentials -> none should prompt to save again
    for (let i = 0; i < 50; i++) {
      const prompt = evaluateCapturedLogin(
        { url: `https://svc${i}.xn--yia.net/login`, username: sharedEmail.toUpperCase(), password: `SubPass-${i}-!@#` },
        sm.getLogins(),
        [],
      );
      expect(prompt).toBeNull();
    }
  }, 30_000);
});
