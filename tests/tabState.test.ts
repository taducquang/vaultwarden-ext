import { describe, expect, it } from 'vitest';
import {
  CYCLE_WINDOW_MS,
  TabLoginStore,
  resolveAutofillLogin,
  resolveTotpLogin,
  stepFromFilled,
  type TabLoginEntry,
} from '../src/background/tabState';
import type { DecryptedLogin, LoginContext } from '../src/shared/types';

const login = (id: string, username: string, extra: Partial<DecryptedLogin> = {}): DecryptedLogin => ({
  id,
  name: id,
  username,
  password: `pw-${id}`,
  totp: '',
  notes: '',
  uris: [{ uri: 'https://vw.xn--yia.net/', match: null }],
  folderId: null,
  organizationId: null,
  favorite: false,
  ...extra,
});

const STEP1: LoginContext = { hasUsername: true, hasPassword: false, hasOtp: false, matchedUsername: null };
const STEP2 = (matchedUsername: string | null = null): LoginContext => ({
  hasUsername: false,
  hasPassword: true,
  hasOtp: false,
  matchedUsername,
});
const COMBINED = (matchedUsername: string | null = null): LoginContext => ({
  hasUsername: true,
  hasPassword: true,
  hasOtp: false,
  matchedUsername,
});

describe('multi-step autofill login resolution', () => {
  const alice = login('alice', 'alice@example.com', { totp: 'JBSWY3DPEHPK3PXP' });
  const bob = login('bob', 'bob@example.com', { totp: 'GEZDGNBVGY3TQOJQ' });
  const carol = login('carol', 'carol@example.com');
  const matches = [alice, bob, carol];

  it('cycles through accounts on repeated Step 1 presses, then keeps the chosen account on Step 2', () => {
    const t0 = 1_000_000;

    // Step 1, press 1 -> alice
    const p1 = resolveAutofillLogin({ matches, context: STEP1, prev: null, allowCycle: true, now: t0 });
    expect(p1?.id).toBe('alice');
    let prev: TabLoginEntry = { loginId: p1!.id, step: 'username', at: t0 };

    // Step 1, press 2 (2s later) -> cycles to bob
    const p2 = resolveAutofillLogin({ matches, context: STEP1, prev, allowCycle: true, now: t0 + 2_000 });
    expect(p2?.id).toBe('bob');
    prev = { loginId: p2!.id, step: 'username', at: t0 + 2_000 };

    // User clicks Next -> Step 2 (password only), press 1 (only 1s later, well inside cycle window!)
    // MUST stay on bob, NOT cycle to carol!
    const p3 = resolveAutofillLogin({ matches, context: STEP2(), prev, allowCycle: true, now: t0 + 3_000 });
    expect(p3?.id).toBe('bob');
    prev = { loginId: p3!.id, step: 'password', at: t0 + 3_000 };

    // Pressing autofill a SECOND time on Step 2 within 10s cycles to carol
    const p4 = resolveAutofillLogin({ matches, context: STEP2(), prev, allowCycle: true, now: t0 + 5_000 });
    expect(p4?.id).toBe('carol');
  });

  it('still remembers the Step 1 login on Step 2 even if more than 10 seconds elapsed', () => {
    const t0 = 1_000_000;
    const prev: TabLoginEntry = { loginId: 'bob', step: 'username', at: t0 };
    const picked = resolveAutofillLogin({
      matches,
      context: STEP2(),
      prev,
      allowCycle: true,
      now: t0 + CYCLE_WINDOW_MS + 60_000,
    });
    expect(picked?.id).toBe('bob');
  });

  it('picks the right account on Step 2 from the displayed/hidden page username even without Step 1 tracking', () => {
    const picked = resolveAutofillLogin({
      matches,
      context: STEP2('carol@example.com'),
      prev: null,
      allowCycle: true,
    });
    expect(picked?.id).toBe('carol');
  });

  it('respects account switches ("Not you?") when Step 2 displays a different username than Step 1', () => {
    const t0 = 1_000_000;
    const prev: TabLoginEntry = { loginId: 'alice', step: 'username', at: t0 };
    const picked = resolveAutofillLogin({
      matches,
      context: STEP2('bob@example.com'),
      prev,
      allowCycle: true,
      now: t0 + 4_000,
    });
    expect(picked?.id).toBe('bob');
  });

  it('disambiguates multiple vault entries sharing the same username using Step 1 selection', () => {
    const bobMain = login('bob-main', 'bob@example.com');
    const bobAlt = login('bob-alt', 'bob@example.com');
    const prev: TabLoginEntry = { loginId: 'bob-alt', step: 'username', at: 1000 };
    const picked = resolveAutofillLogin({
      matches: [alice, bobMain, bobAlt],
      context: STEP2('bob@example.com'),
      prev,
      allowCycle: true,
      now: 3000,
    });
    expect(picked?.id).toBe('bob-alt');
  });

  it('matches a manually typed username on a combined form, then cycles on a second press', () => {
    const t0 = 1_000_000;
    const p1 = resolveAutofillLogin({
      matches,
      context: COMBINED('bob@example.com'),
      prev: null,
      allowCycle: true,
      now: t0,
    });
    expect(p1?.id).toBe('bob');

    const prev: TabLoginEntry = { loginId: 'bob', step: 'both', at: t0 };
    const p2 = resolveAutofillLogin({
      matches,
      context: COMBINED('bob@example.com'),
      prev,
      allowCycle: true,
      now: t0 + 1_500,
    });
    expect(p2?.id).toBe('carol');
  });

  it('uses the active tab login for Step 3 TOTP, falling back to first login with TOTP', () => {
    expect(resolveTotpLogin(matches, { loginId: 'bob', step: 'password', at: 1000 })?.id).toBe('bob');
    // carol has no TOTP -> falls back to first match with TOTP (alice)
    expect(resolveTotpLogin(matches, { loginId: 'carol', step: 'password', at: 1000 })?.id).toBe('alice');
    expect(resolveTotpLogin([carol, bob], null)?.id).toBe('bob');
  });

  it('maps filled field arrays to FillStep', () => {
    expect(stepFromFilled(['username'])).toBe('username');
    expect(stepFromFilled(['password'])).toBe('password');
    expect(stepFromFilled(['username', 'password'])).toBe('both');
    expect(stepFromFilled([])).toBeNull();
    expect(stepFromFilled(undefined)).toBeNull();
  });
});

describe('TabLoginStore', () => {
  it('tracks state per tab and origin, expires stale entries, and clears closed tabs', async () => {
    const store = new TabLoginStore();
    const t0 = 1_000_000;
    await store.set(1, 'https://vw.xn--yia.net/#/login', { loginId: 'bob', step: 'username', at: t0 });
    await store.set(1, 'https://mail.xn--yia.net/', { loginId: 'mail-acc', step: 'both', at: t0 });
    await store.set(2, 'https://vw.xn--yia.net/#/login', { loginId: 'alice', step: 'username', at: t0 });

    // Same tab, same origin (different hash/path) -> hits bob
    expect((await store.get(1, 'https://vw.xn--yia.net/#/2fa', t0 + 5_000))?.loginId).toBe('bob');
    // Same tab, different subdomain -> separate state
    expect((await store.get(1, 'https://mail.xn--yia.net/inbox', t0 + 5_000))?.loginId).toBe('mail-acc');
    // Different tab, same origin -> separate state
    expect((await store.get(2, 'https://vw.xn--yia.net/', t0 + 5_000))?.loginId).toBe('alice');

    // Expired after 15 minutes
    expect(await store.get(1, 'https://vw.xn--yia.net/', t0 + 16 * 60 * 1000)).toBeNull();

    // Clearing tab 1 does not affect tab 2
    await store.clearTab(1);
    expect(await store.get(1, 'https://vw.xn--yia.net/', t0 + 5_000)).toBeNull();
    expect(await store.get(1, 'https://mail.xn--yia.net/', t0 + 5_000)).toBeNull();
    expect((await store.get(2, 'https://vw.xn--yia.net/', t0 + 5_000))?.loginId).toBe('alice');
  });
});
