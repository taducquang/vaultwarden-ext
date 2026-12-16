import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  VaultApiError,
  VaultNetworkError,
  VaultTwoFactorRequiredError,
  cleanServerUrl,
  createCipher,
  fetchImpl,
  loginWithPassword,
  prelogin,
  refreshAccessToken,
  sendEmailTwoFactor,
} from '../src/shared/api';

const origFetch = fetchImpl.fn;

afterEach(() => {
  fetchImpl.fn = origFetch;
});

describe('cleanServerUrl', () => {
  it.each([
    ['https://vw.xn--yia.net/#/login', 'https://vw.xn--yia.net'],
    ['https://vw.xn--yia.net/#/vault', 'https://vw.xn--yia.net'],
    ['https://vw.xn--yia.net/login', 'https://vw.xn--yia.net'],
    ['https://vw.xn--yia.net/?email=a@b.c', 'https://vw.xn--yia.net'],
    ['vw.xn--yia.net/', 'https://vw.xn--yia.net'],
    ['https://example.com/vaultwarden/#/login', 'https://example.com/vaultwarden'],
    ['http://localhost:8080/', 'http://localhost:8080'],
  ])('%s -> %s', (input, expected) => {
    expect(cleanServerUrl(input)).toBe(expected);
  });
});

describe('HTML response handling & 2FA helpers', () => {
  const sampleHtml =
    '<!DOCTYPE html> <html lang="en"> <head> <meta http-equiv="content-type" content="text/html; charset=UTF-8" /></head><body>Not found</body></html>';

  it('replaces raw HTML on prelogin with a helpful VaultApiError (even on 200 or 404)', async () => {
    fetchImpl.fn = vi.fn().mockImplementation(async () => new Response(sampleHtml, { status: 404 }));
    await expect(prelogin('https://vw.xn--yia.net/#/login', 'me@x.io')).rejects.toThrow(VaultApiError);
    await expect(prelogin('https://vw.xn--yia.net/#/login', 'me@x.io')).rejects.toThrow(/HTML page instead of Vaultwarden JSON/);

    fetchImpl.fn = vi.fn().mockImplementation(async () => new Response(sampleHtml, { status: 200 }));
    await expect(prelogin('https://vw.xn--yia.net', 'me@x.io')).rejects.toThrow(/HTML page instead of Vaultwarden JSON/);
  });

  it('treats HTML responses during token refresh as VaultNetworkError so captive portals never wipe the vault', async () => {
    fetchImpl.fn = vi.fn().mockResolvedValue(new Response(sampleHtml, { status: 403 }));
    await expect(refreshAccessToken('https://vw.xn--yia.net', 'ref-tok')).rejects.toThrow(VaultNetworkError);
  });

  it('detects 2FA providers from TwoFactorProviders2 and sends email 2FA request', async () => {
    fetchImpl.fn = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ TwoFactorProviders2: { '0': null, '1': { Email: 'a***@x.io' } } }), {
          status: 400,
          headers: { 'content-type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(new Response('', { status: 200 }));

    await expect(
      loginWithPassword({
        serverUrl: 'https://vw.xn--yia.net/#/login',
        email: 'me@x.io',
        masterPasswordHash: 'hash',
        deviceIdentifier: 'dev',
        deviceName: 'Chrome',
        deviceType: 2,
      }),
    ).rejects.toMatchObject({ name: 'VaultTwoFactorRequiredError', providers: [0, 1] });

    await sendEmailTwoFactor('https://vw.xn--yia.net/#/login', 'me@x.io', 'hash');
    expect((fetchImpl.fn as ReturnType<typeof vi.fn>).mock.calls[1][0]).toBe(
      'https://vw.xn--yia.net/api/two-factor/send-email-login',
    );
  });

  it('surfaces Rocket 422 descriptions and ValidationErrors in VaultApiError messages', async () => {
    fetchImpl.fn = vi.fn().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: 422,
            reason: 'Unprocessable Entity',
            description: 'The request was well-formed but was unable to be followed due to semantic errors.',
          },
        }),
        { status: 422, headers: { 'content-type': 'application/json' } },
      ),
    );
    await expect(createCipher('https://vw.xn--yia.net', 'tok', { type: 1 })).rejects.toThrow(/semantic errors/);

    fetchImpl.fn = vi.fn().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          ErrorModel: {
            Message: 'The model state is invalid.',
            ValidationErrors: { EncryptedFor: ['The EncryptedFor field is required.'] },
          },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      ),
    );
    await expect(createCipher('https://vw.xn--yia.net', 'tok', { type: 1 })).rejects.toThrow(/EncryptedFor field is required/);
  });
});
