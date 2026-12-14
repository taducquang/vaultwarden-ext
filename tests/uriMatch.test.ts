import { describe, expect, it } from 'vitest';
import { baseDomain, matchLogins, matchUri } from '../src/shared/uriMatch';
import { UriMatchType, type DecryptedLogin } from '../src/shared/types';

const L = (id: string, uri: string, match: UriMatchType | null = null, extra: Partial<DecryptedLogin> = {}): DecryptedLogin => ({
  id, name: id, username: '', password: '', totp: '', notes: '', uris: [{ uri, match }], folderId: null, organizationId: null, favorite: false, ...extra,
});

describe('baseDomain', () => {
  it.each([
    ['www.example.com', 'example.com'],
    ['a.b.example.com', 'example.com'],
    ['example.com', 'example.com'],
    ['shop.example.co.uk', 'example.co.uk'],
    ['x.example.com.au', 'example.com.au'],
    ['login.example.com.vn', 'example.com.vn'],
    ['localhost', 'localhost'],
    ['192.168.1.10', '192.168.1.10'],
  ])('%s -> %s', (h, b) => expect(baseDomain(h)).toBe(b));
});

describe('matchUri', () => {
  const tab = 'https://accounts.google.com:8443/signin/v2?x=1';
  it('base domain (default) ignores subdomain, scheme and port', () => {
    expect(matchUri('https://mail.google.com', null, tab)).not.toBeNull();
    expect(matchUri('google.com', UriMatchType.BaseDomain, tab)).not.toBeNull();
    expect(matchUri('https://example.com', null, tab)).toBeNull();
  });
  it('host requires same host incl. port', () => {
    expect(matchUri('https://accounts.google.com:8443', UriMatchType.Host, tab)).not.toBeNull();
    expect(matchUri('https://accounts.google.com', UriMatchType.Host, tab)).toBeNull();
  });
  it('starts with / exact / regex / never', () => {
    expect(matchUri('https://accounts.google.com:8443/signin', UriMatchType.StartsWith, tab)).not.toBeNull();
    expect(matchUri('https://accounts.google.com:8443/other', UriMatchType.StartsWith, tab)).toBeNull();
    expect(matchUri(tab, UriMatchType.Exact, tab)).not.toBeNull();
    expect(matchUri('https://accounts.google.com:8443/signin', UriMatchType.Exact, tab)).toBeNull();
    expect(matchUri('^https://.*\\.google\\.com', UriMatchType.RegEx, tab)).not.toBeNull();
    expect(matchUri('(', UriMatchType.RegEx, tab)).toBeNull(); // invalid regex must not throw
    expect(matchUri('https://accounts.google.com', UriMatchType.Never, tab)).toBeNull();
  });
  it('multi-part TLDs are treated as one registrable domain', () => {
    expect(matchUri('https://www.bbc.co.uk', null, 'https://news.bbc.co.uk/x')).not.toBeNull();
    expect(matchUri('https://a.co.uk', null, 'https://b.co.uk')).toBeNull();
  });
  it('localhost and IPs only match the exact host', () => {
    expect(matchUri('http://localhost:3000', null, 'http://localhost:5000/x')).not.toBeNull();
    expect(matchUri('http://192.168.1.2', null, 'http://192.168.1.3')).toBeNull();
    expect(matchUri('http://192.168.1.2', null, 'http://192.168.1.2:81')).not.toBeNull();
  });
  it('ignores non-web URIs and non-web tabs', () => {
    expect(matchUri('androidapp://com.foo', null, 'https://foo.com')).toBeNull();
    expect(matchUri('https://foo.com', null, 'chrome://extensions')).toBeNull();
    expect(matchUri('https://foo.com', null, 'about:blank')).toBeNull();
    expect(matchUri('https://foo.com', null, '')).toBeNull();
  });
  it('accepts scheme-less login URIs', () => {
    expect(matchUri('example.com', null, 'https://www.example.com')).not.toBeNull();
  });
});

describe('matchLogins ranking', () => {
  const tab = 'https://app.example.com/login';
  it('orders Exact > Host > StartsWith > BaseDomain > RegEx', () => {
    const logins = [
      L('regex', '^https://.*example', UriMatchType.RegEx),
      L('base', 'https://example.com'),
      L('starts', 'https://app.example.com/lo', UriMatchType.StartsWith),
      L('host', 'https://app.example.com', UriMatchType.Host),
      L('exact', tab, UriMatchType.Exact),
      L('other', 'https://other.org'),
    ];
    expect(matchLogins(logins, tab).map((l) => l.id)).toEqual(['exact', 'host', 'starts', 'base', 'regex']);
  });
  it('puts favourites first within the same rank, then sorts by name', () => {
    const logins = [L('b', 'example.com'), L('a', 'example.com'), L('z-fav', 'example.com', null, { favorite: true })];
    expect(matchLogins(logins, tab).map((l) => l.id)).toEqual(['z-fav', 'a', 'b']);
  });
  it('uses the best rank across multiple URIs', () => {
    const multi = L('multi', 'https://nope.org');
    multi.uris.push({ uri: tab, match: UriMatchType.Exact });
    expect(matchLogins([L('base', 'example.com'), multi], tab).map((l) => l.id)).toEqual(['multi', 'base']);
  });

  it('prefers the matching subdomain/host over other subdomains on the same base domain (even favorites)', () => {
    const vwTab = 'https://vw.xn--yia.net/#/login';
    const logins = [
      L('alpha-fav', 'https://a.xn--yia.net/', null, { name: 'AAA', favorite: true }),
      L('apex', 'https://xn--yia.net/', null, { name: 'Apex' }),
      L('blog', 'https://blog.xn--yia.net/', null, { name: 'Blog' }),
      L('vw-port', 'https://vw.xn--yia.net:8443/', null, { name: 'VW Port' }),
      L('vw-other-path', 'https://vw.xn--yia.net/admin', null, { name: 'VW Admin' }),
      L('vw-root', 'https://vw.xn--yia.net/', null, { name: 'Vaultwarden' }),
      L('vw-exact', 'https://vw.xn--yia.net/#/login', null, { name: 'Z Exact' }),
    ];
    expect(matchLogins(logins, vwTab).map((l) => l.id)).toEqual([
      'vw-exact',
      'vw-root',
      'vw-other-path',
      'vw-port',
      'alpha-fav',
      'apex',
      'blog',
    ]);
  });

  it('prefers matching path prefix over root and conflicting paths on the same host', () => {
    const adminTab = 'https://vw.xn--yia.net/admin/users';
    const logins = [
      L('other-path', 'https://vw.xn--yia.net/billing'),
      L('root', 'https://vw.xn--yia.net/'),
      L('prefix', 'https://vw.xn--yia.net/admin'),
      L('exact-path', 'https://vw.xn--yia.net/admin/users?page=2'),
      L('exact-url', 'https://vw.xn--yia.net/admin/users'),
    ];
    expect(matchLogins(logins, adminTab).map((l) => l.id)).toEqual([
      'exact-url',
      'exact-path',
      'prefix',
      'root',
      'other-path',
    ]);
  });

  it('prefers apex/www equivalent over unrelated subdomains', () => {
    const logins = [
      L('a-mail', 'https://mail.example.com/', null, { name: 'A Mail' }),
      L('apex', 'https://example.com/', null, { name: 'Z Apex' }),
    ];
    expect(matchLogins(logins, 'https://www.example.com/login').map((l) => l.id)).toEqual(['apex', 'a-mail']);
  });

  it('matches IDN unicode and punycode URIs consistently', () => {
    const punyTab = 'https://vw.xn--yia.net/login';
    const unicodeUri = 'https://vw.\u00eb.net/login'; // xn--yia -> ë? Let's verify via URL
    const expectedHost = new URL(unicodeUri).hostname;
    const logins = [
      L('other', `https://other.${expectedHost.split('.').slice(1).join('.')}/`),
      L('idn-starts', unicodeUri.slice(0, -2), UriMatchType.StartsWith),
      L('idn-base', `https://${expectedHost}/`),
    ];
    const tabForIdn = `https://${expectedHost}/login`;
    expect(matchLogins(logins, tabForIdn).map((l) => l.id)).toEqual(['idn-starts', 'idn-base', 'other']);
    expect(matchUri('https://vw.xn--yia.net/', null, punyTab)).toBeLessThan(matchUri('https://other.xn--yia.net/', null, punyTab)!);
  });
});
