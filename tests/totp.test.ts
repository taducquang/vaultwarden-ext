import { describe, expect, it } from 'vitest';
import { base32Decode, generateTotp, parseTotpSecret } from '../src/shared/totp';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

const SECRETS = {
  SHA1: '12345678901234567890',
  SHA256: '12345678901234567890123456789012',
  SHA512: '1234567890123456789012345678901234567890123456789012345678901234',
} as const;

// RFC 6238 appendix B
const VECTORS: Array<[number, string, string, string]> = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];

describe('TOTP (RFC 6238 vectors)', () => {
  for (const [t, sha1, sha256, sha512] of VECTORS) {
    it(`t=${t}`, async () => {
      for (const [alg, expected] of [['SHA1', sha1], ['SHA256', sha256], ['SHA512', sha512]] as const) {
        const secret = base32Encode(Buffer.from(SECRETS[alg]));
        const uri = `otpauth://totp/x?secret=${secret}&digits=8&algorithm=${alg}`;
        const r = await generateTotp(uri, t * 1000);
        expect(r?.code, `${alg}@${t}`).toBe(expected);
      }
    });
  }

  it('defaults to 6 digits / 30 s / SHA-1 for a bare secret', async () => {
    const r = await generateTotp(base32Encode(Buffer.from(SECRETS.SHA1)), 59_000);
    expect(r).toEqual({ code: '287082', period: 30, remainingSeconds: 1 });
  });

  it('reports the remaining seconds in the period', async () => {
    const r = await generateTotp(base32Encode(Buffer.from(SECRETS.SHA1)), 61_000);
    expect(r!.remainingSeconds).toBe(29);
  });

  it('honours a custom period from otpauth URIs', async () => {
    const secret = base32Encode(Buffer.from(SECRETS.SHA1));
    const r = await generateTotp(`otpauth://totp/Acme:me@x.io?secret=${secret}&issuer=Acme&period=60`, 59_000);
    expect(r!.period).toBe(60);
    expect(r!.remainingSeconds).toBe(1);
  });
});

describe('secret parsing', () => {
  it('ignores spaces, hyphens, case and padding', () => {
    const a = base32Decode('JBSWY3DPEHPK3PXP');
    expect(Array.from(base32Decode('jbsw y3dp-ehpk 3pxp'))).toEqual(Array.from(a));
    expect(Array.from(base32Decode('JBSWY3DPEHPK3PXP======'))).toEqual(Array.from(a));
    expect(Buffer.from(a).toString('hex')).toBe(Buffer.from('Hello!').toString('hex') + 'deadbeef');
  });

  it('returns null for garbage', () => {
    expect(parseTotpSecret('')).toBeNull();
    expect(parseTotpSecret('not base32 !!')).toBeNull();
    expect(parseTotpSecret('otpauth://totp/x')).toBeNull();
    expect(parseTotpSecret('steam://ABCDEFG')).toBeNull();
  });
});
