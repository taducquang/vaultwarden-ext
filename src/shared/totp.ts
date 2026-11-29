const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('Invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export interface TotpParams {
  secret: Uint8Array;
  digits: number;
  period: number;
  algorithm: 'SHA-1' | 'SHA-256' | 'SHA-512';
}

export function parseTotpSecret(input: string): TotpParams | null {
  const s = input.trim();
  if (!s) return null;
  let secretStr = s;
  let digits = 6;
  let period = 30;
  let algorithm: TotpParams['algorithm'] = 'SHA-1';
  if (/^otpauth:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      secretStr = u.searchParams.get('secret') ?? '';
      const d = Number(u.searchParams.get('digits'));
      if (d >= 6 && d <= 10) digits = d;
      const p = Number(u.searchParams.get('period'));
      if (p > 0) period = p;
      const a = (u.searchParams.get('algorithm') ?? '').toUpperCase();
      if (a === 'SHA256') algorithm = 'SHA-256';
      else if (a === 'SHA512') algorithm = 'SHA-512';
    } catch {
      return null;
    }
  } else if (/^steam:\/\//i.test(s)) {
    return null;
  }
  try {
    const secret = base32Decode(secretStr);
    if (secret.length === 0) return null;
    return { secret, digits, period, algorithm };
  } catch {
    return null;
  }
}

export async function hotp(
  secret: Uint8Array,
  counter: number,
  digits: number,
  algorithm: TotpParams['algorithm'],
): Promise<string> {
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    new Uint8Array(secret) as Uint8Array<ArrayBuffer>,
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, buf));
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  const mod = 10 ** digits;
  return String(bin % mod).padStart(digits, '0');
}

export interface TotpResult {
  code: string;
  period: number;
  remainingSeconds: number;
}

export async function generateTotp(input: string, nowMs: number = Date.now()): Promise<TotpResult | null> {
  const p = parseTotpSecret(input);
  if (!p) return null;
  const seconds = Math.floor(nowMs / 1000);
  const counter = Math.floor(seconds / p.period);
  const code = await hotp(p.secret, counter, p.digits, p.algorithm);
  return { code, period: p.period, remainingSeconds: p.period - (seconds % p.period) };
}
