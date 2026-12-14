import { createHash, createPublicKey, createVerify, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
// @ts-expect-error plain ESM helper script
import { buildUpdatesXml, extensionIdFromSpki, packCrx3 } from '../scripts/crx.mjs';

function decodeVarint(buf: Buffer, offset: number): { value: number; next: number } {
  let value = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos++];
    value += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return { value, next: pos };
    shift += 7;
  }
  throw new Error('Truncated varint');
}

function parsePbFields(buf: Buffer): Map<number, Buffer[]> {
  const fields = new Map<number, Buffer[]>();
  let pos = 0;
  while (pos < buf.length) {
    const { value: tag, next } = decodeVarint(buf, pos);
    const fieldNum = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (wireType !== 2) throw new Error(`Unexpected wire type ${wireType}`);
    const len = decodeVarint(buf, next);
    const slice = buf.subarray(len.next, len.next + len.value);
    fields.set(fieldNum, [...(fields.get(fieldNum) ?? []), slice]);
    pos = len.next + len.value;
  }
  return fields;
}

describe('CRX3 packer & updates.xml', () => {
  it('produces a valid CRX3 archive whose RSA-SHA256 signature and crx_id verify cleanly', () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const fakeZip = Buffer.from('PK\x03\x04fake-zip-payload-for-crx3-test');

    const { crx, extensionId } = packCrx3(fakeZip, privateKey);
    expect(extensionId).toMatch(/^[a-p]{32}$/);
    expect(extensionId).toBe(extensionIdFromSpki(publicKey));

    // Verify CRX3 preamble
    expect(crx.subarray(0, 4).toString('ascii')).toBe('Cr24');
    expect(crx.readUInt32LE(4)).toBe(3);
    const headerLen = crx.readUInt32LE(8);
    const headerBuf = crx.subarray(12, 12 + headerLen);
    const zipTail = crx.subarray(12 + headerLen);
    expect(zipTail.equals(fakeZip)).toBe(true);

    // Parse CrxFileHeader protobuf
    const headerFields = parsePbFields(headerBuf);
    const proofBuf = headerFields.get(2)?.[0];
    const signedHeaderData = headerFields.get(10000)?.[0];
    expect(proofBuf).toBeDefined();
    expect(signedHeaderData).toBeDefined();

    // Parse AsymmetricKeyProof
    const proofFields = parsePbFields(proofBuf!);
    const pubDer = proofFields.get(1)![0];
    const sig = proofFields.get(2)![0];
    expect(pubDer.equals(publicKey)).toBe(true);

    // Parse SignedData and check crx_id matches first 16 bytes of SHA-256(spki)
    const signedFields = parsePbFields(signedHeaderData!);
    const crxId = signedFields.get(1)![0];
    const expectedCrxId = createHash('sha256').update(publicKey).digest().subarray(0, 16);
    expect(crxId.equals(expectedCrxId)).toBe(true);

    // Independently verify RSA-SHA256 signature using Chromium's CRX3 signed payload format
    const verifier = createVerify('RSA-SHA256');
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32LE(signedHeaderData!.length, 0);
    verifier.update(Buffer.from('CRX3 SignedData\0', 'ascii'));
    verifier.update(lenBuf);
    verifier.update(signedHeaderData!);
    verifier.update(zipTail);
    const keyObj = createPublicKey({ key: pubDer, format: 'der', type: 'spki' });
    expect(verifier.verify(keyObj, sig)).toBe(true);
  });

  it('generates standard Omaha protocol 2.0 updates.xml', () => {
    const xml = buildUpdatesXml({
      extensionId: 'bkbmfjdpdmekoophoophipnaofenbdac',
      version: '1.3.0',
      codebaseUrl: 'https://github.com/taducquang/vaultwarden-ext/releases/download/v1.3.0/vaultwarden-ext-v1.3.0-chrome.crx',
    });
    expect(xml).toContain('protocol="2.0"');
    expect(xml).toContain('appid="bkbmfjdpdmekoophoophipnaofenbdac"');
    expect(xml).toContain('version="1.3.0"');
    expect(xml).toContain('vaultwarden-ext-v1.3.0-chrome.crx');
  });
});
