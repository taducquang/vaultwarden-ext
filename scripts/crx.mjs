// Zero-dependency CRX3 packer + Chromium Omaha updates.xml generator.
import { createHash, createPrivateKey, createPublicKey, createSign } from 'node:crypto';

export const CHROME_EXTENSION_ID = 'bkbmfjdpdmekoophoophipnaofenbdac';
export const CHROME_UPDATE_XML_URL =
  'https://github.com/taducquang/vaultwarden-ext/releases/latest/download/updates.xml';

function encodeVarint(n) {
  const out = [];
  let v = n >>> 0;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return Buffer.from(out);
}

function pbBytes(fieldNum, buf) {
  return Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(buf.length), buf]);
}

export function extensionIdFromSpki(spkiDer) {
  const digest = createHash('sha256').update(spkiDer).digest();
  let id = '';
  for (let i = 0; i < 16; i++) {
    id += String.fromCharCode(97 + (digest[i] >> 4));
    id += String.fromCharCode(97 + (digest[i] & 0x0f));
  }
  return id;
}

/**
 * Packs a Chromium CRX3 binary from a ZIP buffer and an RSA private key (PEM).
 * Matches Chromium's components/crx_file/crx3.proto & crx_verifier.cc format.
 */
export function packCrx3(zipBuf, privateKeyPem) {
  const privKey = createPrivateKey(privateKeyPem);
  const pubKey = createPublicKey(privKey);
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  const crxIdBytes = createHash('sha256').update(spkiDer).digest().subarray(0, 16);
  const extensionId = extensionIdFromSpki(spkiDer);

  // SignedData { bytes crx_id = 1; }
  const signedHeaderData = pbBytes(1, crxIdBytes);

  // Signed payload: "CRX3 SignedData\0" + uint32le(len(signedHeaderData)) + signedHeaderData + zipBuf
  const prefix = Buffer.from('CRX3 SignedData\0', 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32LE(signedHeaderData.length, 0);

  const signer = createSign('RSA-SHA256');
  signer.update(prefix);
  signer.update(lenBuf);
  signer.update(signedHeaderData);
  signer.update(zipBuf);
  const signature = signer.sign(privKey);

  // AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
  const proof = Buffer.concat([pbBytes(1, spkiDer), pbBytes(2, signature)]);

  // CrxFileHeader { repeated AsymmetricKeyProof sha256_with_rsa = 2; bytes signed_header_data = 10000; }
  const header = Buffer.concat([pbBytes(2, proof), pbBytes(10000, signedHeaderData)]);

  const preamble = Buffer.alloc(12);
  preamble.write('Cr24', 0, 'ascii');
  preamble.writeUInt32LE(3, 4);
  preamble.writeUInt32LE(header.length, 8);

  return {
    crx: Buffer.concat([preamble, header, zipBuf]),
    extensionId,
    spkiDer,
  };
}

export function buildUpdatesXml({ extensionId, version, codebaseUrl }) {
  return (
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">\n` +
    `  <app appid="${extensionId}">\n` +
    `    <updatecheck codebase="${codebaseUrl}" version="${version}" />\n` +
    `  </app>\n` +
    `</gupdate>\n`
  );
}
