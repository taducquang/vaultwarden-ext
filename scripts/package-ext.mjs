// Packages dist/chrome and dist/firefox into release zips (no dependencies) + SHA256SUMS.txt.
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';
import { CHROME_EXTENSION_ID, CHROME_UPDATE_XML_URL, buildUpdatesXml, packCrx3 } from './crx.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'dist');
const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

const crcTable = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};

function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

function zipDir(dir, overrides = {}) {
  const files = walk(dir).sort();
  const parts = [];
  const central = [];
  let offset = 0;
  const DOS_TIME = 0; // fixed timestamp (1980-01-01) => reproducible archives
  const DOS_DATE = (0 << 9) | (1 << 5) | 1;
  for (const file of files) {
    const rel = relative(dir, file).split(sep).join('/');
    const name = Buffer.from(rel, 'utf8');
    const data = overrides[rel] ?? readFileSync(file);
    const comp = deflateRawSync(data, { level: 9 });
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(8, 8); // deflate
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    parts.push(local, name, comp);

    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(20, 4);
    c.writeUInt16LE(20, 6);
    c.writeUInt16LE(0x0800, 8);
    c.writeUInt16LE(8, 10);
    c.writeUInt16LE(DOS_TIME, 12);
    c.writeUInt16LE(DOS_DATE, 14);
    c.writeUInt32LE(crc, 16);
    c.writeUInt32LE(comp.length, 20);
    c.writeUInt32LE(data.length, 24);
    c.writeUInt16LE(name.length, 28);
    c.writeUInt32LE(offset, 42);
    central.push(c, name);
    offset += local.length + name.length + comp.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, cd, end]);
}

const GITHUB_REPO = 'taducquang/vaultwarden-ext';
const sums = [];
for (const target of ['chrome', 'firefox']) {
  const dir = join(dist, target);
  if (!existsSync(join(dir, 'manifest.json'))) throw new Error(`dist/${target} missing – run npm run build first`);
  const zipName = `vaultwarden-ext-v${version}-${target}.zip`;
  const buf = zipDir(dir);
  const sha = createHash('sha256').update(buf).digest('hex');
  writeFileSync(join(dist, zipName), buf);
  sums.push(`${sha}  ${zipName}`);
  console.log(`packaged dist/${zipName} (${(buf.length / 1024).toFixed(0)} KiB)`);

  if (target === 'chrome' && process.env.CRX_PRIVATE_KEY_PEM) {
    const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'));
    const crxManifest = Buffer.from(
      JSON.stringify({ ...manifest, update_url: CHROME_UPDATE_XML_URL }, null, 2),
      'utf8',
    );
    const crxZip = zipDir(dir, { 'manifest.json': crxManifest });
    const { crx, extensionId } = packCrx3(crxZip, process.env.CRX_PRIVATE_KEY_PEM);
    if (extensionId !== CHROME_EXTENSION_ID) {
      throw new Error(`CRX key mismatch: expected ${CHROME_EXTENSION_ID}, got ${extensionId}`);
    }
    const crxName = `vaultwarden-ext-v${version}-chrome.crx`;
    const crxSha = createHash('sha256').update(crx).digest('hex');
    writeFileSync(join(dist, crxName), crx);
    sums.push(`${crxSha}  ${crxName}`);
    console.log(`packaged dist/${crxName} (${(crx.length / 1024).toFixed(0)} KiB, id=${extensionId})`);

    const xml = buildUpdatesXml({
      extensionId,
      version,
      codebaseUrl: `https://github.com/${GITHUB_REPO}/releases/download/v${version}/${crxName}`,
    });
    writeFileSync(join(dist, 'updates.xml'), xml);
    console.log('wrote dist/updates.xml');
  }

  if (target === 'firefox') {
    const xpiName = `vaultwarden-ext-v${version}-firefox.xpi`;
    writeFileSync(join(dist, xpiName), buf);
    sums.push(`${sha}  ${xpiName}`);
    console.log(`packaged dist/${xpiName} (${(buf.length / 1024).toFixed(0)} KiB)`);

    const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'));
    const gecko = manifest.browser_specific_settings?.gecko;
    if (gecko?.id) {
      const updatesManifest = {
        addons: {
          [gecko.id]: {
            updates: [
              {
                version,
                update_link: `https://github.com/${GITHUB_REPO}/releases/download/v${version}/${xpiName}`,
                update_hash: `sha256:${sha}`,
                applications: {
                  gecko: {
                    strict_min_version: gecko.strict_min_version ?? '115.0',
                  },
                },
              },
            ],
          },
        },
      };
      writeFileSync(join(dist, 'updates.json'), JSON.stringify(updatesManifest, null, 2) + '\n');
      console.log('wrote dist/updates.json');
    }
  }
}
writeFileSync(join(dist, 'SHA256SUMS.txt'), sums.join('\n') + '\n');
console.log('wrote dist/SHA256SUMS.txt');
