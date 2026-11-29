// Pure-Node PNG icon generator (shield + keyhole), no dependencies.
import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'assets', 'icons');

const crcTable = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

// signed coverage of the shield shape at normalized coords (0..1)
function inShield(x, y) {
  // top flat edge with rounded shoulders, tapering to a point at bottom
  if (y < 0.08 || y > 0.94) return false;
  const half = y < 0.5 ? 0.38 : 0.38 * (1 - (y - 0.5) / 0.44);
  return Math.abs(x - 0.5) <= half;
}
function inKeyhole(x, y) {
  const dx = x - 0.5;
  const dy = y - 0.4;
  if (dx * dx + dy * dy <= 0.09 * 0.09) return true; // circle
  return Math.abs(dx) <= 0.035 && y >= 0.4 && y <= 0.66; // stem
}

function render(size) {
  const SS = 4; // supersampling
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let py = 0; py < size; py++) {
    raw[py * (size * 4 + 1)] = 0;
    for (let px = 0; px < size; px++) {
      let shield = 0;
      let hole = 0;
      for (let sy = 0; sy < SS; sy++) {
        for (let sx = 0; sx < SS; sx++) {
          const x = (px + (sx + 0.5) / SS) / size;
          const y = (py + (sy + 0.5) / SS) / size;
          if (inShield(x, y)) {
            shield++;
            if (inKeyhole(x, y)) hole++;
          }
        }
      }
      const total = SS * SS;
      const a = shield / total;
      const h = shield ? hole / shield : 0;
      // gradient from #6a9bff (top) to #3d5fe0 (bottom); keyhole white
      const t = py / size;
      const r = Math.round((106 + (61 - 106) * t) * (1 - h) + 255 * h);
      const g = Math.round((155 + (95 - 155) * t) * (1 - h) + 255 * h);
      const b = Math.round((255 + (224 - 255) * t) * (1 - h) + 255 * h);
      const o = py * (size * 4 + 1) + 1 + px * 4;
      raw[o] = r;
      raw[o + 1] = g;
      raw[o + 2] = b;
      raw[o + 3] = Math.round(a * 255);
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

mkdirSync(outDir, { recursive: true });
for (const s of [16, 32, 48, 128]) {
  writeFileSync(join(outDir, `icon${s}.png`), render(s));
}
console.log('icons generated in', outDir);
