// Builds dist/chrome and dist/firefox.
import { build as esbuild } from 'esbuild';
import { build as viteBuild } from 'vite';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'dist');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const arg = process.argv[2];
const targets = arg ? [arg] : ['chrome', 'firefox'];

// 1. icons
if (!existsSync(join(root, 'assets', 'icons', 'icon128.png'))) {
  spawnSync(process.execPath, [join(root, 'scripts', 'generate-icons.mjs')], { stdio: 'inherit' });
}

// 2. popup (vite)
await viteBuild({ configFile: join(root, 'vite.config.ts'), logLevel: 'warn' });

// 3. background + content + MAIN-world passkey bridge: single-file IIFE bundles (built with vite/rollup lib mode)
for (const [entry, file] of [
  ['src/background/index.ts', 'background.js'],
  ['src/content/index.ts', 'content.js'],
  ['src/content/passkeyMain.ts', 'passkey.js'],
]) {
  await viteBuild({
    configFile: false,
    root,
    publicDir: false,
    logLevel: 'warn',
    build: {
      outDir: join(dist, 'tmp'),
      emptyOutDir: false,
      minify: false,
      target: 'es2022',
      lib: { entry: join(root, entry), name: 'vwExt', formats: ['iife'], fileName: () => file },
    },
  });
}
// 4. manifests (compile the TS manifest builder with esbuild first)
await esbuild({
  entryPoints: [join(root, 'src/manifest.base.ts')],
  outfile: join(dist, 'tmp', 'manifest.base.mjs'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  logLevel: 'warning',
});
const { buildManifest } = await import(`file://${join(dist, 'tmp', 'manifest.base.mjs').replace(/\\/g, '/')}`);

for (const target of targets) {
  const out = join(dist, target);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync(join(dist, 'popup-tmp'), join(out, 'popup'), { recursive: true });
  cpSync(join(root, 'assets', 'icons'), join(out, 'icons'), { recursive: true });
  cpSync(join(dist, 'tmp', 'background.js'), join(out, 'background.js'));
  cpSync(join(dist, 'tmp', 'content.js'), join(out, 'content.js'));
  cpSync(join(dist, 'tmp', 'passkey.js'), join(out, 'passkey.js'));
  writeFileSync(join(out, 'manifest.json'), JSON.stringify(buildManifest(target, pkg.version), null, 2));
  console.log(`built dist/${target}`);
}
rmSync(join(dist, 'tmp'), { recursive: true, force: true });
rmSync(join(dist, 'popup-tmp'), { recursive: true, force: true });

