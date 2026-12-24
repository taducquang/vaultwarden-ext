import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';

const root = join(__dirname, '..');
const read = (target: string) => JSON.parse(readFileSync(join(root, 'dist', target, 'manifest.json'), 'utf8'));

beforeAll(() => {
  if (!existsSync(join(root, 'dist', 'chrome', 'manifest.json')) || !existsSync(join(root, 'dist', 'firefox', 'manifest.json'))) {
    execFileSync(process.execPath, [join(root, 'scripts', 'build-ext.mjs')], { cwd: root, stdio: 'inherit' });
  }
}, 120_000);

function referencedFiles(m: Record<string, any>): string[] {
  const files: string[] = [];
  files.push(...Object.values<string>(m.icons));
  files.push(m.action.default_popup, ...Object.values<string>(m.action.default_icon));
  for (const cs of m.content_scripts) files.push(...cs.js);
  if (m.background.service_worker) files.push(m.background.service_worker);
  if (m.background.scripts) files.push(...m.background.scripts);
  return files;
}

describe.each(['chrome', 'firefox'] as const)('%s build', (target) => {
  const m = read(target);

  it('is MV3 and every referenced file exists', () => {
    expect(m.manifest_version).toBe(3);
    for (const f of referencedFiles(m)) expect(existsSync(join(root, 'dist', target, f)), f).toBe(true);
  });

  it('declares at most 4 suggested shortcuts, all with descriptions', () => {
    const entries = Object.entries<any>(m.commands);
    expect(entries.length).toBeLessThanOrEqual(4);
    expect(Object.keys(m.commands)).toEqual(expect.arrayContaining(['autofill-login', 'generate-password', 'fill-totp', '_execute_action']));
    for (const [, c] of entries) expect(c.description).toBeTruthy();
  });

  it('has the needed permissions', () => {
    expect(m.permissions).toEqual(
      expect.arrayContaining([
        'storage',
        'contextMenus',
        'scripting',
        'alarms',
        'activeTab',
        'webRequest',
        'webRequestAuthProvider',
      ]),
    );
  });

  it('popup html references only files that were built', () => {
    const html = readFileSync(join(root, 'dist', target, m.action.default_popup), 'utf8');
    const refs = [...html.matchAll(/(?:src|href)="\.\/([^"]+)"/g)].map((x) => x[1]);
    expect(refs.length).toBeGreaterThan(0);
    for (const r of refs) expect(existsSync(join(root, 'dist', target, 'popup', r)), r).toBe(true);
  });

  it('background, content, and passkey bundles are self-contained (no module imports)', () => {
    for (const f of ['background.js', 'content.js', 'passkey.js']) {
      const src = readFileSync(join(root, 'dist', target, f), 'utf8');
      expect(src).not.toMatch(/^\s*import\s/m);
      expect(src).not.toMatch(/\brequire\(/);
    }
  });

  it('content and passkey bundles never create page elements apart from the clipboard fallback', () => {
    const contentSrc = readFileSync(join(root, 'dist', target, 'content.js'), 'utf8');
    expect(contentSrc.match(/createElement\(/g) ?? []).toHaveLength(1);
    const passkeySrc = readFileSync(join(root, 'dist', target, 'passkey.js'), 'utf8');
    expect(passkeySrc.match(/createElement\(/g) ?? []).toHaveLength(0);
  });

  it('registers the MAIN-world passkey bridge at document_start', () => {
    const mainScript = m.content_scripts.find((cs: any) => cs.js?.includes('passkey.js'));
    expect(mainScript).toBeDefined();
    expect(mainScript.world).toBe('MAIN');
    expect(mainScript.run_at).toBe('document_start');
  });
});

describe('browser specifics', () => {
  it('chrome uses a service worker (and no `scripts` or self-hosted `update_url`)', () => {
    const m = read('chrome');
    expect(m.background.service_worker).toBe('background.js');
    expect(m.background.scripts).toBeUndefined();
    expect(m.browser_specific_settings).toBeUndefined();
    expect(m.update_url).toBeUndefined();
  });
  it('firefox uses event-page scripts plus a gecko id and GitHub update_url', () => {
    const m = read('firefox');
    expect(m.background.scripts).toEqual(['background.js']);
    expect(m.background.service_worker).toBeUndefined();
    expect(m.browser_specific_settings.gecko.id).toMatch(/@/);
    expect(m.browser_specific_settings.gecko.update_url).toMatch(/^https:\/\/github\.com\/.*\/updates\.json$/);
  });
});
