export type Target = 'chrome' | 'firefox';

export function buildManifest(target: Target, version: string): Record<string, unknown> {
  const base: Record<string, unknown> = {
    manifest_version: 3,
    name: 'Vaultwarden Ext',
    version,
    description:
      'A clean Vaultwarden/Bitwarden client: stays unlocked, never injects page overlays, right-click autofill and keyboard shortcuts.',
    icons: {
      16: 'icons/icon16.png',
      32: 'icons/icon32.png',
      48: 'icons/icon48.png',
      128: 'icons/icon128.png',
    },
    action: {
      default_title: 'Vaultwarden',
      default_popup: 'popup/index.html',
      default_icon: {
        16: 'icons/icon16.png',
        32: 'icons/icon32.png',
      },
    },
    permissions: [
      'storage',
      'activeTab',
      'contextMenus',
      'scripting',
      'alarms',
      'clipboardWrite',
      'notifications',
      'webRequest',
      'webRequestAuthProvider',
    ],
    host_permissions: ['http://*/*', 'https://*/*'],
    content_scripts: [
      {
        matches: ['http://*/*', 'https://*/*'],
        js: ['content.js'],
        run_at: 'document_start',
        all_frames: true,
      },
      {
        matches: ['http://*/*', 'https://*/*'],
        js: ['passkey.js'],
        run_at: 'document_start',
        all_frames: true,
        world: 'MAIN',
      },
    ],
    commands: {
      'autofill-login': {
        suggested_key: { default: 'Ctrl+Shift+L', mac: 'Command+Shift+L' },
        description: 'Autofill login (press again to cycle matches)',
      },
      'generate-password': {
        suggested_key: { default: 'Alt+Shift+G' },
        description: 'Generate a password and fill/copy it',
      },
      'fill-totp': {
        suggested_key: { default: 'Alt+Shift+T' },
        description: 'Fill the 2FA code for this site',
      },
      _execute_action: {
        suggested_key: { default: 'Alt+Shift+V' },
        description: 'Open Vaultwarden',
      },
    },
  };

  if (target === 'chrome') {
    base.background = { service_worker: 'background.js' };
    base.minimum_chrome_version = '111';
  } else {
    base.background = { scripts: ['background.js'] };
    base.browser_specific_settings = {
      gecko: {
        id: 'vaultwarden-clean@taducquang.dev',
        strict_min_version: '128.0',
        update_url: 'https://github.com/taducquang/vaultwarden-ext/releases/latest/download/updates.json',
        data_collection_permissions: { required: ['none'] },
      },
    };
  }
  return base;
}
