import { ext } from '../shared/browser';
import { matchLogins } from '../shared/uriMatch';
import type { ContentAction } from '../shared/types';
import { runAction, type ActionDeps } from './tabActions';

const ROOT = 'vw-root';
const MAX_MATCHES = 10;
const SEP = '|';

type MenuItem = chrome.contextMenus.CreateProperties;

const ACTIONS_FOR_LOGIN: Array<{ action: ContentAction; title: string; needsTotp?: boolean }> = [
  { action: 'AUTOFILL_LOGIN', title: 'Autofill login' },
  { action: 'FILL_USERNAME', title: 'Fill username' },
  { action: 'FILL_PASSWORD', title: 'Fill password' },
  { action: 'FILL_TOTP', title: 'Fill 2FA code', needsTotp: true },
  { action: 'COPY_TOTP', title: 'Copy 2FA code', needsTotp: true },
];

const ALL_CONTEXTS = ['all'] as unknown as chrome.contextMenus.ContextType[];

function create(props: MenuItem): Promise<void> {
  return new Promise((resolve) => {
    ext.contextMenus.create(props, () => {
      void ext.runtime.lastError; // swallow
      resolve();
    });
  });
}

let queue: Promise<void> = Promise.resolve();

/** Serialised so rapid tab events can never race removeAll()/create() into duplicate-id errors. */
export function rebuildContextMenu(deps: ActionDeps, url: string | undefined): Promise<void> {
  queue = queue.then(() => doRebuild(deps, url)).catch(() => undefined);
  return queue;
}

async function doRebuild(deps: ActionDeps, url: string | undefined) {
  await deps.sm.hydrate();
  await ext.contextMenus.removeAll();
  await create({ id: ROOT, title: 'Vaultwarden', contexts: ALL_CONTEXTS });

  if (!deps.sm.isUnlocked()) {
    await create({ id: `vw${SEP}OPEN`, parentId: ROOT, title: 'Sign in to Vaultwarden…', contexts: ALL_CONTEXTS });
    return;
  }

  const matches = url ? matchLogins(deps.sm.getLogins(), url).slice(0, MAX_MATCHES) : [];
  if (matches.length === 0) {
    await create({ id: `vw${SEP}NONE`, parentId: ROOT, title: 'No logins for this site', enabled: false, contexts: ALL_CONTEXTS });
  } else if (matches.length === 1) {
    const l = matches[0];
    for (const a of ACTIONS_FOR_LOGIN) {
      if (a.needsTotp && !l.totp) continue;
      const title = a.action === 'AUTOFILL_LOGIN' ? `Autofill “${l.name}”` : a.title;
      await create({ id: `vw${SEP}${a.action}${SEP}${l.id}`, parentId: ROOT, title, contexts: ALL_CONTEXTS });
    }
  } else {
    for (const l of matches) {
      const sub = `vw${SEP}SUB${SEP}${l.id}`;
      const label = l.username ? `${l.name} (${l.username})` : l.name;
      await create({ id: sub, parentId: ROOT, title: label, contexts: ALL_CONTEXTS });
      for (const a of ACTIONS_FOR_LOGIN) {
        if (a.needsTotp && !l.totp) continue;
        await create({ id: `vw${SEP}${a.action}${SEP}${l.id}`, parentId: sub, title: a.title, contexts: ALL_CONTEXTS });
      }
    }
  }

  await create({ id: `vw${SEP}SEP1`, parentId: ROOT, type: 'separator', contexts: ALL_CONTEXTS });
  await create({ id: `vw${SEP}GENERATE_FILL`, parentId: ROOT, title: 'Generate & fill password', contexts: ALL_CONTEXTS });
  await create({ id: `vw${SEP}GENERATE_COPY`, parentId: ROOT, title: 'Generate & copy password', contexts: ALL_CONTEXTS });
  await create({ id: `vw${SEP}SEP2`, parentId: ROOT, type: 'separator', contexts: ALL_CONTEXTS });
  await create({ id: `vw${SEP}SYNC`, parentId: ROOT, title: 'Sync vault now', contexts: ALL_CONTEXTS });
}

export function registerContextMenuClicks(deps: ActionDeps) {
  ext.contextMenus.onClicked.addListener((info, tab) => {
    const id = String(info.menuItemId);
    if (!id.startsWith(`vw${SEP}`)) return;
    const [, action, loginId] = id.split(SEP);
    void (async () => {
      if (action === 'OPEN') {
        try {
          await ext.action.openPopup();
        } catch {
          /* ignore */
        }
        return;
      }
      if (action === 'SYNC') {
        try {
          await deps.sm.sync();
        } catch {
          /* surfaced via badge/popup state */
        }
        return;
      }
      if (!tab?.id) return;
      const url = info.frameUrl && action !== 'AUTOFILL_LOGIN' ? tab.url ?? info.frameUrl : tab.url ?? info.pageUrl ?? '';
      const fieldSpecific = action !== 'AUTOFILL_LOGIN';
      await runAction(
        deps,
        action as ContentAction,
        { tabId: tab.id, url, frameId: fieldSpecific ? info.frameId : undefined },
        { loginId, fromContextMenu: fieldSpecific },
      );
    })();
  });
}
