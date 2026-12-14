import { ext } from '../shared/browser';
import { runAction, type ActionDeps } from './tabActions';

async function activeTab(): Promise<chrome.tabs.Tab | null> {
  const [tab] = await ext.tabs.query({ active: true, lastFocusedWindow: true });
  return tab ?? null;
}

export function registerCommands(deps: ActionDeps) {
  ext.commands.onCommand.addListener((command) => {
    void (async () => {
      const tab = await activeTab();
      if (!tab?.id) return;
      const target = { tabId: tab.id, url: tab.url ?? '' };
      switch (command) {
        case 'autofill-login':
          await runAction(deps, 'AUTOFILL_LOGIN', target, { allowCycle: true });
          break;
        case 'generate-password':
          await runAction(deps, 'GENERATE_FILL', target);
          break;
        case 'fill-totp':
          await runAction(deps, 'FILL_TOTP', target);
          break;
      }
    })();
  });
}
