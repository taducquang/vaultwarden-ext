import { ext } from '../shared/browser';
import { matchLogins } from '../shared/uriMatch';
import { runAction, type ActionDeps } from './tabActions';

const CYCLE_RESET_MS = 10_000;
const cycle = new Map<string, { index: number; at: number }>();

async function activeTab(): Promise<chrome.tabs.Tab | null> {
  const [tab] = await ext.tabs.query({ active: true, lastFocusedWindow: true });
  return tab ?? null;
}

function origin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return url;
  }
}

export function registerCommands(deps: ActionDeps) {
  ext.commands.onCommand.addListener((command) => {
    void (async () => {
      const tab = await activeTab();
      if (!tab?.id) return;
      const target = { tabId: tab.id, url: tab.url ?? '' };
      switch (command) {
        case 'autofill-login': {
          await deps.sm.hydrate();
          const count = matchLogins(deps.sm.getLogins(), target.url).length;
          const key = `${tab.id}|${origin(target.url)}`;
          const prev = cycle.get(key);
          const now = Date.now();
          // Repeated press within a short window cycles through multiple matches.
          const index = prev && now - prev.at < CYCLE_RESET_MS && count > 0 ? (prev.index + 1) % count : 0;
          cycle.set(key, { index, at: now });
          await runAction(deps, 'AUTOFILL_LOGIN', target, { index });
          break;
        }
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
