import { ext } from '../shared/browser';
import type {
  BgMessage,
  DecryptedFolder,
  DecryptedLogin,
  PendingHttpAuthPrompt,
  PendingPasskeyPrompt,
  PendingSavePrompt,
  UpdateState,
} from '../shared/types';
import type { PublicState } from '../background/sessionManager';

export interface RpcResult {
  ok: boolean;
  message?: string;
  error?: string;
  twoFactor?: boolean;
  providers?: number[];
  state?: PublicState;
  synced?: boolean;
  logins?: DecryptedLogin[];
  folders?: DecryptedFolder[];
  login?: DecryptedLogin;
  matches?: string[];
  update?: UpdateState;
  pendingSave?: PendingSavePrompt | null;
  pendingPasskey?: PendingPasskeyPrompt | null;
  pendingHttpAuth?: PendingHttpAuthPrompt | null;
  hasNext?: boolean;
  neverSaveHosts?: string[];
}

export async function rpc(msg: BgMessage): Promise<RpcResult> {
  try {
    const r = (await ext.runtime.sendMessage(msg)) as RpcResult | undefined;
    return r ?? { ok: false, error: 'No response from background worker' };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

export async function activeTabUrl(): Promise<string> {
  try {
    const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
    return tab?.url ?? '';
  } catch {
    return '';
  }
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
