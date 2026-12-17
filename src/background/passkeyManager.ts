import {
  assertPasskeyCredential,
  createPasskeyCredential,
  findMatchingPasskeys,
  hasExcludedPasskey,
  normalizeRpId,
  resolveAndValidateRpId,
  supportsEs256,
  type MatchedPasskey,
} from '../shared/passkey';
import type {
  DecryptedFido2Credential,
  DecryptedLogin,
  PasskeyBridgeReply,
  PendingPasskeyPrompt,
  SerializedPasskeyCreateOptions,
  SerializedPasskeyGetOptions,
} from '../shared/types';
import { matchLogins } from '../shared/uriMatch';
import { closePasskeyPopup, openPasskeyPopup } from './popout';
import type { SessionManager } from './sessionManager';

interface ActiveCreateRequest {
  kind: 'create';
  requestId: string;
  options: SerializedPasskeyCreateOptions;
  rpId: string;
  prompt: PendingPasskeyPrompt;
  resolve: (reply: PasskeyBridgeReply) => void;
}

interface ActiveGetRequest {
  kind: 'get';
  requestId: string;
  options: SerializedPasskeyGetOptions;
  rpId: string;
  matches: MatchedPasskey[];
  prompt: PendingPasskeyPrompt;
  resolve: (reply: PasskeyBridgeReply) => void;
}

type ActiveRequest = ActiveCreateRequest | ActiveGetRequest;

export interface PasskeyManagerDeps {
  sm: SessionManager;
  openPopup?: (requestId: string, anchorWindowId?: number) => Promise<boolean>;
  closePopup?: () => Promise<void>;
  onSaved?: (tabId?: number, url?: string) => void;
}

function trustedOriginFromSender(senderUrl: string | undefined, claimedOrigin: string): string {
  if (senderUrl) {
    try {
      return new URL(senderUrl).origin;
    } catch {
      /* fallback */
    }
  }
  return claimedOrigin;
}

function sameSiteForCreate(login: DecryptedLogin, rpId: string, origin: string): boolean {
  const normRp = normalizeRpId(rpId);
  const byUri = matchLogins([login], origin).length > 0;
  if (byUri) return true;
  return (login.fido2Credentials ?? []).some((c) => normalizeRpId(c.rpId) === normRp);
}

export class PasskeyManager {
  private active: ActiveRequest | null = null;
  private openPopup: (requestId: string, anchorWindowId?: number) => Promise<boolean>;
  private closePopup: () => Promise<void>;

  constructor(private deps: PasskeyManagerDeps) {
    this.openPopup = deps.openPopup ?? openPasskeyPopup;
    this.closePopup = deps.closePopup ?? closePasskeyPopup;
  }

  getPendingPrompt(): PendingPasskeyPrompt | null {
    return this.active?.prompt ?? null;
  }

  private settleActive(reply: PasskeyBridgeReply) {
    const cur = this.active;
    if (!cur) return;
    this.active = null;
    cur.resolve(reply);
  }

  async abort(requestId?: string): Promise<void> {
    if (!this.active) return;
    if (requestId && this.active.requestId !== requestId) return;
    this.settleActive({ action: 'error', name: 'AbortError', message: 'The operation was aborted.' });
    await this.closePopup();
  }

  async handlePopupWindowClosed(): Promise<void> {
    if (!this.active) return;
    this.settleActive({ action: 'error', name: 'NotAllowedError', message: 'Passkey request cancelled.' });
  }

  async handleCreate(
    requestId: string,
    rawOptions: SerializedPasskeyCreateOptions,
    sender?: { url?: string; tab?: { id?: number; windowId?: number; url?: string } },
  ): Promise<PasskeyBridgeReply> {
    await this.deps.sm.hydrate();
    if (!this.deps.sm.isUnlocked()) return { action: 'fallback' };

    const origin = trustedOriginFromSender(sender?.url, rawOptions.origin);
    const options: SerializedPasskeyCreateOptions = { ...rawOptions, origin };
    const rpId = resolveAndValidateRpId(origin, options.rp.id);
    if (!rpId || !supportsEs256(options.pubKeyCredParams)) {
      return { action: 'fallback' };
    }

    const logins = this.deps.sm.getLogins();
    if (hasExcludedPasskey(logins, rpId, options.excludeCredentialIds)) {
      return {
        action: 'error',
        name: 'InvalidStateError',
        message: 'A passkey for this account already exists in Vaultwarden.',
      };
    }

    // Cancel any stale active passkey prompt before opening a new one.
    if (this.active) {
      this.settleActive({ action: 'error', name: 'AbortError', message: 'Superseded by a newer passkey request.' });
    }

    const userName = (options.user.name || '').trim();
    const userLower = userName.toLowerCase();
    const siteLogins = logins.filter((l) => sameSiteForCreate(l, rpId, origin));
    const exactUserLogin = userLower
      ? siteLogins.find((l) => l.username.trim().toLowerCase() === userLower)
      : undefined;
    const defaultLoginId = exactUserLogin?.id ?? (siteLogins.length === 1 ? siteLogins[0].id : null);

    const prompt: PendingPasskeyPrompt = {
      requestId,
      kind: 'create',
      rpId,
      rpName: options.rp.name || rpId,
      origin,
      userName,
      userDisplayName: options.user.displayName || userName,
      suggestedLoginName: options.rp.name || rpId,
      existingLogins: siteLogins.map((l) => ({
        id: l.id,
        name: l.name,
        username: l.username,
        hasPasskey: (l.fido2Credentials?.length ?? 0) > 0,
      })),
      defaultLoginId,
      at: Date.now(),
    };

    const replyPromise = new Promise<PasskeyBridgeReply>((resolve) => {
      this.active = { kind: 'create', requestId, options, rpId, prompt, resolve };
    });

    const opened = await this.openPopup(requestId, sender?.tab?.windowId);
    if (!opened) {
      this.settleActive({ action: 'fallback' });
    }
    return replyPromise;
  }

  async handleGet(
    requestId: string,
    rawOptions: SerializedPasskeyGetOptions,
    sender?: { url?: string; tab?: { id?: number; windowId?: number; url?: string } },
  ): Promise<PasskeyBridgeReply> {
    await this.deps.sm.hydrate();
    if (!this.deps.sm.isUnlocked()) return { action: 'fallback' };
    // Never interrupt page load with a popup for passive conditional mediation autofill.
    if (rawOptions.mediation === 'conditional') return { action: 'fallback' };

    const origin = trustedOriginFromSender(sender?.url, rawOptions.origin);
    const options: SerializedPasskeyGetOptions = { ...rawOptions, origin };
    const rpId = resolveAndValidateRpId(origin, options.rpId);
    if (!rpId) return { action: 'fallback' };

    const matches = findMatchingPasskeys(this.deps.sm.getLogins(), rpId, options.allowCredentialIds);
    if (matches.length === 0) return { action: 'fallback' };

    if (this.active) {
      this.settleActive({ action: 'error', name: 'AbortError', message: 'Superseded by a newer passkey request.' });
    }

    const prompt: PendingPasskeyPrompt = {
      requestId,
      kind: 'get',
      rpId,
      rpName: matches[0].credential.rpName || rpId,
      origin,
      candidates: matches.map((m) => ({
        loginId: m.login.id,
        loginName: m.login.name,
        credentialId: m.credential.credentialId,
        rpId: m.credential.rpId,
        userName: m.credential.userName || m.login.username,
        userDisplayName: m.credential.userDisplayName || m.credential.userName || m.login.username,
      })),
      at: Date.now(),
    };

    const replyPromise = new Promise<PasskeyBridgeReply>((resolve) => {
      this.active = { kind: 'get', requestId, options, rpId, matches, prompt, resolve };
    });

    const opened = await this.openPopup(requestId, sender?.tab?.windowId);
    if (!opened) {
      this.settleActive({ action: 'fallback' });
    }
    return replyPromise;
  }

  async resolveDecision(args: {
    requestId: string;
    decision: 'approve' | 'fallback' | 'cancel';
    loginId?: string | null;
    loginName?: string;
    credentialId?: string;
  }): Promise<{ ok: boolean; error?: string }> {
    const cur = this.active;
    if (!cur || cur.requestId !== args.requestId) {
      return { ok: false, error: 'Passkey request expired' };
    }

    if (args.decision === 'fallback') {
      this.settleActive({ action: 'fallback' });
      await this.closePopup();
      return { ok: true };
    }
    if (args.decision === 'cancel') {
      this.settleActive({ action: 'error', name: 'NotAllowedError', message: 'The operation was cancelled.' });
      await this.closePopup();
      return { ok: true };
    }

    if (cur.kind === 'create') {
      try {
        const { credential, result } = await createPasskeyCredential(cur.options);
        await this.persistCreatedCredential(credential, cur.options, args.loginId ?? null, args.loginName);
        this.settleActive({ action: 'resolved', kind: 'create', data: result });
        await this.closePopup();
        this.deps.onSaved?.();
        return { ok: true };
      } catch (e) {
        return { ok: false, error: e instanceof Error ? e.message : 'Could not create passkey' };
      }
    }

    // cur.kind === 'get'
    try {
      const chosen =
        (args.credentialId
          ? cur.matches.find((m) => m.credential.credentialId === args.credentialId)
          : cur.matches[0]) ?? cur.matches[0];
      if (!chosen) throw new Error('Selected passkey not found');
      const result = await assertPasskeyCredential(cur.options, chosen.credential);
      this.settleActive({ action: 'resolved', kind: 'get', data: result });
      await this.closePopup();
      this.deps.onSaved?.();
      return { ok: true };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : 'Could not sign in with passkey' };
    }
  }

  private async persistCreatedCredential(
    credential: DecryptedFido2Credential,
    options: SerializedPasskeyCreateOptions,
    loginId: string | null,
    loginName?: string,
  ): Promise<void> {
    const existing = loginId ? this.deps.sm.getLogin(loginId) : undefined;
    if (existing) {
      const kept = (existing.fido2Credentials ?? []).filter(
        (c) => !(normalizeRpId(c.rpId) === normalizeRpId(credential.rpId) && c.userHandle === credential.userHandle),
      );
      const hasOriginUri = existing.uris.some((u) => {
        try {
          return new URL(u.uri).origin === options.origin;
        } catch {
          return false;
        }
      });
      await this.deps.sm.saveLogin({
        id: existing.id,
        name: existing.name,
        username: existing.username || credential.userName,
        password: existing.password,
        totp: existing.totp,
        notes: existing.notes,
        uris: hasOriginUri ? existing.uris : [...existing.uris, { uri: options.origin, match: null }],
        fido2Credentials: [...kept, credential],
        folderId: existing.folderId,
        favorite: existing.favorite,
      });
      return;
    }

    await this.deps.sm.saveLogin({
      name: (loginName ?? '').trim() || credential.rpName || credential.rpId,
      username: credential.userName,
      password: '',
      totp: '',
      notes: '',
      uris: [{ uri: options.origin, match: null }],
      fido2Credentials: [credential],
      folderId: null,
      favorite: false,
    });
  }
}
