import { useEffect, useState } from 'react';
import type { PendingPasskeyPrompt } from '../shared/types';
import { rpc } from './rpc';

export function PasskeyPromptCard({
  prompt,
  onDone,
}: {
  prompt: PendingPasskeyPrompt;
  onDone: () => void;
}) {
  const existingLogins = prompt.existingLogins ?? [];
  const candidates = prompt.candidates ?? [];

  // Create mode state
  const [targetLoginId, setTargetLoginId] = useState<string>(prompt.defaultLoginId ?? '__new__');
  const [loginName, setLoginName] = useState(prompt.suggestedLoginName || prompt.rpName || prompt.rpId);

  // Get mode state
  const [selectedCredId, setSelectedCredId] = useState<string>(candidates[0]?.credentialId ?? '');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const heading =
    prompt.kind === 'create'
      ? `Create passkey for ${prompt.rpName || prompt.rpId}`
      : `Sign in with passkey`;

  useEffect(() => {
    document.title = `${heading} — Vaultwarden`;
  }, [heading]);

  const submitApprove = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const r = await rpc({
      type: 'RESOLVE_PENDING_PASSKEY',
      requestId: prompt.requestId,
      decision: 'approve',
      ...(prompt.kind === 'create'
        ? {
            loginId: targetLoginId === '__new__' ? null : targetLoginId,
            loginName: targetLoginId === '__new__' ? loginName : undefined,
          }
        : { credentialId: selectedCredId }),
    });
    setBusy(false);
    if (r.ok) onDone();
    else setError(r.error ?? 'Passkey operation failed');
  };

  const resolveOther = async (decision: 'fallback' | 'cancel') => {
    setBusy(true);
    setError('');
    await rpc({ type: 'RESOLVE_PENDING_PASSKEY', requestId: prompt.requestId, decision });
    setBusy(false);
    onDone();
  };

  return (
    <div className="app">
      <div className="topbar">
        <div className="title">{heading}</div>
      </div>
      <form className="content" onSubmit={submitApprove}>
        <div className="card" style={{ marginBottom: 12 }}>
          <div className="kv">
            <span>Site</span>
            <span>{prompt.rpName && prompt.rpName !== prompt.rpId ? `${prompt.rpName} (${prompt.rpId})` : prompt.rpId}</span>
          </div>
          {prompt.kind === 'create' && (
            <>
              <div className="kv">
                <span>Account</span>
                <span>{prompt.userName || prompt.userDisplayName || '—'}</span>
              </div>
              {prompt.userDisplayName && prompt.userDisplayName !== prompt.userName && (
                <div className="kv">
                  <span>Display name</span>
                  <span>{prompt.userDisplayName}</span>
                </div>
              )}
            </>
          )}
        </div>

        {prompt.kind === 'create' ? (
          <>
            {existingLogins.length > 0 && (
              <label className="field">
                <span>Save passkey to</span>
                <select value={targetLoginId} onChange={(e) => setTargetLoginId(e.target.value)}>
                  {existingLogins.map((l) => (
                    <option key={l.id} value={l.id}>
                      {l.name}{l.username ? ` (${l.username})` : ''}{l.hasPasskey ? ' · replace passkey' : ''}
                    </option>
                  ))}
                  <option value="__new__">+ Create new login item</option>
                </select>
              </label>
            )}
            {targetLoginId === '__new__' && (
              <label className="field">
                <span>New login name</span>
                <input value={loginName} onChange={(e) => setLoginName(e.target.value)} required />
              </label>
            )}
          </>
        ) : (
          <div style={{ marginBottom: 12 }}>
            <div style={{ color: 'var(--muted)', fontSize: 11, marginBottom: 6 }}>
              {candidates.length === 1 ? 'Matching passkey' : 'Choose a passkey'}
            </div>
            {candidates.map((c) => (
              <label
                key={c.credentialId}
                className={`passkey-choice ${selectedCredId === c.credentialId ? 'selected' : ''}`}
              >
                <input
                  type="radio"
                  name="passkey-choice"
                  checked={selectedCredId === c.credentialId}
                  onChange={() => setSelectedCredId(c.credentialId)}
                />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="name">{c.loginName}</div>
                  <div className="sub">{c.userName || c.userDisplayName || c.rpId}</div>
                </div>
              </label>
            ))}
          </div>
        )}

        {error && <div className="banner error">{error}</div>}

        <div className="row" style={{ marginTop: 12 }}>
          <button className="btn primary" disabled={busy}>
            {busy
              ? prompt.kind === 'create'
                ? 'Creating…'
                : 'Signing in…'
              : prompt.kind === 'create'
                ? 'Create & Save Passkey'
                : 'Sign in with Passkey'}
          </button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <button
            type="button"
            className="btn small"
            disabled={busy}
            title="Dismiss Vaultwarden and use your browser's QR code / hardware security key instead"
            onClick={() => void resolveOther('fallback')}
          >
            Use browser / security key
          </button>
          <button
            type="button"
            className="btn small fixed"
            disabled={busy}
            onClick={() => void resolveOther('cancel')}
          >
            Cancel
          </button>
        </div>
      </form>
    </div>
  );
}
