import { useEffect, useState } from 'react';
import { ext } from '../shared/browser';
import type { PendingHttpAuthPrompt } from '../shared/types';
import { rpc } from './rpc';

export function HttpAuthPromptCard({
  prompt,
  onDone,
}: {
  prompt: PendingHttpAuthPrompt;
  onDone: (hasNext: boolean) => void;
}) {
  const candidates = prompt.candidates ?? [];
  const defaultChoice =
    candidates.length > 0 && !prompt.errorMessage ? candidates[0].loginId : '__custom__';

  const [choice, setChoice] = useState<string>(defaultChoice);
  const [username, setUsername] = useState(prompt.prefillUsername ?? '');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const heading = `Sign in to ${prompt.host}`;

  useEffect(() => {
    document.title = `${heading} — Vaultwarden`;
  }, [heading]);

  // Keep the MV3 service worker alive while the user interacts with the prompt.
  useEffect(() => {
    let port: chrome.runtime.Port | undefined;
    try {
      port = ext.runtime.connect({ name: 'httpauth-keepalive' });
    } catch {
      /* ignore if runtime unavailable */
    }
    return () => {
      try {
        port?.disconnect();
      } catch {
        /* ignore */
      }
    };
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const useSaved = candidates.length > 0 && choice !== '__custom__';
    const r = await rpc({
      type: 'RESOLVE_PENDING_HTTP_AUTH',
      requestId: prompt.requestId,
      decision: 'submit',
      ...(useSaved ? { loginId: choice } : { username, password }),
    });
    setBusy(false);
    if (r.ok) onDone(Boolean(r.hasNext));
    else setError(r.error ?? 'Could not submit credentials');
  };

  const resolveOther = async (decision: 'fallback' | 'cancel') => {
    setBusy(true);
    setError('');
    const r = await rpc({
      type: 'RESOLVE_PENDING_HTTP_AUTH',
      requestId: prompt.requestId,
      decision,
    });
    setBusy(false);
    onDone(Boolean(r.hasNext));
  };

  const showCustomFields = candidates.length === 0 || choice === '__custom__';

  return (
    <div className="app">
      <div className="topbar">
        <div className="title">{heading}</div>
      </div>
      <form className="content" onSubmit={submit}>
        <div className="card" style={{ marginBottom: 12 }}>
          <div className="kv">
            <span>Site</span>
            <span>{prompt.host}</span>
          </div>
          {prompt.realm && (
            <div className="kv">
              <span>Realm</span>
              <span>{prompt.realm}</span>
            </div>
          )}
        </div>

        {prompt.errorMessage && <div className="banner error">{prompt.errorMessage}</div>}

        {candidates.length > 0 && (
          <div style={{ marginBottom: 12 }}>
            <div style={{ color: 'var(--muted)', fontSize: 11, marginBottom: 6 }}>
              Saved logins
            </div>
            {candidates.map((c) => (
              <label
                key={c.loginId}
                className={`passkey-choice ${choice === c.loginId ? 'selected' : ''}`}
              >
                <input
                  type="radio"
                  name="httpauth-choice"
                  checked={choice === c.loginId}
                  onChange={() => setChoice(c.loginId)}
                />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="name">{c.name}</div>
                  <div className="sub">{c.username || '—'}</div>
                </div>
              </label>
            ))}
            <label className={`passkey-choice ${choice === '__custom__' ? 'selected' : ''}`}>
              <input
                type="radio"
                name="httpauth-choice"
                checked={choice === '__custom__'}
                onChange={() => setChoice('__custom__')}
              />
              <div style={{ minWidth: 0, flex: 1 }}>
                <div className="name">Use another username / password</div>
              </div>
            </label>
          </div>
        )}

        {showCustomFields && (
          <>
            <label className="field">
              <span>Username</span>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="off"
                autoFocus={!prompt.prefillUsername}
              />
            </label>
            <label className="field">
              <span>Password</span>
              <div className="row">
                <input
                  type={showPw ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  autoFocus={!!prompt.prefillUsername}
                />
                <button type="button" className="btn small fixed" onClick={() => setShowPw((s) => !s)}>
                  {showPw ? 'Hide' : 'Show'}
                </button>
              </div>
            </label>
          </>
        )}

        {error && <div className="banner error">{error}</div>}

        <div className="row" style={{ marginTop: 12 }}>
          <button className="btn primary" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <button
            type="button"
            className="btn small"
            disabled={busy}
            title="Dismiss Vaultwarden and use your browser's native login prompt instead"
            onClick={() => void resolveOther('fallback')}
          >
            Use browser prompt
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
