import { useEffect, useState } from 'react';
import type { PendingSavePrompt } from '../shared/types';
import { rpc } from './rpc';

export function SavePromptCard({
  prompt,
  onDone,
  standalone = false,
}: {
  prompt: PendingSavePrompt;
  onDone: (saved: boolean) => void;
  standalone?: boolean;
}) {
  const [name, setName] = useState(prompt.name);
  const [username, setUsername] = useState(prompt.username);
  const [password, setPassword] = useState(prompt.password);
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const r = await rpc({
      type: 'ACCEPT_PENDING_SAVE',
      id: prompt.id,
      name,
      username,
      password,
      url: prompt.url,
    });
    setBusy(false);
    if (r.ok) onDone(true);
    else setError(r.error ?? 'Could not save login');
  };

  const dismiss = async (neverForHost: boolean) => {
    setBusy(true);
    await rpc({ type: 'DISMISS_PENDING_SAVE', id: prompt.id, neverForHost });
    setBusy(false);
    onDone(false);
  };

  const heading =
    prompt.mode === 'update'
      ? `Update password for ${prompt.host}?`
      : `Save login for ${prompt.host}?`;

  useEffect(() => {
    if (standalone) document.title = `${heading} — Vaultwarden`;
  }, [standalone, heading]);

  const form = (
    <form className={standalone ? 'content' : 'save-card'} onSubmit={save}>
      {!standalone && <div className="save-title">{heading}</div>}
      <label className="field">
        <span>Name</span>
        <input value={name} onChange={(e) => setName(e.target.value)} required />
      </label>
      <label className="field">
        <span>Username</span>
        <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
      </label>
      <label className="field">
        <span>Password</span>
        <div className="row">
          <input
            type={showPw ? 'text' : 'password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
            required
          />
          <button type="button" className="btn small fixed" onClick={() => setShowPw((s) => !s)}>
            {showPw ? 'Hide' : 'Show'}
          </button>
        </div>
      </label>
      {error && <div className="banner error">{error}</div>}
      <div className="row">
        <button className="btn small primary" disabled={busy}>
          {busy ? 'Saving…' : prompt.mode === 'update' ? 'Update' : 'Save'}
        </button>
        <button type="button" className="btn small" disabled={busy} onClick={() => void dismiss(false)}>
          Ignore
        </button>
        <button
          type="button"
          className="btn small"
          disabled={busy}
          title={`Never ask to save logins for ${prompt.host}`}
          onClick={() => void dismiss(true)}
        >
          Never
        </button>
      </div>
    </form>
  );

  if (!standalone) return form;

  return (
    <div className="app">
      <div className="topbar">
        <div className="title">{heading}</div>
      </div>
      {form}
    </div>
  );
}
