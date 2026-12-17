import { useEffect, useState } from 'react';
import { generatePassword } from '../shared/passwordGen';
import { generateTotp, parseTotpSecret } from '../shared/totp';
import { UriMatchType, type DecryptedFolder, type DecryptedLogin, type LoginInput } from '../shared/types';
import { ExtensionKvStore, Storage } from '../shared/storage';
import { rpc } from './rpc';

const storage = new Storage(new ExtensionKvStore());

const MATCH_LABELS: Array<[UriMatchType | '', string]> = [
  ['', 'Default (base domain)'],
  [UriMatchType.BaseDomain, 'Base domain'],
  [UriMatchType.Host, 'Host'],
  [UriMatchType.StartsWith, 'Starts with'],
  [UriMatchType.Exact, 'Exact'],
  [UriMatchType.RegEx, 'Regular expression'],
  [UriMatchType.Never, 'Never'],
];

export function ItemEditor({
  login, folders, currentUrl, onCancel, onSaved,
}: {
  login: DecryptedLogin | null;
  folders: DecryptedFolder[];
  currentUrl: string;
  onCancel: () => void;
  onSaved: () => void;
}) {
  const [f, setF] = useState<LoginInput>(
    login
      ? { ...login, uris: login.uris.length ? login.uris : [{ uri: '', match: null }] }
      : {
          name: '', username: '', password: '', totp: '', notes: '', folderId: null, favorite: false,
          uris: [{ uri: /^https?:/i.test(currentUrl) ? currentUrl : '', match: null }],
        },
  );
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [totpPreview, setTotpPreview] = useState('');

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      const t = parseTotpSecret(f.totp) ? await generateTotp(f.totp) : null;
      if (alive) setTotpPreview(t ? t.code : '');
    };
    void tick();
    const id = setInterval(tick, 1000);
    return () => { alive = false; clearInterval(id); };
  }, [f.totp]);

  const set = <K extends keyof LoginInput>(k: K, v: LoginInput[K]) => setF((p) => ({ ...p, [k]: v }));

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const r = await rpc({ type: 'SAVE_LOGIN', input: f });
    setBusy(false);
    if (r.ok) onSaved();
    else setError(r.error ?? 'Could not save');
  };

  const del = async () => {
    if (!login) return;
    setBusy(true);
    const r = await rpc({ type: 'DELETE_LOGIN', id: login.id });
    setBusy(false);
    if (r.ok) onSaved();
    else setError(r.error ?? 'Could not delete');
  };

  const genPw = async () => set('password', generatePassword(await storage.getGenOptions()));

  return (
    <div className="app">
      <div className="topbar">
        <button className="icon" onClick={onCancel} title="Back">←</button>
        <div className="title">{login ? 'Edit login' : 'New login'}</div>
        <label className="check" style={{ margin: 0 }}>
          <input type="checkbox" checked={f.favorite} onChange={(e) => set('favorite', e.target.checked)} /> ★
        </label>
      </div>
      <form className="content" onSubmit={save}>
        <label className="field"><span>Name</span><input value={f.name} onChange={(e) => set('name', e.target.value)} required /></label>
        <label className="field"><span>Folder</span>
          <select value={f.folderId ?? ''} onChange={(e) => set('folderId', e.target.value || null)}>
            <option value="">No folder</option>
            {folders.map((fo) => <option key={fo.id} value={fo.id}>{fo.name}</option>)}
          </select>
        </label>
        <label className="field"><span>Username</span><input value={f.username} onChange={(e) => set('username', e.target.value)} autoComplete="off" /></label>
        <label className="field"><span>Password</span>
          <div className="row">
            <input type={showPw ? 'text' : 'password'} value={f.password} onChange={(e) => set('password', e.target.value)} autoComplete="new-password" />
            <button type="button" className="btn small fixed" onClick={() => setShowPw((s) => !s)}>{showPw ? 'Hide' : 'Show'}</button>
            <button type="button" className="btn small fixed" onClick={genPw}>Generate</button>
          </div>
        </label>
        <label className="field"><span>2FA secret (Base32 or otpauth:// URI) {totpPreview && <b className="totp">· {totpPreview}</b>}</span>
          <input value={f.totp} onChange={(e) => set('totp', e.target.value)} autoComplete="off" />
        </label>
        <div className="field">
          <span style={{ color: 'var(--muted)', fontSize: 11 }}>Websites</span>
          {f.uris.map((u, i) => (
            <div className="row" key={i} style={{ marginTop: 4 }}>
              <input value={u.uri} placeholder="https://example.com" onChange={(e) => set('uris', f.uris.map((x, j) => (j === i ? { ...x, uri: e.target.value } : x)))} />
              <select className="fixed" style={{ width: 120 }} value={u.match ?? ''}
                onChange={(e) => set('uris', f.uris.map((x, j) => (j === i ? { ...x, match: e.target.value === '' ? null : Number(e.target.value) } : x)))}>
                {MATCH_LABELS.map(([v, l]) => <option key={String(v)} value={v}>{l}</option>)}
              </select>
              <button type="button" className="icon fixed" onClick={() => set('uris', f.uris.filter((_, j) => j !== i))}>✕</button>
            </div>
          ))}
          <div className="row" style={{ marginTop: 6 }}>
            <button type="button" className="btn small" onClick={() => set('uris', [...f.uris, { uri: '', match: null }])}>+ Add website</button>
            {/^https?:/i.test(currentUrl) && (
              <button type="button" className="btn small" onClick={() => set('uris', [...f.uris.filter((u) => u.uri), { uri: currentUrl, match: null }])}>Use current tab</button>
            )}
          </div>
        </div>
        {(f.fido2Credentials?.length ?? 0) > 0 && (
          <div className="field">
            <span style={{ color: 'var(--muted)', fontSize: 11 }}>Passkeys</span>
            {(f.fido2Credentials ?? []).map((pk) => (
              <div className="kv" key={pk.credentialId} style={{ alignItems: 'center', marginTop: 4 }}>
                <span style={{ color: 'var(--text)', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {pk.rpId}{pk.userName ? ` · ${pk.userName}` : ''}
                </span>
                <button
                  type="button"
                  className="icon fixed"
                  title="Remove passkey"
                  onClick={() =>
                    set(
                      'fido2Credentials',
                      (f.fido2Credentials ?? []).filter((x) => x.credentialId !== pk.credentialId),
                    )
                  }
                >
                  ✕
                </button>
              </div>
            ))}
          </div>
        )}
        <label className="field"><span>Notes</span><textarea value={f.notes} onChange={(e) => set('notes', e.target.value)} /></label>
        {error && <div className="banner error">{error}</div>}
        <div className="row">
          <button className="btn primary" disabled={busy}>{busy ? 'Saving…' : 'Save'}</button>
          <button type="button" className="btn" onClick={onCancel}>Cancel</button>
        </div>
        {login && (
          <div style={{ marginTop: 14 }}>
            {!confirmDelete ? (
              <button type="button" className="btn danger small" onClick={() => setConfirmDelete(true)}>Delete…</button>
            ) : (
              <div className="banner error">
                Move “{login.name}” to trash?
                <div className="row" style={{ marginTop: 8 }}>
                  <button type="button" className="btn danger small" onClick={del} disabled={busy}>Yes, delete</button>
                  <button type="button" className="btn small" onClick={() => setConfirmDelete(false)}>No</button>
                </div>
              </div>
            )}
          </div>
        )}
      </form>
    </div>
  );
}
