import { useEffect, useMemo, useState } from 'react';
import type { PublicState } from '../background/sessionManager';
import { generateTotp, type TotpResult } from '../shared/totp';
import { matchLogins } from '../shared/uriMatch';
import type { DecryptedFolder, DecryptedLogin } from '../shared/types';
import { copyText, rpc } from './rpc';

function useTotp(secret: string): TotpResult | null {
  const [r, setR] = useState<TotpResult | null>(null);
  useEffect(() => {
    if (!secret) return;
    let alive = true;
    const tick = async () => {
      const t = await generateTotp(secret);
      if (alive) setR(t);
    };
    void tick();
    const id = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [secret]);
  return secret ? r : null;
}

function Ring({ remaining, period }: { remaining: number; period: number }) {
  const r = 7;
  const c = 2 * Math.PI * r;
  return (
    <svg className="ring" viewBox="0 0 18 18">
      <circle cx="9" cy="9" r={r} fill="none" stroke="var(--border)" strokeWidth="2" />
      <circle
        cx="9" cy="9" r={r} fill="none" stroke="var(--ok)" strokeWidth="2"
        strokeDasharray={c} strokeDashoffset={c * (1 - remaining / period)}
        transform="rotate(-90 9 9)"
      />
    </svg>
  );
}

function Item({
  login, match, onEdit, toast,
}: { login: DecryptedLogin; match: boolean; onEdit: () => void; toast: (m: string) => void }) {
  const totp = useTotp(login.totp);
  const copy = async (text: string, what: string) => toast((await copyText(text)) ? `${what} copied` : 'Copy failed');
  const act = async (action: 'AUTOFILL_LOGIN' | 'FILL_TOTP') => {
    const r = await rpc({ type: 'ACTION_ON_TAB', action, loginId: login.id });
    toast(r.ok ? 'Filled' : 'Nothing to fill on this page');
    if (r.ok) window.close();
  };
  return (
    <div className={`item ${match ? 'match' : ''}`}>
      <div className="head">
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="name">
            {login.favorite ? '★ ' : ''}{login.name}
            {(login.fido2Credentials?.length ?? 0) > 0 && (
              <span className="pill" title="Has saved passkey">Passkey</span>
            )}
          </div>
          <div className="sub">{login.username || '—'}</div>
        </div>
        {totp && (
          <div className="row fixed" style={{ gap: 6 }}>
            <Ring remaining={totp.remainingSeconds} period={totp.period} />
            <button className="icon totp" title="Copy 2FA code" onClick={() => copy(totp.code, '2FA code')}>
              {totp.code.replace(/(\d{3})(\d+)/, '$1 $2')}
            </button>
          </div>
        )}
      </div>
      <div className="actions">
        {match && <button className="btn small primary" onClick={() => act('AUTOFILL_LOGIN')}>Autofill</button>}
        {match && totp && <button className="btn small" onClick={() => act('FILL_TOTP')}>Fill 2FA</button>}
        <button className="btn small" onClick={() => copy(login.username, 'Username')} disabled={!login.username}>Copy user</button>
        <button className="btn small" onClick={() => copy(login.password, 'Password')} disabled={!login.password}>Copy pass</button>
        <button className="btn small" onClick={onEdit}>Edit</button>
      </div>
    </div>
  );
}

export function VaultList({
  state, logins, folders, url, onAdd, onEdit, onSynced,
}: {
  state: PublicState;
  logins: DecryptedLogin[];
  folders: DecryptedFolder[];
  url: string;
  onAdd: () => void;
  onEdit: (l: DecryptedLogin) => void;
  onSynced: () => void;
}) {
  const [q, setQ] = useState('');
  const [folder, setFolder] = useState('');
  const [msg, setMsg] = useState('');
  const [syncing, setSyncing] = useState(false);

  const toast = (m: string) => {
    setMsg(m);
    setTimeout(() => setMsg(''), 1600);
  };

  const matches = useMemo(() => matchLogins(logins, url), [logins, url]);
  const matchIds = useMemo(() => new Set(matches.map((m) => m.id)), [matches]);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return logins.filter((l) => {
      if (folder === '__none' && l.folderId) return false;
      if (folder && folder !== '__none' && l.folderId !== folder) return false;
      if (!needle) return true;
      return (
        l.name.toLowerCase().includes(needle) ||
        l.username.toLowerCase().includes(needle) ||
        l.uris.some((u) => u.uri.toLowerCase().includes(needle))
      );
    });
  }, [logins, q, folder]);

  const sync = async () => {
    setSyncing(true);
    const r = await rpc({ type: 'SYNC' });
    setSyncing(false);
    toast(r.ok ? (r.synced === false ? 'Offline – using cached vault' : 'Synced') : r.error ?? 'Sync failed');
    onSynced();
  };

  const showMatches = !q && !folder && matches.length > 0;

  return (
    <>
      <div className="search">
        <input placeholder="Search vault…" value={q} onChange={(e) => setQ(e.target.value)} autoFocus />
        <select value={folder} onChange={(e) => setFolder(e.target.value)}>
          <option value="">All</option>
          <option value="__none">No folder</option>
          {folders.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
        </select>
        <button className="btn small" onClick={sync} disabled={syncing} title="Sync now">{syncing ? '…' : '⟳'}</button>
        <button className="btn small primary" onClick={onAdd} title="Add login">＋</button>
      </div>
      <div className="content flush">
        {state.offline && <div className="banner warn" style={{ margin: 8 }}>Server unreachable – showing cached vault.</div>}
        {showMatches && (
          <>
            <div className="section-title">Current site</div>
            {matches.map((l) => <Item key={`m-${l.id}`} login={l} match onEdit={() => onEdit(l)} toast={toast} />)}
          </>
        )}
        <div className="section-title">{showMatches ? 'All logins' : `Logins (${filtered.length})`}</div>
        {filtered.map((l) => <Item key={l.id} login={l} match={matchIds.has(l.id) && !showMatches} onEdit={() => onEdit(l)} toast={toast} />)}
        {filtered.length === 0 && <div className="empty">No logins found.</div>}
      </div>
      {msg && <div className="toast">{msg}</div>}
    </>
  );
}
