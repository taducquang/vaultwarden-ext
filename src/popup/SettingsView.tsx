import { useEffect, useState } from 'react';
import type { PublicState } from '../background/sessionManager';
import { ext, isFirefox } from '../shared/browser';
import { rpc } from './rpc';

const LABELS: Record<string, string> = {
  'autofill-login': 'Autofill login (press again to cycle)',
  'generate-password': 'Generate & fill password',
  'fill-totp': 'Fill 2FA code',
  _execute_action: 'Open this popup',
};

export function SettingsView({ state, onChange }: { state: PublicState; onChange: (s: PublicState) => void }) {
  const [cmds, setCmds] = useState<Array<{ name: string; shortcut: string }>>([]);
  const [msg, setMsg] = useState('');

  useEffect(() => {
    void (async () => {
      try {
        const all = await ext.commands.getAll();
        setCmds(all.filter((c) => c.name).map((c) => ({ name: c.name!, shortcut: c.shortcut ?? '' })));
      } catch {
        /* commands API unavailable */
      }
    })();
  }, []);

  const sync = async () => {
    const r = await rpc({ type: 'SYNC' });
    if (r.state) onChange(r.state);
    setMsg(r.ok ? (r.synced === false ? 'Offline – using cached vault' : 'Synced') : r.error ?? 'Sync failed');
  };

  const logout = async () => {
    const r = await rpc({ type: 'LOGOUT' });
    if (r.state) onChange(r.state);
  };

  const openShortcuts = () => {
    void ext.tabs.create({ url: isFirefox ? 'about:addons' : 'chrome://extensions/shortcuts' });
  };

  const fmt = (t: number) => (t ? new Date(t).toLocaleString() : '—');

  return (
    <div className="content">
      <div className="card">
        <h3>Session</h3>
        <div className="kv"><span>Server</span><span>{state.serverUrl}</span></div>
        <div className="kv"><span>Account</span><span>{state.email}</span></div>
        <div className="kv"><span>Last synced</span><span>{fmt(state.lastSyncedAt)}</span></div>
        <div className="kv"><span>Logins</span><span>{state.loginCount}</span></div>
        <div className="kv"><span>Server</span><span style={{ color: state.offline ? 'var(--warn)' : 'var(--ok)' }}>{state.offline ? 'Unreachable (cached)' : 'Connected'}</span></div>
        <div style={{ color: 'var(--muted)', fontSize: 11, marginTop: 6 }}>
          Persistent unlock is active: you stay signed in until the server revokes the session or you log out.
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <button className="btn" onClick={sync}>Sync now</button>
          <button className="btn danger" onClick={logout}>Log out</button>
        </div>
        {msg && <div style={{ marginTop: 8, color: 'var(--muted)' }}>{msg}</div>}
      </div>

      <div className="card">
        <h3>Keyboard shortcuts</h3>
        {cmds.map((c) => (
          <div className="kv" key={c.name}>
            <span>{LABELS[c.name] ?? c.name}</span>
            <span>{c.shortcut ? <span className="kbd">{c.shortcut}</span> : <span style={{ color: 'var(--muted)' }}>not set</span>}</span>
          </div>
        ))}
        <button className="btn small" style={{ marginTop: 8 }} onClick={openShortcuts}>Customize shortcuts</button>
        {isFirefox && <div style={{ color: 'var(--muted)', fontSize: 11, marginTop: 6 }}>Firefox: open the ⚙ menu in Add-ons Manager → “Manage Extension Shortcuts”.</div>}
      </div>

      <div className="card">
        <h3>Right-click autofill</h3>
        <div style={{ color: 'var(--muted)' }}>
          Right-click any page or field → <b>Vaultwarden</b> to autofill, fill a single field, fill a 2FA code or generate a password.
          Nothing is ever injected into web pages – no icons, no overlays.
        </div>
      </div>
    </div>
  );
}
