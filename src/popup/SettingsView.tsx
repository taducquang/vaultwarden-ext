import { useEffect, useState } from 'react';
import type { PublicState } from '../background/sessionManager';
import { ext, isFirefox } from '../shared/browser';
import type { UpdateState } from '../shared/types';
import { rpc } from './rpc';

const LABELS: Record<string, string> = {
  'autofill-login': 'Autofill login (press again to cycle)',
  'generate-password': 'Generate & fill password',
  'fill-totp': 'Fill 2FA code',
  _execute_action: 'Open this popup',
};

export function SettingsView({
  state,
  onChange,
  update,
  onUpdateChange,
}: {
  state: PublicState;
  onChange: (s: PublicState) => void;
  update: UpdateState | null;
  onUpdateChange: (u: UpdateState) => void;
}) {
  const [cmds, setCmds] = useState<Array<{ name: string; shortcut: string }>>([]);
  const [neverHosts, setNeverHosts] = useState<string[]>([]);
  const [msg, setMsg] = useState('');
  const [updateMsg, setUpdateMsg] = useState('');
  const [checking, setChecking] = useState(false);
  const [applying, setApplying] = useState(false);

  useEffect(() => {
    void (async () => {
      try {
        const all = await ext.commands.getAll();
        setCmds(all.filter((c) => c.name).map((c) => ({ name: c.name!, shortcut: c.shortcut ?? '' })));
      } catch {
        /* commands API unavailable */
      }
      const nh = await rpc({ type: 'GET_NEVER_SAVE_HOSTS' });
      if (nh.ok && nh.neverSaveHosts) setNeverHosts(nh.neverSaveHosts);
    })();
  }, []);

  const removeNeverHost = async (host: string) => {
    const r = await rpc({ type: 'REMOVE_NEVER_SAVE_HOST', host });
    if (r.ok && r.neverSaveHosts) setNeverHosts(r.neverSaveHosts);
  };

  const sync = async () => {
    const r = await rpc({ type: 'SYNC' });
    if (r.state) onChange(r.state);
    setMsg(r.ok ? (r.synced === false ? 'Offline – using cached vault' : 'Synced') : r.error ?? 'Sync failed');
  };

  const logout = async () => {
    const r = await rpc({ type: 'LOGOUT' });
    if (r.state) onChange(r.state);
  };

  const checkUpdates = async () => {
    setChecking(true);
    setUpdateMsg('');
    const r = await rpc({ type: 'CHECK_UPDATES' });
    setChecking(false);
    if (r.update) onUpdateChange(r.update);
  };

  const applyUpdate = async () => {
    if (!update) return;
    if (!update.canAutoUpdate) {
      // Navigating directly to a .crx URL triggers CRX_REQUIRED_PROOF_MISSING unless
      // extension-mime-request-handling is enabled; open the release page on Chromium.
      void ext.tabs.create({ url: isFirefox ? update.downloadUrl : update.releaseUrl });
      return;
    }
    setApplying(true);
    setUpdateMsg('Downloading update…');
    const r = await rpc({ type: 'APPLY_UPDATE' });
    setApplying(false);
    setUpdateMsg(r.ok ? r.message ?? 'Installing update and reloading…' : r.error ?? 'Update failed');
  };

  const toggleAutoCheck = async (enabled: boolean) => {
    const r = await rpc({ type: 'SET_AUTO_UPDATE_CHECK', enabled });
    if (r.update) onUpdateChange(r.update);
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

      {update && (
        <div className="card">
          <h3>Updates</h3>
          <div className="kv"><span>Installed</span><span>v{update.currentVersion}</span></div>
          <div className="kv">
            <span>Latest</span>
            <span style={{ color: update.updateAvailable ? 'var(--accent)' : update.latestVersion ? 'var(--ok)' : 'var(--muted)' }}>
              {update.latestVersion ? `v${update.latestVersion}${update.updateAvailable ? ' (available)' : ' (up to date)'}` : 'Not checked yet'}
            </span>
          </div>
          <div className="kv"><span>Last checked</span><span>{fmt(update.checkedAt)}</span></div>
          <label className="check" style={{ marginTop: 8 }}>
            <input
              type="checkbox"
              checked={update.autoCheck}
              onChange={(e) => void toggleAutoCheck(e.target.checked)}
            />
            <span>Check GitHub automatically every 6 hours</span>
          </label>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn small" onClick={() => void checkUpdates()} disabled={checking}>
              {checking ? 'Checking…' : 'Check now'}
            </button>
            {update.updateAvailable && (
              <button
                className="btn small primary"
                disabled={applying}
                onClick={() => void applyUpdate()}
              >
                {applying ? 'Updating…' : update.canAutoUpdate ? `Update to v${update.latestVersion}` : `Download v${update.latestVersion}`}
              </button>
            )}
            <button
              className="btn small"
              onClick={() => void ext.tabs.create({ url: update.releaseUrl })}
            >
              Releases
            </button>
          </div>
          {updateMsg && <div style={{ marginTop: 8, color: 'var(--accent)', fontSize: 11 }}>{updateMsg}</div>}
          {update.lastError && <div style={{ marginTop: 8, color: 'var(--warn)', fontSize: 11 }}>{update.lastError}</div>}
          <div style={{ color: 'var(--muted)', fontSize: 11, marginTop: 8 }}>
            {update.canAutoUpdate
              ? 'Auto-updates are active via GitHub updates.xml. Your browser updates automatically, or click Update to apply immediately.'
              : isFirefox
                ? 'Firefox checks GitHub updates.json automatically when installed from the .xpi release.'
                : 'Unpacked builds cannot self-update. Save the signed .crx release (right-click -> Save link as), enable Developer mode on the extensions page, and drag the .crx in to enable 1-click auto-updates.'}
          </div>
        </div>
      )}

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

      {neverHosts.length > 0 && (
        <div className="card">
          <h3>Never-save sites</h3>
          {neverHosts.map((host) => (
            <div className="kv" key={host} style={{ alignItems: 'center' }}>
              <span>{host}</span>
              <button className="icon" title={`Allow save prompts for ${host} again`} onClick={() => void removeNeverHost(host)}>
                ×
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
