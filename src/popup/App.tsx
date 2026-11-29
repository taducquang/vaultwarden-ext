import { useCallback, useEffect, useState } from 'react';
import type { PublicState } from '../background/sessionManager';
import type { DecryptedFolder, DecryptedLogin } from '../shared/types';
import { GeneratorView } from './GeneratorView';
import { ItemEditor } from './ItemEditor';
import { LoginView } from './LoginView';
import { SettingsView } from './SettingsView';
import { VaultList } from './VaultList';
import { activeTabUrl, rpc } from './rpc';

type Tab = 'vault' | 'generator' | 'settings';
type Editing = { login: DecryptedLogin | null } | null;

export function App() {
  const [state, setState] = useState<PublicState | null>(null);
  const [tab, setTab] = useState<Tab>('vault');
  const [logins, setLogins] = useState<DecryptedLogin[]>([]);
  const [folders, setFolders] = useState<DecryptedFolder[]>([]);
  const [url, setUrl] = useState('');
  const [editing, setEditing] = useState<Editing>(null);

  const loadVault = useCallback(async () => {
    const r = await rpc({ type: 'GET_VAULT' });
    if (r.ok) {
      setLogins(r.logins ?? []);
      setFolders(r.folders ?? []);
    }
  }, []);

  const refresh = useCallback(async () => {
    const r = await rpc({ type: 'GET_STATE' });
    if (r.state) {
      setState(r.state);
      if (r.state.status === 'unlocked') await loadVault();
    }
  }, [loadVault]);

  useEffect(() => {
    void refresh();
    void activeTabUrl().then(setUrl);
  }, [refresh]);

  if (!state) return <div className="empty">Loading…</div>;

  if (state.status !== 'unlocked') {
    return (
      <LoginView
        state={state}
        onDone={(s) => {
          setState(s);
          void loadVault();
        }}
      />
    );
  }

  if (editing) {
    return (
      <ItemEditor
        login={editing.login}
        folders={folders}
        currentUrl={url}
        onCancel={() => setEditing(null)}
        onSaved={async () => {
          setEditing(null);
          await loadVault();
        }}
      />
    );
  }

  return (
    <div className="app">
      <div className="topbar">
        <div className="title">
          <span className={`dot ${state.offline ? 'off' : ''}`} title={state.offline ? 'Server unreachable – using cached vault' : 'Connected'} />
          Vaultwarden
        </div>
        <span style={{ color: 'var(--muted)', fontSize: 12 }}>{state.email}</span>
      </div>
      <div className="tabs">
        {(['vault', 'generator', 'settings'] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? 'active' : ''} onClick={() => setTab(t)}>
            {t === 'vault' ? 'Vault' : t === 'generator' ? 'Generator' : 'Settings'}
          </button>
        ))}
      </div>
      {tab === 'vault' && (
        <VaultList
          state={state}
          logins={logins}
          folders={folders}
          url={url}
          onAdd={() => setEditing({ login: null })}
          onEdit={(l) => setEditing({ login: l })}
          onSynced={refresh}
        />
      )}
      {tab === 'generator' && <GeneratorView />}
      {tab === 'settings' && <SettingsView state={state} onChange={(s) => setState(s)} />}
    </div>
  );
}
