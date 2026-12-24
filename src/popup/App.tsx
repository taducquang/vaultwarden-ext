import { useCallback, useEffect, useState } from 'react';
import type { PublicState } from '../background/sessionManager';
import { ext, isFirefox } from '../shared/browser';
import type {
  DecryptedFolder,
  DecryptedLogin,
  PendingHttpAuthPrompt,
  PendingPasskeyPrompt,
  PendingSavePrompt,
  UpdateState,
} from '../shared/types';
import { GeneratorView } from './GeneratorView';
import { HttpAuthPromptCard } from './HttpAuthPromptCard';
import { ItemEditor } from './ItemEditor';
import { LoginView } from './LoginView';
import { PasskeyPromptCard } from './PasskeyPromptCard';
import { SavePromptCard } from './SavePromptCard';
import { SettingsView } from './SettingsView';
import { VaultList } from './VaultList';
import { activeTabUrl, rpc } from './rpc';

type Tab = 'vault' | 'generator' | 'settings';
type Editing = { login: DecryptedLogin | null } | null;

const params = new URLSearchParams(window.location.search);
const IS_STANDALONE = params.get('window') === '1';
const IS_POPUP_WINDOW = params.get('popup') === '1';
const INITIAL_VIEW = params.get('view') ?? '';

export function App() {
  const [state, setState] = useState<PublicState | null>(null);
  const [update, setUpdate] = useState<UpdateState | null>(null);
  const [pendingSave, setPendingSave] = useState<PendingSavePrompt | null>(null);
  const [pendingPasskey, setPendingPasskey] = useState<PendingPasskeyPrompt | null>(null);
  const [pendingHttpAuth, setPendingHttpAuth] = useState<PendingHttpAuthPrompt | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [tab, setTab] = useState<Tab>('vault');
  const [logins, setLogins] = useState<DecryptedLogin[]>([]);
  const [folders, setFolders] = useState<DecryptedFolder[]>([]);
  const [url, setUrl] = useState('');
  const [editing, setEditing] = useState<Editing>(null);
  const [poppingOut, setPoppingOut] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [updateMsg, setUpdateMsg] = useState('');

  useEffect(() => {
    if (IS_POPUP_WINDOW) document.documentElement.classList.add('popup-window');
    else if (IS_STANDALONE) document.documentElement.classList.add('standalone');
  }, []);

  const loadVault = useCallback(async () => {
    const r = await rpc({ type: 'GET_VAULT' });
    if (r.ok) {
      setLogins(r.logins ?? []);
      setFolders(r.folders ?? []);
    }
  }, []);

  const refresh = useCallback(async () => {
    const [r, u, p, pk, ha] = await Promise.all([
      rpc({ type: 'GET_STATE' }),
      rpc({ type: 'GET_UPDATE_STATE' }),
      rpc({ type: 'GET_PENDING_SAVE' }),
      rpc({ type: 'GET_PENDING_PASSKEY' }),
      rpc({ type: 'GET_PENDING_HTTP_AUTH' }),
    ]);
    if (u.update) setUpdate(u.update);
    if (p.ok) setPendingSave(p.pendingSave ?? null);
    if (pk.ok) setPendingPasskey(pk.pendingPasskey ?? null);
    if (ha.ok) setPendingHttpAuth(ha.pendingHttpAuth ?? null);
    if (r.state) setState(r.state);
    setLoaded(true);
    if (
      r.state?.status === 'unlocked' &&
      !(IS_POPUP_WINDOW && (INITIAL_VIEW === 'save' || INITIAL_VIEW === 'passkey' || INITIAL_VIEW === 'httpauth'))
    ) {
      await loadVault();
    }
  }, [loadVault]);

  useEffect(() => {
    void refresh();
    void activeTabUrl().then(setUrl);
  }, [refresh]);

  const openPopout = useCallback(async (view: 'login' | 'save' | 'vault') => {
    setPoppingOut(true);
    const r = await rpc({ type: 'OPEN_POPOUT', view });
    if (r.ok) {
      window.close();
    } else {
      setPoppingOut(false);
    }
  }, []);

  // Automatically open sign-in in a persistent standalone window so clicking outside
  // or switching apps to copy Server URL / email / master password never closes it.
  useEffect(() => {
    if (!IS_STANDALONE && state && state.status !== 'unlocked' && !poppingOut) {
      void openPopout('login');
    }
  }, [state, poppingOut, openPopout]);

  // If this compact popup window was opened solely for a save/passkey/httpauth prompt and the
  // prompt was already handled or expired, close cleanly instead of showing the full vault.
  useEffect(() => {
    if (!loaded || !IS_POPUP_WINDOW || state?.status !== 'unlocked') return;
    if (INITIAL_VIEW === 'save' && !pendingSave) window.close();
    if (INITIAL_VIEW === 'passkey' && !pendingPasskey) window.close();
    if (INITIAL_VIEW === 'httpauth' && !pendingHttpAuth) window.close();
  }, [loaded, state, pendingSave, pendingPasskey, pendingHttpAuth]);

  if (!state || poppingOut) return <div className="empty">Loading…</div>;

  if (state.status !== 'unlocked') {
    return (
      <LoginView
        state={state}
        standalone={IS_STANDALONE}
        onPopout={() => void openPopout('login')}
        onDone={(s) => {
          setState(s);
          void loadVault();
        }}
      />
    );
  }

  if (IS_STANDALONE && INITIAL_VIEW === 'httpauth' && pendingHttpAuth) {
    return (
      <HttpAuthPromptCard
        key={pendingHttpAuth.requestId}
        prompt={pendingHttpAuth}
        onDone={(hasNext) => {
          if (hasNext) {
            void refresh();
          } else {
            setPendingHttpAuth(null);
            window.close();
          }
        }}
      />
    );
  }

  if (IS_STANDALONE && INITIAL_VIEW === 'passkey' && pendingPasskey) {
    return (
      <PasskeyPromptCard
        key={pendingPasskey.requestId}
        prompt={pendingPasskey}
        onDone={() => {
          setPendingPasskey(null);
          window.close();
        }}
      />
    );
  }

  if (IS_STANDALONE && INITIAL_VIEW === 'save' && pendingSave) {
    return (
      <SavePromptCard
        key={pendingSave.id}
        prompt={pendingSave}
        standalone
        onDone={() => {
          setPendingSave(null);
          window.close();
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

  const showUpdateBanner =
    !!update?.updateAvailable && !!update.latestVersion && update.dismissedVersion !== update.latestVersion;

  const dismissUpdate = async () => {
    if (!update?.latestVersion) return;
    const r = await rpc({ type: 'DISMISS_UPDATE', version: update.latestVersion });
    if (r.update) setUpdate(r.update);
  };

  const triggerUpdate = async () => {
    if (!update) return;
    if (!update.canAutoUpdate) {
      void ext.tabs.create({ url: isFirefox ? update.downloadUrl : update.releaseUrl });
      return;
    }
    setUpdating(true);
    setUpdateMsg('Downloading update…');
    const r = await rpc({ type: 'APPLY_UPDATE' });
    setUpdating(false);
    if (r.ok) setUpdateMsg(r.message ?? 'Updating…');
    else setUpdateMsg(r.error ?? 'Update failed');
  };

  return (
    <div className="app">
      <div className="topbar">
        <div className="title">
          <span className={`dot ${state.offline ? 'off' : ''}`} title={state.offline ? 'Server unreachable – using cached vault' : 'Connected'} />
          Vaultwarden
        </div>
        <span style={{ color: 'var(--muted)', fontSize: 12 }}>{state.email}</span>
        {!IS_STANDALONE && (
          <button
            className="icon"
            title="Open in a new tab"
            onClick={() => void openPopout('vault')}
          >
            ↗
          </button>
        )}
      </div>
      <div className="tabs">
        {(['vault', 'generator', 'settings'] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? 'active' : ''} onClick={() => setTab(t)}>
            {t === 'vault' ? 'Vault' : t === 'generator' ? 'Generator' : 'Settings'}
            {t === 'settings' && update?.updateAvailable && <span className="tab-dot" title={`Update v${update.latestVersion} available`} />}
          </button>
        ))}
      </div>
      {pendingSave && (
        <SavePromptCard
          key={pendingSave.id}
          prompt={pendingSave}
          onDone={async (saved) => {
            setPendingSave(null);
            if (saved) await loadVault();
          }}
        />
      )}
      {showUpdateBanner && update && (
        <div className="update-bar">
          <span className="update-text" title={updateMsg || undefined}>
            {updateMsg || `Update v${update.latestVersion} available`}
          </span>
          <button
            className="btn small primary"
            disabled={updating}
            onClick={() => void triggerUpdate()}
          >
            {updating ? 'Updating…' : update.canAutoUpdate ? 'Update now' : 'Download'}
          </button>
          <button
            className="btn small"
            onClick={() => void ext.tabs.create({ url: update.releaseUrl })}
          >
            Notes
          </button>
          <button className="icon" title="Dismiss" onClick={() => void dismissUpdate()}>
            ×
          </button>
        </div>
      )}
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
      {tab === 'settings' && (
        <SettingsView state={state} onChange={(s) => setState(s)} update={update} onUpdateChange={setUpdate} />
      )}
    </div>
  );
}
