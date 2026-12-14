import { useEffect, useRef, useState } from 'react';
import type { PublicState } from '../background/sessionManager';
import { rpc } from './rpc';

const PROVIDERS: Record<number, string> = {
  0: 'Authenticator app',
  1: 'Email',
  2: 'Duo',
  3: 'YubiKey',
};

export function LoginView({
  state,
  onDone,
  standalone = false,
  onPopout,
}: {
  state: PublicState;
  onDone: (s: PublicState) => void;
  standalone?: boolean;
  onPopout?: () => void;
}) {
  const [serverUrl, setServerUrl] = useState(state.serverUrl || state.hints.serverUrl);
  const [email, setEmail] = useState(state.email || state.hints.email);
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [providers, setProviders] = useState<number[] | null>(null);
  const [provider, setProvider] = useState(0);
  const [code, setCode] = useState('');
  const hintTimer = useRef<number | null>(null);

  const persistHints = (nextServer: string, nextEmail: string) => {
    if (hintTimer.current !== null) window.clearTimeout(hintTimer.current);
    hintTimer.current = window.setTimeout(() => {
      void rpc({ type: 'SAVE_LOGIN_HINTS', serverUrl: nextServer, email: nextEmail });
    }, 250);
  };

  useEffect(() => {
    return () => {
      if (hintTimer.current !== null) window.clearTimeout(hintTimer.current);
    };
  }, []);

  const updateServer = (v: string) => {
    setServerUrl(v);
    persistHints(v, email);
  };

  const updateEmail = (v: string) => {
    setEmail(v);
    persistHints(serverUrl, v);
  };

  const initialFocus = !serverUrl.trim() ? 'server' : !email.trim() ? 'email' : 'password';

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const r = await rpc({
      type: 'LOGIN',
      serverUrl,
      email,
      masterPassword: password,
      twoFactorCode: providers ? code.trim() : undefined,
      twoFactorProvider: providers ? provider : undefined,
    });
    setBusy(false);
    if (r.ok && r.state) {
      setPassword('');
      onDone(r.state);
    } else if (r.twoFactor) {
      const supported = (r.providers ?? []).filter((p) => p === 0 || p === 1);
      if (supported.length === 0) {
        setError('This account requires a two-step method that is not supported here (Duo/YubiKey). Use an authenticator app or email code.');
      } else {
        setProviders(supported);
        setProvider(supported[0]);
        setError('');
      }
    } else {
      setError(r.error ?? 'Login failed');
    }
  };

  return (
    <div className="app">
      <div className="topbar">
        <div className="title">Vaultwarden – sign in</div>
        {!standalone && onPopout && (
          <button type="button" className="icon" title="Open in persistent window" onClick={onPopout}>
            ↗
          </button>
        )}
      </div>
      <form className="content" onSubmit={submit}>
        {state.status === 'server_rejected' && (
          <div className="banner warn">
            The server ended your session ({state.statusReason || 'token revoked'}). Enter your master password once to
            sign in again.
          </div>
        )}
        <div className="banner info">
          You only enter your master password once. The session stays unlocked until the server says otherwise.
          {standalone && ' This window stays open while you switch tabs or apps.'}
        </div>
        <label className="field">
          <span>Server URL</span>
          <input
            value={serverUrl}
            onChange={(e) => updateServer(e.target.value)}
            placeholder="https://vault.example.com"
            required
            autoFocus={initialFocus === 'server'}
          />
        </label>
        <label className="field">
          <span>Email</span>
          <input
            type="email"
            value={email}
            onChange={(e) => updateEmail(e.target.value)}
            required
            autoComplete="off"
            autoFocus={initialFocus === 'email'}
          />
        </label>
        <label className="field">
          <span>Master password</span>
          <div className="row">
            <input
              type={showPw ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete="off"
              autoFocus={initialFocus === 'password'}
            />
            <button type="button" className="btn small fixed" onClick={() => setShowPw((s) => !s)}>
              {showPw ? 'Hide' : 'Show'}
            </button>
          </div>
        </label>
        {providers && (
          <>
            {providers.length > 1 && (
              <label className="field">
                <span>Two-step method</span>
                <select value={provider} onChange={(e) => setProvider(Number(e.target.value))}>
                  {providers.map((p) => (
                    <option key={p} value={p}>
                      {PROVIDERS[p] ?? `Provider ${p}`}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label className="field">
              <span>{provider === 1 ? 'Code from your email' : 'Authenticator code'}</span>
              <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="off" required autoFocus />
            </label>
          </>
        )}
        {error && <div className="banner error">{error}</div>}
        <button className="btn primary" style={{ width: '100%' }} disabled={busy}>
          {busy ? 'Signing in…' : providers ? 'Verify & sign in' : 'Sign in'}
        </button>
      </form>
    </div>
  );
}
