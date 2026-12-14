import { useEffect, useRef, useState } from 'react';
import type { PublicState } from '../background/sessionManager';
import { rpc } from './rpc';

const PROVIDERS: Record<number, string> = {
  0: 'Authenticator app',
  1: 'Email',
  2: 'Duo',
  3: 'YubiKey OTP',
  7: 'Passkey / WebAuthn',
};

const SUPPORTED_2FA = new Set([0, 1, 3]);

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
  const [sendingEmail, setSendingEmail] = useState(false);
  const [emailSentMsg, setEmailSentMsg] = useState('');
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

  const sendEmailCode = async () => {
    setSendingEmail(true);
    setEmailSentMsg('');
    const r = await rpc({ type: 'SEND_TWO_FACTOR_EMAIL', serverUrl, email, masterPassword: password });
    setSendingEmail(false);
    if (r.ok) setEmailSentMsg('Verification code sent to your email.');
    else setError(r.error ?? 'Could not send verification email');
  };

  const selectProvider = (next: number) => {
    setProvider(next);
    setEmailSentMsg('');
    if (next === 1) void sendEmailCode();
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
      const all = r.providers ?? [];
      const supported = all.filter((p) => SUPPORTED_2FA.has(p));
      if (supported.length === 0) {
        const names = all.map((p) => PROVIDERS[p] ?? `Provider ${p}`).join(', ');
        setError(
          `This account only has unsupported 2FA enabled (${names || 'WebAuthn/Duo'}). Enable Authenticator app, Email, or YubiKey OTP in Vaultwarden settings to sign in here.`,
        );
      } else {
        setProviders(supported);
        const first = supported[0];
        setProvider(first);
        setError('');
        if (first === 1) void sendEmailCode();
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
          <button type="button" className="icon" title="Open in a new tab" onClick={onPopout}>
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
          {standalone && ' Switch tabs freely to copy your credentials or 2FA code.'}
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
                <select value={provider} onChange={(e) => selectProvider(Number(e.target.value))}>
                  {providers.map((p) => (
                    <option key={p} value={p}>
                      {PROVIDERS[p] ?? `Provider ${p}`}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label className="field">
              <span>
                {provider === 1
                  ? 'Code from your email'
                  : provider === 3
                    ? 'Tap your YubiKey'
                    : 'Authenticator code'}
              </span>
              <div className="row">
                <input
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  inputMode={provider === 3 ? 'text' : 'numeric'}
                  autoComplete="off"
                  required
                  autoFocus
                />
                {provider === 1 && (
                  <button
                    type="button"
                    className="btn small fixed"
                    disabled={sendingEmail}
                    onClick={() => void sendEmailCode()}
                  >
                    {sendingEmail ? 'Sending…' : 'Resend'}
                  </button>
                )}
              </div>
            </label>
            {emailSentMsg && <div className="banner info">{emailSentMsg}</div>}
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
