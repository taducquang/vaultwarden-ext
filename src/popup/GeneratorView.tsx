import { useEffect, useState } from 'react';
import { generatePassword, normalizeGenOptions } from '../shared/passwordGen';
import { ExtensionKvStore, Storage } from '../shared/storage';
import { DEFAULT_GEN_OPTIONS, type PasswordGenOptions } from '../shared/types';
import { copyText, rpc } from './rpc';

const storage = new Storage(new ExtensionKvStore());

export function GeneratorView() {
  const [o, setO] = useState<PasswordGenOptions>(DEFAULT_GEN_OPTIONS);
  const [loaded, setLoaded] = useState(false);
  const [pw, setPw] = useState('');
  const [msg, setMsg] = useState('');

  useEffect(() => {
    void storage.getGenOptions().then((s) => {
      const n = normalizeGenOptions(s);
      setO(n);
      setPw(generatePassword(n));
      setLoaded(true);
    });
  }, []);

  const update = (patch: Partial<PasswordGenOptions>) => {
    const n = normalizeGenOptions({ ...o, ...patch });
    setO(n);
    setPw(generatePassword(n));
    void storage.setGenOptions(n); // shared with right-click + shortcut
  };

  const toast = (m: string) => {
    setMsg(m);
    setTimeout(() => setMsg(''), 1500);
  };

  if (!loaded) return null;

  const Check = ({ k, label }: { k: 'uppercase' | 'lowercase' | 'numbers' | 'symbols' | 'excludeAmbiguous' | 'capitalize' | 'includeNumber'; label: string }) => (
    <label className="check">
      <input type="checkbox" checked={o[k]} onChange={(e) => update({ [k]: e.target.checked })} /> {label}
    </label>
  );

  return (
    <div className="content">
      <div className="gen-output">{pw}</div>
      <div className="row" style={{ marginBottom: 12 }}>
        <button className="btn" onClick={() => setPw(generatePassword(o))}>Regenerate</button>
        <button className="btn primary" onClick={async () => toast((await copyText(pw)) ? 'Copied' : 'Copy failed')}>Copy</button>
        <button className="btn" onClick={async () => {
          const r = await rpc({ type: 'ACTION_ON_TAB', action: 'GENERATE_FILL' });
          if (r.ok) window.close(); else toast('Could not fill');
        }}>Fill page</button>
      </div>
      <div className="row" style={{ marginBottom: 12 }}>
        <button className={`btn ${o.mode === 'password' ? 'primary' : ''}`} onClick={() => update({ mode: 'password' })}>Password</button>
        <button className={`btn ${o.mode === 'passphrase' ? 'primary' : ''}`} onClick={() => update({ mode: 'passphrase' })}>Passphrase</button>
      </div>
      {o.mode === 'password' ? (
        <>
          <label className="field"><span>Length: {o.length}</span>
            <input type="range" min={8} max={128} value={o.length} onChange={(e) => update({ length: Number(e.target.value) })} />
          </label>
          <Check k="uppercase" label="Uppercase (A–Z)" />
          <Check k="lowercase" label="Lowercase (a–z)" />
          <Check k="numbers" label="Numbers (0–9)" />
          <Check k="symbols" label="Symbols (!@#$…)" />
          <Check k="excludeAmbiguous" label="Exclude ambiguous (0 O 1 l I)" />
        </>
      ) : (
        <>
          <label className="field"><span>Words: {o.words}</span>
            <input type="range" min={3} max={12} value={o.words} onChange={(e) => update({ words: Number(e.target.value) })} />
          </label>
          <label className="field"><span>Separator</span>
            <input value={o.separator} maxLength={3} onChange={(e) => update({ separator: e.target.value })} />
          </label>
          <Check k="capitalize" label="Capitalize" />
          <Check k="includeNumber" label="Include number" />
        </>
      )}
      <div style={{ color: 'var(--muted)', fontSize: 11, marginTop: 10 }}>
        These options are also used by the right-click menu and the generate-password shortcut.
      </div>
      {msg && <div className="toast">{msg}</div>}
    </div>
  );
}
