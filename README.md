# Vaultwarden Ext

A small, fast browser extension for [Vaultwarden](https://github.com/dani-garcia/vaultwarden) (and any Bitwarden-compatible server), written because the official one keeps asking for the master password and throws overlays over every login form.

| Official extension | This one |
| --- | --- |
| Locks and asks for the master password again and again | **Enter it once.** The session stays unlocked until the *server* ends it (token revoked / refresh rejected) or you log out |
| Injects icons and popovers into every form | **Never touches the page.** Right-click → *Vaultwarden*, or use a keyboard shortcut |

## Features

- **Persistent unlock** – access tokens are refreshed silently (single-flight, so parallel requests trigger only one refresh). Being offline or a `5xx` never logs you out; the cached vault keeps working. You are only asked for the master password again when the server explicitly rejects the session.
- **Zero page overlays** – no injected icons, menus, toasts or iframes. Feedback is shown on the toolbar badge (`✓` / `!`, plus the number of matching logins).
- **Right-click menu** – *Autofill login*, *Fill username / password*, *Fill 2FA code*, *Copy 2FA code*, *Generate & fill / copy password*, *Sync vault now*. Right-clicking a specific field fills exactly that field.
- **Keyboard shortcuts** – fully customizable (see below).
- **TOTP** – SHA-1/256/512, Base32 secrets and `otpauth://` URIs, live countdown in the popup.
- **Passkeys (WebAuthn / FIDO2)** – automatically prompts in a floating popup window to create or sign in with Bitwarden/Vaultwarden-compatible passkeys (`login.fido2Credentials`), with one-click fallback to the browser's hardware key / QR dialog.
- **HTTP Basic Auth pop-up sign-in & save** – intercepts browser HTTP auth challenges (`401`) in a compact floating popup (with one-click fallback to the native prompt), lets you pick saved logins or enter new credentials, and offers to save/update them after authentication succeeds.
- **Add / edit / delete logins** from the popup (fields the UI does not know about are preserved on edit).
- **Password & passphrase generator** – options are shared by the popup, the context menu and the shortcut.
- **KDFs** – PBKDF2-SHA256 and Argon2id. 2FA sign-in with authenticator app / email code.
- **Chrome / Chromium / Edge / Brave and Firefox** (Manifest V3).

## Install

```bash
npm install
npm run build        # -> dist/chrome and dist/firefox
```

**Helium (with automatic updates from GitHub Releases)** – install the signed `.crx` directly (works on Windows, macOS and Linux without enterprise policies):

- **1-click install (recommended):**
  1. Open `helium://flags/#extension-mime-request-handling`, set it to **Always prompt for install**, and **Relaunch** Helium.
  2. Remove any old unpacked copy in `helium://extensions`.
  3. Click `vaultwarden-ext-vX.Y.Z-chrome.crx` in the [latest release](https://github.com/taducquang/vaultwarden-ext/releases/latest) and click **Add extension**.
- **Or drag-and-drop (without changing flags):**
  1. **Right-click** `vaultwarden-ext-vX.Y.Z-chrome.crx` in the [latest release](https://github.com/taducquang/vaultwarden-ext/releases/latest) → **Save link as…** (left-clicking without the flag above triggers Chromium's `CRX_REQUIRED_PROOF_MISSING` check).
  2. Open `helium://extensions`, enable **Developer mode**, and remove any old unpacked copy.
  3. Drag and drop the saved `.crx` onto `helium://extensions` (wait for the **Drop to install** overlay) and click **Add extension**.

Helium reads the CRX's built-in `update_url` (`updates.xml`) and auto-updates in-place on every new release (or immediately via **Update** in the popup / `helium://extensions`). For domain-joined enterprise Windows fleets, `scripts/install-helium-windows.ps1` is also available.

**Chrome / Edge / Brave (manual unpacked)** – open `chrome://extensions`, enable *Developer mode*, *Load unpacked*, pick `dist/chrome`.

**Firefox** – open `about:debugging#/runtime/this-firefox`, *Load Temporary Add-on…*, pick `dist/firefox/manifest.json`. (Temporary add-ons disappear on restart; sign the build via [web-ext](https://extensionworkshop.com/documentation/develop/getting-started-with-web-ext/) for permanent use.)

Then click the toolbar icon, enter your server URL (e.g. `https://vault.example.com`), email and master password.

## Keyboard shortcuts

| Default | Action |
| --- | --- |
| `Ctrl+Shift+L` (`⌘⇧L` on macOS) | Autofill the matching login – press again to cycle through several matches |
| `Alt+Shift+G` | Generate a password, fill the focused/password field and copy it |
| `Alt+Shift+T` | Fill (and copy) the 2FA code for the current site |
| `Alt+Shift+V` | Open the popup |

Customize them in **Chrome**: `chrome://extensions/shortcuts`; **Firefox**: *Add-ons Manager → ⚙ → Manage Extension Shortcuts*.

## Security notes

- Zero-knowledge as usual: the master password is never sent; only the derived master-password hash is. Vault items are encrypted/decrypted locally (AES-256-CBC + HMAC-SHA256).
- To make the unlock *persistent*, the decrypted user key, the tokens and a decrypted cache of your logins are stored in the extension's `storage.local`. That is exactly the trade-off for never being prompted again: anybody with access to your unlocked browser profile on disk can read them. Use full-disk encryption and an OS login password. **Log out** (Settings tab) wipes everything.
- When the server rejects the session, all keys, tokens and the cached vault are wiped immediately.

## Development

```bash
npm run typecheck    # tsc --noEmit
npm run build        # popup (React) + background + content script, both browsers
npm test             # vitest: crypto, TOTP, URL matching, session manager, autofill, manifests
```

Layout: `src/shared` (crypto, API, TOTP, matching, generator), `src/background` (session manager, context menu, commands), `src/content` (DOM filling), `src/popup` (React UI), `tests/` (including a fake Vaultwarden server that speaks the real wire format).

## License

MIT
