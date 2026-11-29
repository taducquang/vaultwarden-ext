# AGENTS.md

Vaultwarden/Bitwarden browser extension (Chrome + Firefox, Manifest V3). TypeScript, React popup, Vite, Vitest.
Only non-obvious things are listed here; read the code for the rest.

## Commands

```bash
npm run typecheck      # tsc --noEmit
npm run build          # dist/chrome + dist/firefox
npm run build:chrome   # or build:firefox
npm test               # vitest: real crypto/API/session code against tests/helpers/fakeServer.ts
```

Always run `typecheck` and `test` before finishing. `tests/manifest.test.ts` builds if `dist/` is missing.

## Product invariants (do not break)

- **Zero page overlays.** `src/content/` must never inject icons, popovers, toasts or any persistent DOM node into
  web pages. The only allowed node is the temporary offscreen textarea in `copyToClipboard`, removed in `finally`.
  Give feedback through the toolbar badge (`flashBadge` in `src/background/tabActions.ts`). Enforced by
  `tests/autofillEngine.test.ts` and `tests/manifest.test.ts`.
- **Persistent unlock.** The user key, tokens and cached vault live in `storage.local` and survive browser and
  service-worker restarts. Never prompt for the master password just because a token expired.
  - Token refresh is single-flight (`refreshPromise` in `src/background/sessionManager.ts`); keep it that way.
  - Lock and wipe (`status = 'server_rejected'`) **only** when the server explicitly rejects auth: refresh gets
    400/401/403, or the user logs out.
  - Offline, timeout and 5xx (`VaultNetworkError`) must **never** lock; the cached vault stays usable.

## Bitwarden / Vaultwarden pitfalls

- Key stretching is **HKDF-Expand only**: `HMAC-SHA256(masterKey, info || 0x01)` for `"enc"` and `"mac"`.
  Do not use WebCrypto `HKDF` (it does Extract first and yields wrong keys).
- Argon2id salt is the raw 32-byte `SHA-256(trim(lowercase(email)))`. Server `kdfMemory` is MiB; noble wants KiB (`* 1024`).
- Master password hash = `PBKDF2(password = masterKey, salt = masterPassword, 1 iteration)`.
- Server JSON may be PascalCase or camelCase. Go through `normalizeKeys` / `pick` in `src/shared/api.ts`.
- Editing a login must preserve every raw cipher/login field the UI doesn't know about (`encryptLoginPayload`).
- Login uses `client_id=browser`, an `Auth-Email` header (base64url) and a stable `deviceIdentifier`
  (generated once, stored). `DeviceType`: Chrome extension = 2, Firefox extension = 3, Edge extension = 5.

## Cross-browser MV3 rules

- `background.js` and `content.js` are single-file IIFEs built with Vite lib mode (`scripts/build-ext.mjs`).
  esbuild is not used for bundling here (a stray Yarn PnP file in a parent dir breaks its bare-import resolution).
- Chrome manifest: `background.service_worker`. Firefox: `background.scripts` + `browser_specific_settings.gecko`.
  Both come from `src/manifest.base.ts`. Max 4 commands with suggested keys.
- Workers are ephemeral: never rely on in-memory state surviving. `SessionManager.hydrate()` must run before
  handling any event. Register listeners synchronously at top level of `src/background/index.ts`.
- Context menu rebuilds go through the queue in `src/background/contextMenu.ts` (avoids duplicate-id races).
- Content scripts run in all frames. A frame replies to a message **only if it actually filled something**, so the
  frame with the form wins. Don't make them always respond.
