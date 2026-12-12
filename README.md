# Vault Sync

Vault Sync is an offline-first encrypted Windows file manager built with **Tauri 2 (Rust)** and **React + TypeScript**.

## Status

Phases 1–7 are implemented:

- Tauri 2 + React/TS + Tailwind v4 semantic theme tokens
- Managed Rust backend state (`PendingVault`, `VaultSession`, `AuthRuntime`, `DbRuntime`, `SyncController`)
- SQLCipher-encrypted local SQLite database (`PRAGMA key` via OS keyring + `PRAGMA integrity_check` + schema migrations)
- Windows-safe path sanitization (preserving extensions on reserved names like `CON.txt` -> `CON_safe.txt`)
- Local BLAKE3 hashing and `notify` watcher entrypoint
- Vault key hierarchy (`MK`, Argon2id passphrase envelope, Base32 recovery-key envelope, HKDF-SHA256 subkeys, `Zeroizing` key handling)
- Streaming and in-memory XChaCha20-Poly1305 chunked file encryption/decryption with header-bound metadata AAD
- Vault creation and one-time recovery-key confirmation UI (`get_vault_status`, `create_vault`, `confirm_recovery_key`)
- OAuth 2.0 PKCE loopback sign-in (`drive.file` scope), serialized token refresh, OS credential storage (`keyring`), and auth state machine
- Google Drive v3 client for root `VaultSync` discovery/creation, 1 MiB chunked resumable ciphertext uploads, downloads, change pages, `op_id` lookup, and trash
- Sync engine with 9-row conflict decision matrix, mass-delete guard, exponential backoff/dead-letter retry policy, `in_progress` crash recovery, `unlock`/`lock`/`sync_now` controls, system tray, and 10 s clean shutdown drain
- Disaster recovery with `VaultSync` Drive layout, encrypted `VACUUM INTO` DB snapshots (local + optional second location + Drive), encrypted manifest segments, `data/*.vault` header rebuild fallback, `verify_vault`, and `restore_vault` wizard
- Hash-chained `audit_log` (`verify_audit_chain`, CSV/PDF export, encrypted `_meta/audit/` segments)
- Retention policy, soft-delete Trash, version history, permanent purge, and legal hold
- Optional `PublishProvider` boundary (disabled by default; explicit unencrypted confirmation)
- Compliance and privacy documentation (`docs/COMPLIANCE.md`, `docs/PRIVACY_NOTICE.md`)

Real-account acceptance testing requires a Google OAuth Desktop client ID (`VAULT_SYNC_GOOGLE_CLIENT_ID`).

## Run locally

```bash
npm install
npm run build
npm run tauri dev
```

For Google Drive testing, configure a Google OAuth **Desktop app** client ID in the shell that launches the app:

```bash
VAULT_SYNC_GOOGLE_CLIENT_ID="your-desktop-client-id" npm run tauri dev
```

The client ID is public application configuration, not a client secret. Tokens and the local SQLCipher database key are stored in the OS credential store and are never returned to the frontend. The app requests only the `drive.file` scope. During OAuth consent-screen testing, Google refresh tokens may expire after seven days.

The database key requires persistent OS credential storage: Linux uses Secret Service (for example GNOME Keyring or KWallet), Windows uses Windows Credential Store, and macOS uses Keychain. On Linux, unlock the desktop keyring before launching the app. If secure storage is unavailable, Vault Sync stops database initialization instead of creating a temporary key. An existing database whose key is missing is preserved and reported as `KeyMissing`; use Restore from Drive or explicitly confirm the move-aside recovery action in the UI.

### Arch Linux runtime note

If launch fails with:
`error while loading shared libraries: libjxl.so.0.12`

your system is in a partial-upgrade state (older `libjxl` soname installed). Update system packages fully:

```bash
sudo pacman -Syu
```

## Security & Release Checklist

- [x] Client-side XChaCha20-Poly1305 STREAM encryption + Argon2id passphrase & Base32 recovery envelopes
- [x] SQLCipher-encrypted local SQLite database with `PRAGMA integrity_check`
- [x] OAuth 2.0 PKCE (`drive.file` scope only) + OS Credential Manager storage (`keyring`)
- [x] Strict Tauri CSP (`default-src 'self'`) and minimal capabilities (`core:default`, `opener:default`)
- [x] `cargo clippy --all-targets -- -D warnings` clean and unit/scenario tests passing
- [ ] Run `cargo audit` in CI (requires online advisory DB)
- [ ] Sign Windows MSI/NSIS installer with Authenticode certificate before distribution
- [ ] Complete live Google OAuth Desktop account test (`VAULT_SYNC_GOOGLE_CLIENT_ID`)

## Architecture, security, compliance, and UI docs

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/SECURITY.md](docs/SECURITY.md)
- [docs/COMPLIANCE.md](docs/COMPLIANCE.md)
- [docs/PRIVACY_NOTICE.md](docs/PRIVACY_NOTICE.md)
- [ui-registry.md](ui-registry.md)
