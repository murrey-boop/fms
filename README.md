# Vault Sync

Vault Sync is an offline-first encrypted Windows file manager built with **Tauri 2 (Rust)** and **React + TypeScript**.

## Status

Phase 1 and Phase 2 foundations are in place, and the Phase 3 backend is implemented:
- Tauri 2 + React/TS initialized
- Rust backend module skeleton created (`auth`, `crypto`, `db`, `drive`, `sync`, `vault`, `audit`, `retention`, `paths`, `publish`)
- SQLCipher-ready SQLite bootstrap + initial schema migrations
- Path sanitization implementation for Windows-safe relative paths
- Sync core baseline with BLAKE3 hashing and file watcher entrypoint
- Unit tests for hashing and path sanitization
- Initial Tauri command surface (`get_sync_status`, `list_files`) and Files table shell
- Project/product naming and identifier updated to Vault Sync
- Vault key hierarchy core (`MK`, Argon2id passphrase envelope, recovery-key envelope, HKDF subkeys)
- Chunked file encryption/decryption core (XChaCha20-Poly1305 stream + encrypted metadata)
- `create_vault` backend command writing local `vault.keys.json`
- OAuth 2.0 PKCE loopback sign-in, `drive.file` scope, refresh flow, and auth states
- OAuth tokens persisted through the OS credential store (`keyring`)
- Google Drive v3 client for vault folder discovery/creation, resumable ciphertext uploads, downloads, change pages, and trash
- Mock-backed Drive API tests and desktop sign-in controls

Real-account acceptance testing is pending a configured Google OAuth Desktop client ID and an interactive sign-in.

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

The client ID is public application configuration, not a client secret. Tokens are stored in the OS credential store and are never returned to the frontend. The app requests only the `drive.file` scope. During OAuth consent-screen testing, Google refresh tokens may expire after seven days.

### Arch Linux runtime note

If launch fails with:
`error while loading shared libraries: libjxl.so.0.12`

your system is in a partial-upgrade state (older `libjxl` soname installed). Update system packages fully:

```bash
sudo pacman -Syu
```

## Architecture and security docs

- `docs/ARCHITECTURE.md`
- `docs/SECURITY.md`
