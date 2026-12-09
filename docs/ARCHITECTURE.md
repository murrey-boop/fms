# Vault Sync Architecture

## Stack

- Desktop shell: Tauri 2
- Backend: Rust (`src-tauri`)
- Frontend: React + TypeScript + Vite (`src`)
- Local DB: SQLite/SQLCipher (`rusqlite` + `bundled-sqlcipher`)

## Backend module layout

Rust modules live in `src-tauri/src/`:

- `auth/` OAuth 2.0 PKCE flow and auth state machine
- `crypto/` key hierarchy and file encryption/decryption
- `db/` SQLite connection, migrations, snapshots
- `drive/` Google Drive v3 integration
- `sync/` watcher, queue, retry policy, conflict logic
- `vault/` Drive layout, manifest, and restore logic
- `audit/` append-only hash-chained audit log
- `retention/` trash purge, version retention, legal hold
- `paths/` Windows-safe path handling
- `publish/` optional external publish integrations
- `commands.rs` Tauri command/event boundary for the UI

## Process model

- Sensitive logic remains in Rust.
- UI invokes backend commands and receives events.
- Sync engine is designed to run as a background task in the Rust process.

## Implemented through Phase 2

1. Phase 1 local core:
   - SQLCipher-ready DB bootstrap and schema migrations.
   - Windows path sanitization.
   - Local hashing and watcher entrypoint.
   - Files table shell in the React UI.
2. Phase 2 crypto/vault core:
   - Master-key creation and envelope wrapping.
   - Passphrase envelope (Argon2id -> KEK -> XChaCha20-Poly1305 wrap).
   - Recovery-key envelope and grouped Base32 recovery key display.
   - HKDF-SHA256 subkey derivation.
   - Chunked file encryption/decryption using `aead::stream`.
   - `create_vault` command writing local `vault.keys.json`.
