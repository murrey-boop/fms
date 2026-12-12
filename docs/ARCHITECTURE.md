# Vault Sync Architecture

## Stack

- Desktop shell: Tauri 2
- Backend: Rust (`src-tauri`)
- Frontend: React + TypeScript + Vite + Tailwind v4 (`src`)
- Local DB: SQLite/SQLCipher (`rusqlite` + `bundled-sqlcipher`)

## Backend module layout

Rust modules live in `src-tauri/src/`:

- `auth/` OAuth 2.0 PKCE flow, loopback callback listener, serialized refresh, and auth state machine (`AuthRuntime`)
- `crypto/` key hierarchy, envelopes, streaming and in-memory chunked file encryption/decryption
- `db/` SQLCipher-encrypted connection (`DbRuntime`), OS-keyring DB key provider (`DbKeyStore`), integrity checks, migrations, and status/file queries
- `drive/` Google Drive v3 integration (`DriveApi` trait, chunked resumable upload, folder discovery, download, changes, trash)
- `sync/` watcher and BLAKE3 hashing baseline (full sync runner planned in Phase 4)
- `vault/` `vault.keys.json` atomic persistence (manifest/restore planned in Phase 5)
- `audit/` append-only hash-chained audit log (planned in Phase 6)
- `retention/` trash purge, version retention, legal hold (planned in Phase 6)
- `paths/` Windows-safe path sanitization preserving extensions on reserved names
- `publish/` optional external publish integrations (planned in Phase 7)
- `commands.rs` Tauri command boundary for the UI

## Process model & managed state

- Sensitive logic remains in Rust; UI invokes backend commands and receives structured responses.
- `lib.rs` registers managed state for `PendingVault`, `auth::AuthRuntime`, and `db::DbRuntime`.
- `get_sync_status` and `list_files` initialize SQLCipher DB access via `DbRuntime::open_if_needed` and query `files`, `sync_queue`, and `sync_state`.

## Implemented through Phase 3

1. Phase 1 local core:
   - SQLCipher-encrypted DB bootstrap (`PRAGMA key` + `PRAGMA cipher_version` + `PRAGMA integrity_check`), WAL/FULL/FK pragmas, and schema migrations.
   - Windows path sanitization (forbidden characters, `..` rejection, trailing dots/spaces, extension-preserving reserved-name guard).
   - Local BLAKE3 hashing and `notify` watcher entrypoint.
   - Files table and sync status UI in React with error surfacing.
2. Phase 2 crypto/vault core:
   - Master-key creation and envelope wrapping (`Argon2id` passphrase KEK + separate Base32 recovery key).
   - HKDF-SHA256 subkey derivation.
   - Streaming (`encrypt_stream` / `decrypt_stream`) and byte-slice (`encrypt_file` / `decrypt_file`) XChaCha20-Poly1305 chunked encryption with header AAD.
   - `get_vault_status`, `create_vault`, and `confirm_recovery_key` wired end-to-end in Rust and React.
3. Phase 3 auth and Drive:
   - OAuth 2.0 PKCE S256 with a loopback listener that drains HTTP headers, ignores non-callback browser requests (e.g., `/favicon.ico`), validates state/code before writing HTTP status, and serializes token refresh.
   - Auth state machine (`signed_out`, `authorized`, `refreshing`, `auth_required`) stored in `AuthRuntime`.
   - Tokens stored in OS credential storage (`keyring`).
   - Drive v3 API constrained to `drive.file`, scoping `VaultSync` discovery to `'root' in parents` and uploading ciphertext in 1 MiB resumable chunks (`308` continuation).

The OAuth client ID is supplied by `VAULT_SYNC_GOOGLE_CLIENT_ID`. It is public configuration, not a secret. Live Google-account acceptance testing remains a manual setup step, and Phases 4–7 remain unimplemented.
