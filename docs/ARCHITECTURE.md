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
- `sync/` watcher, BLAKE3 hashing, 9-row conflict decision matrix (`matrix.rs`), retry/backoff policy (`retry.rs`), and single-flight sync runner with crash recovery (`engine.rs`)
- `vault/` Drive layout (`data/`, `_meta/manifest/`, `_meta/db-snapshots/`, `_meta/audit/`), encrypted `VACUUM INTO` snapshots + retention, encrypted manifest segments, index rebuild fallback, `verify_vault`, and `restore_vault_from_drive`
- `audit/` append-only BLAKE3 hash-chained audit log, chain verification, CSV/PDF export, and encrypted `_meta/audit/` upload
- `retention/` soft-delete trash, version listing, configurable retention policy, permanent purge, and legal hold
- `paths/` Windows-safe path sanitization preserving extensions on reserved names
- `publish/` optional upload-only media `PublishProvider` trait (`DisabledPublishProvider` default, explicit unencrypted confirmation guard)
- `commands.rs` Tauri command boundary for the UI

## Process model & managed state

- Sensitive logic remains in Rust; UI invokes backend commands and receives structured responses.
- `lib.rs` registers managed state for `PendingVault`, `VaultSession`, `auth::AuthRuntime`, `db::DbRuntime`, and `sync::engine::SyncController`.
- System tray (`Show Vault Sync` / `Quit`) minimizes the window on close and drains in-flight sync work (up to 10 s) on `Quit`.
- `get_sync_status` and `list_files` initialize SQLCipher DB access via `DbRuntime::open_if_needed` and query `files`, `sync_queue`, and `sync_state`.
- `DbRuntime` serializes first open and caches its state (`Unopened`, `Fresh`, `Ready`, `KeyMissing`, `WrongKey`, `NotEncrypted`, `Corrupt`, `SecureStorageUnavailable`, or `OpenFailed`). Failed opens are not retried by every UI command; the user can explicitly retry, restore, or move the existing DB aside after confirmation. The DB key is created only when the DB file is absent.
- Persistent keyring backends are enabled per platform: Secret Service on Linux, Windows Credential Store on Windows, and Keychain on macOS. A random write/read/delete probe blocks DB startup if the selected backend is unavailable.

## Implemented through Phase 7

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
4. Phase 4 sync engine:
   - `sync/matrix.rs`: 9-row local-vs-remote diff decision matrix (`decide_sync_action`) and mass-delete guard (`>20` files or `>30%` of tracked files).
   - `sync/retry.rs`: HTTP status classification (401 refresh, 429/5xx/403 rate-limit exponential backoff with full jitter up to 5 min, 400/404 permanent fail, dead-letter after 8 attempts).
   - `sync/engine.rs`: `SyncController` single-flight runner, `in_progress` → `pending` crash recovery, `op_id` idempotent upload replay via `DriveApi::find_by_op_id`, atomic file writes after BLAKE3 verification, and `name (conflict PCNAME YYYY-MM-DD).ext` conflict copies.
   - Tray icon, minimize-on-close, 10 s clean shutdown drain, `unlock`/`lock`/`sync_now`/`resolve_conflict`/`list_dead_letter_errors` commands, and Tauri sync/conflict/error events.
5. Phase 5 disaster recovery:
   - `ensure_drive_layout` creates `VaultSync/data/`, `_meta/manifest/`, `_meta/db-snapshots/`, and `_meta/audit/` and uploads `vault.keys.json`.
   - `create_backup_snapshot` exports a consistent SQLite snapshot via `VACUUM INTO`, encrypts it with `db-snapshot` subkey, stores it locally + optional second location + Drive, and uploads an encrypted `ManifestSegment` (`manifest` subkey).
   - `select_retained_snapshots` retains the last 14 daily + 8 weekly snapshots.
   - `restore_vault_from_drive` restores via newest valid DB snapshot -> manifest fallback -> `*.vault` object scan fallback, supporting `DownloadAll` or `OnDemand` with passphrase or recovery key.
   - `verify_vault` checks `PRAGMA integrity_check` and decrypts/hashes a sample of remote objects.
   - `create_backup_now`, `verify_vault`, and `restore_vault` commands + `backup-created` event and UI wizard.
6. Phase 6 audit, retention, legal hold & UI completion:
   - `audit/mod.rs`: `append_audit_entry`, `verify_audit_chain`, `export_audit_csv`, `export_audit_pdf`, and `upload_audit_segment`.
   - `retention/mod.rs`: `soft_delete_file`, `restore_from_trash`, `set_legal_hold`, `list_versions`, `permanent_delete_file`, `purge_expired_trash`, and `retention_policy`.
   - UI panels for Trash, Audit Log verification/export, Legal Hold, Retention settings, Passphrase change, and Kiosk mode notice.
7. Phase 7 compliance docs, optional publish & hardening:
   - `publish/mod.rs`: `PublishProvider` trait and `DisabledPublishProvider` enforcing explicit unencrypted confirmation.
   - `docs/COMPLIANCE.md` and `docs/PRIVACY_NOTICE.md`.

The OAuth client ID is supplied by `VAULT_SYNC_GOOGLE_CLIENT_ID`. It is public configuration, not a secret. Live Google-account acceptance testing remains a manual setup step.
