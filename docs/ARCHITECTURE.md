# Vault Sync Architecture

## Stack

- Desktop shell: Tauri 2 with plugins:
  - `tauri-plugin-single-instance` (registered first; second launches focus the main window)
  - `tauri-plugin-opener`
  - `tauri-plugin-dialog` (native folder and save pickers)
  - `tauri-plugin-autostart` (opt-in start with Windows)
- Backend: Rust (`src-tauri`)
- Frontend: React + TypeScript + Vite + Tailwind v4 (`src`)
- Local DB: SQLite/SQLCipher (`rusqlite` with `bundled-sqlcipher-vendored-openssl`)
- Credential storage: `keyring` with platform-native backends (`sync-secret-service`, `windows-native`, `apple-native`) and `crypto-rust` fallback encryption

## Backend module layout

Rust modules live in `src-tauri/src/`:

- `auth/` OAuth 2.0 PKCE flow, loopback callback listener, serialized refresh, auth state machine (`AuthRuntime`), and chunked OS-credential token storage for the Windows Credential Manager size limit
- `crypto/` key hierarchy, envelopes, passphrase strength validation (`zxcvbn` score >= 3 and minimum 12 characters), streaming and in-memory chunked file encryption/decryption
- `db/` SQLCipher-encrypted connection (`DbRuntime`), explicit DB-open state machine, OS-keyring DB key provider (`DbKeyStore`), startup keyring probe, safe non-secret diagnostics, integrity checks, migrations, move-aside recovery, and status/file queries
- `disk/` best-effort BitLocker protection check for the sync folder volume (Windows PowerShell/CIM; `unknown` elsewhere)
- `drive/` Google Drive v3 integration (`DriveApi` trait, chunked resumable upload, folder discovery, download, changes, trash)
- `storage/` provider settings (`storage-settings.json`, non-secret config only), OS-keyring S3 credential store (chunked for Windows), S3-compatible adapter for Cloudflare R2, Backblaze B2, AWS S3, and Wasabi, and the `StorageClient` enum that dispatches every `DriveApi` call to Google or S3
- `import/` bulk import of user-selected files/folders into the local sync folder with path sanitization, ignored-name/symlink skipping, `skip`/`rename` collision handling, atomic no-clobber writes, cancellation, and progress callbacks/events
- `paths/` Windows-safe path sanitization preserving extensions on reserved names, `\\?\` extended-length path helpers, sharing-violation retry detection
- `sync/` watcher, BLAKE3 hashing, 9-row conflict decision matrix (`matrix.rs`), retry/backoff policy (`retry.rs`), single-flight sync runner with crash recovery, ciphertext quarantine, OS Recycle Bin integration via the `trash` crate with app-managed fallback, file-identity rename detection (`engine.rs`), streaming file hashing with identity/size/mtime hash reuse for unchanged local files, and best-effort plaintext cache removal
- `vault/` Drive layout (`data/`, `_meta/manifest/`, `_meta/db-snapshots/`, `_meta/audit/`), encrypted `VACUUM INTO` snapshots + retention, encrypted manifest segments (including soft-delete, legal-hold and retention state), audit segment backup/restore, index rebuild fallback, `verify_vault`, and `restore_vault_from_drive`
- `audit/` keyed BLAKE3 v2 hash chain using the `audit` HKDF subkey, legacy v1 migration, chain verification/head, CSV/PDF export, and encrypted `_meta/audit/` segments
- `retention/` soft-delete trash, version listing, configurable retention policy, permanent purge, expired-trash purge, version pruning, legal hold, and the scheduled maintenance runner
- `publish/` optional upload-only media `PublishProvider` trait (`DisabledPublishProvider` default, explicit unencrypted confirmation guard)
- `commands.rs` Tauri command boundary for the UI, scheduled maintenance entrypoint, bulk import/cancel commands, kiosk lock, disk-encryption check, default sync folder, and autostart commands
- `lib.rs` plugin registration, tray setup, command registration, and background maintenance scheduler

## First-run setup, auto-sync, and import flow

- After a vault is unlocked, the frontend shows a mandatory production setup wizard until the per-device completion marker is stored in `localStorage` (`vault-sync:setup-complete:v1`). The wizard requires: an active storage provider connected (Google Drive or S3-compatible), local sync folder selected, volume disk-encryption protected or explicit risk acceptance, first encrypted backup snapshot created, retention policy saved, and audit chain verified. The 8-hour auto-sync step is always acknowledged by completion.
- In-app auto-sync is a frontend scheduler: while the app is open, the vault is unlocked, Drive is authorized, a local folder is configured, and setup is complete, it schedules the next sync from `SyncStatus.last_sync_at` (+8 hours). It also triggers once after unlock, after imports that copied files, and via manual `Sync now`. Locking, quitting, or losing storage authorization pauses it. No Windows Task Scheduler or headless sync service is installed.
- `import_into_vault` runs copying on a blocking task with `ImportControl` single-import guard and cancellation flag. It emits `import-progress` events (`total`, `copied`, `skipped`, `renamed`, `processed`), sanitizes relative paths, skips symlinks/hidden/system junk and source paths inside the vault, writes temp files then persists with no-clobber semantics, and never overwrites existing destination files (`skip` default; `rename` creates numbered copies).
- Local hash reuse stores `files.mtime_ns` (migration adds the column) and reuses `base_hash` only when file identity, size, and nanosecond mtime all match; otherwise it streams the file through BLAKE3. Remote change sync uses persisted `changes_page_token` deltas (Google change pages or S3 snapshot tokens).

## Process model & managed state

- Sensitive logic remains in Rust; UI invokes backend commands and receives structured responses.
- `lib.rs` registers managed state for `PendingVault`, `VaultSession`, `auth::AuthRuntime`, `db::DbRuntime`, and `sync::engine::SyncController`.
- Single-instance plugin is registered before other plugins so two app instances cannot race on the SQLCipher database; a second launch shows, unminimizes, and focuses the existing main window.
- System tray (`Show Vault Sync` / `Quit`) minimizes the window on close and drains in-flight sync work (up to 10 s) on `Quit`.
- A background task runs retention maintenance at startup and hourly while the app is running; `unlock` and `restore_vault` also trigger a best-effort maintenance tick once the vault session is available and Drive is authorized.

### Database open state machine

`DbRuntime::open_if_needed` is serialized so concurrent commands cannot open the
database in parallel. The first open produces one state, and failures are cached
without retrying on every command until the user explicitly calls
`retry_db_open`, restores from remote storage, or confirms `move_damaged_database_aside`:

| State | Meaning | Allowed action |
| --- | --- | --- |
| `Unopened` | No open attempted yet | Call `open_if_needed` |
| `Fresh` | No DB file existed; a new random 256-bit key was generated and stored, and the DB was created | Use normally |
| `Ready` | Existing DB authenticated with the stored key and passed `integrity_check` | Use normally |
| `KeyMissing` | DB file exists but the keyring has no key | Restore from remote storage, retry, or move aside after confirmation |
| `WrongKey` | DB file exists but page authentication failed with the stored key | Restore from remote storage, retry, or move aside after confirmation |
| `NotEncrypted` | DB file starts with plaintext `SQLite format 3\0` header | Restore from remote storage, retry, or move aside after confirmation |
| `Corrupt` | Key authenticated but `integrity_check` or migration failed | Restore from remote storage, retry, or move aside after confirmation |
| `SecureStorageUnavailable` | Keyring write/read/delete self-test or key lookup failed | Fix/unlock OS keyring and retry; no throwaway key is generated |
| `OpenFailed` | Filesystem/I/O failure opening the DB | Inspect path/permissions and retry |

Only `Fresh` (no database file) may create a key. Startup logs diagnostics that
never include key material or plaintext file paths: active keyring backend,
whether the backend is a non-native/mock target, absolute DB path, size, mtime,
whether the 16-byte header is plaintext SQLite or not, and whether the key was
loaded or generated.

### Paths, dialogs, and local data

- The default sync folder is an absolute path under the user's Documents
  directory (`Documents/VaultSync`, falling back to the home directory),
  returned by `default_sync_folder`.
- The UI does not accept free-text paths: the local sync folder, optional second
  backup location, audit export target, and legal-hold folder (selected from the
  vault tree) use `tauri-plugin-dialog` native pickers or vault-derived values.
- Capabilities stay limited to `core:default`, `opener:default`, and
  `dialog:default`; the frontend has no filesystem plugin scope. Backend
  commands operate only on paths passed explicitly by the user's picker choices.
- The local sync folder holds plaintext working copies; the UI displays a
  BitLocker warning (or "could not determine" notice) for its volume.
- Bulk import uses native file/folder pickers, copies selected sources into the
  local sync folder, skips symlinks/hidden/system junk, and never overwrites an
  existing destination file unless rename mode creates a numbered copy.
- The legal-hold path field accepts either a relative path typed by the user or
  a folder chosen with a native picker restricted to the local sync folder;
  `/` targets all files. Prefix matching escapes SQL `LIKE` wildcards (`%`, `_`,
  `\`) so typed characters match literally.
- Desktop icon assets in `src-tauri/icons/` are generated from
  `app-icon.svg` with the Tauri icon generator (ink/citron brand mark).

### Kiosk / shared-PC mode

Kiosk mode makes sign-out and the 10-minute idle lock flush a best-effort
`sync_now`, clear the in-memory master key, delete OAuth tokens and the cached
database key from the OS credential store, and optionally overwrite/remove the
local plaintext sync folder before locking. Because tokens and the DB key are
removed, the next user must sign in and restore from remote storage.

## Implemented through Phase 7 and hardening phases A–E

1. Phase 1 local core:
   - SQLCipher-encrypted DB bootstrap (`PRAGMA key` first with raw 256-bit hex
     key, pinned cipher settings, `PRAGMA cipher_version`,
     `PRAGMA integrity_check`), WAL/FULL/FK pragmas, and schema migrations.
   - Windows path sanitization (forbidden characters, `..` rejection, trailing
     dots/spaces, extension-preserving reserved-name guard), `\\?\` helpers, and
     sharing-violation retry handling.
   - Local BLAKE3 hashing and `notify` watcher entrypoint.
   - Files table and sync status UI in React with deduplicated error banner and
     `unknown` pending-change count when the DB is not ready.
2. Phase 2 crypto/vault core:
   - Master-key creation and envelope wrapping (`Argon2id` passphrase KEK +
     separate Base32 recovery key).
   - HKDF-SHA256 subkey derivation.
   - Streaming and byte-slice XChaCha20-Poly1305 chunked encryption with header
     AAD.
   - `get_vault_status`, `create_vault`, and `confirm_recovery_key` wired
     end-to-end in Rust and React, with passphrase strength policy.
3. Phase 3 auth and Drive:
   - OAuth 2.0 PKCE S256 with loopback listener, CSRF/state validation, and
     serialized token refresh.
   - Auth state machine (`signed_out`, `authorized`, `refreshing`,
     `auth_required`).
   - Tokens stored in OS credential storage with chunking above the Windows
     Credential Manager limit.
   - Drive v3 API constrained to `drive.file`, root-scoped `VaultSync`; S3-compatible providers use path-style HTTPS, scoped `VaultSync/` prefix, unique immutable object keys with logical UUID names and `op_id` metadata, `.vaultsync-folder` markers for folders, and snapshot-diff change tokens
     discovery, and 1 MiB resumable chunked uploads.
4. Phase 4 sync engine:
   - `sync/matrix.rs`: 9-row local-vs-remote decision matrix and mass-delete
     guard (`>20` files or `>30%` of tracked files).
   - `sync/retry.rs`: HTTP status classification (401 refresh, 429/5xx/403
     rate-limit backoff with jitter up to 5 min, permanent 400/404, dead-letter
     after 8 attempts).
   - `sync/engine.rs`: `SyncController` single-flight runner, `in_progress` →
     `pending` crash recovery, `op_id` idempotent upload replay, atomic writes
     after BLAKE3 verification, conflict copies
     (`name (conflict PCNAME YYYY-MM-DD).ext`), quarantine of truncated or
     tampered ciphertext so nothing untrusted enters the sync folder, stable
     object-UUID mapping for new Drive objects created by uploads on another
     machine, and `file_versions` recording for superseded upload/download
     versions (pruned later by retention).
   - Tray icon, minimize-on-close, clean shutdown drain, unlock/lock/sync
     commands, conflict resolution, dead-letter listing, and Tauri events.
5. Phase 5 disaster recovery:
   - `ensure_drive_layout` creates `VaultSync/data/`, `_meta/manifest/`,
     `_meta/db-snapshots/`, and `_meta/audit/` and uploads `vault.keys.json`.
   - `create_backup_snapshot` exports a consistent SQLite snapshot via
     `VACUUM INTO`, encrypts it with the `db-snapshot` subkey, stores it locally
     + optional second location + Drive, uploads an encrypted `ManifestSegment`
     (`manifest` subkey) including legal-hold and retention state, and uploads
     an encrypted keyed-audit segment.
   - `select_retained_snapshots` retains the last 14 daily + 8 weekly snapshots.
   - `restore_vault_from_drive` restores via newest valid DB snapshot -> manifest
     fallback -> `*.vault` header scan fallback, supporting `DownloadAll` or
     `OnDemand` with passphrase or recovery key, and restores audit segments.
   - `verify_vault` checks `PRAGMA integrity_check` and decrypts/hashes a sample
     of remote objects.
6. Phase 6 audit, retention, legal hold & UI completion:
   - `audit/mod.rs`: keyed BLAKE3 v2 chain (`entry_hash =
     keyed_BLAKE3(audit_key, prev_hash || canonical_json(entry))` with chain
     version), legacy v1 migration, chain-head verification, CSV/PDF export, and
     encrypted audit segments.
   - `retention/mod.rs`: soft-delete, restore from trash, legal hold, version
     listing, permanent delete, expired-trash purge, version pruning, and
     policy management.
   - UI panels for Trash, audit verification/export with chain head, legal hold
     from vault folders, retention settings, passphrase change, and kiosk mode.
7. Phase 7 compliance docs, optional publish & hardening:
   - `publish/mod.rs`: `PublishProvider` trait and `DisabledPublishProvider`
     enforcing explicit unencrypted confirmation.
   - `docs/COMPLIANCE.md` and `docs/PRIVACY_NOTICE.md`.
8. Follow-up hardening A–E:
   - Safe DB diagnostics, state machine, keyring self-test, single-open
     serialization, cached failures, move-aside recovery, and explicit retry.
   - Windows CI matrix, unsigned MSI/NSIS artifact job, vendored OpenSSL
     SQLCipher, single-instance plugin, and autostart setting.
   - Wipe-and-restore tests covering snapshot, manifest, and header-rebuild
     fallbacks with passphrase and recovery key, including conflict copy,
     soft-delete, legal-hold, retention, and audit-chain assertions.
   - Native dialogs, absolute default sync folder, passphrase confirm/strength
     UI, BitLocker notice, kiosk lock behavior, keyed audit chain hardening,
     retention scheduler tests, and updated docs.
   - Bulk import, mandatory first-run setup wizard, in-app 8-hour auto-sync,
     legal-hold folder picker/typed paths with literal LIKE escaping, custom
     ink/citron icons, Node 24 CI actions, and streaming/hash-reuse sync speed
     improvements.

The OAuth client ID is supplied by `VAULT_SYNC_GOOGLE_CLIENT_ID`. It is public
configuration, not a secret. The Desktop app client secret is supplied by
`VAULT_SYNC_GOOGLE_CLIENT_SECRET` and is sent only to Google's token endpoint
(exchange and refresh); Google documents it as non-confidential for installed
apps. Release builds can embed build-time values under the same variable names
(CI reads them from repository secrets for Windows installers); runtime
environment variables override the embedded defaults. Live Google-account
acceptance testing remains a manual setup step tracked in
`docs/LIVE_TEST_CHECKLIST.md`.
