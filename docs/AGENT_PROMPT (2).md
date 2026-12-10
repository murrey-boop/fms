# PROJECT BRIEF: "Vault Sync" — encrypted offline-first Windows file manager (Tauri + Rust + React)

You are a senior Rust/TypeScript engineer and security reviewer. Build this project in the phases at the bottom. Work one phase at a time, run tests and the build after each phase, summarise what changed, and wait for my go-ahead before starting the next phase. Ask me before making any decision that changes the security model.

## 1. Product

A Windows desktop app that keeps a local folder (default `C:\MyFiles`) in sync with the user's OWN Google Drive, with **client-side encryption before upload**, an **audit log**, **retention and recovery**, and **full disaster recovery after a Windows crash or reinstall**.

Target customers (Kenya): lawyers and notaries, accountants, clinics, real estate and land surveyors, architects, insurance/SACCO/microfinance offices, HR firms, schools and NGOs. They hold confidential client documents, so security, recoverability and accountability matter more than features.

Principles:
1. Offline-first: the app is fully usable with no internet. Saving never waits for the network.
2. Zero-knowledge: Google (and I, the vendor) can never read file contents or file names.
3. No vendor servers: no telemetry, no analytics, no accounts on my side. Each client authorises their own Google account.
4. Never lose data silently: conflicts keep both versions; deletes are soft; every action is audited.

## 2. Stack (fixed)

- Tauri 2, **Rust owns everything sensitive**: filesystem watching, hashing, crypto, SQLite, sync engine, Google Drive client, OAuth, key storage.
- Frontend: **TypeScript + React + Vite + Tailwind + shadcn/ui**. UI only. It talks to Rust through `invoke` commands and listens to events. No tokens, keys or file contents ever enter the webview.
- Database: SQLite via **`rusqlite`** with features `bundled-sqlcipher`; `rusqlite_migration` for migrations. `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;`
- Crates: `tokio`, `reqwest` (rustls), `notify` (+ debouncer), `serde`, `thiserror`, `tracing` (no secrets in logs), `keyring`, `chacha20poly1305` (with `stream`), `argon2`, `hkdf`, `sha2`, `blake3`, `zeroize`, `rand` (OsRng), `trash` (Recycle Bin), `uuid`, `base32`.
- **Do not invent cryptography.** Use only the audited RustCrypto primitives above, in the way specified in section 4.

## 3. Architecture (Rust modules under `src-tauri/src/`)

```
auth/        OAuth 2.0 PKCE + loopback listener, token refresh, auth state machine
crypto/      key hierarchy, envelopes, chunked file encryption, recovery key
db/          connection, migrations, queries, snapshot/restore, integrity check
drive/       Drive REST v3 client: files, changes.list, resumable upload, trash
sync/        watcher, trigger scheduler, single-flight runner, diff, conflict rules, retry
vault/       Drive layout, manifest, index rebuild, restore wizard backend
audit/       append-only hash-chained log, verify, export
retention/   trash purge, version pruning, legal hold
paths/       Windows path sanitising, long paths, reserved names
publish/     OPTIONAL Cloudinary publish (media only, see section 11)
commands.rs  Tauri commands + events (the only surface the UI sees)
```

Run the sync engine as a tokio task inside the Rust process, so it keeps working when the window is hidden to the system tray. Closing the window minimises to tray; "Quit" performs a clean shutdown (section 7).

## 4. Security model (implement exactly)

**Key hierarchy**
- `MK` (master key): 32 random bytes from OsRng, created once per vault.
- Two independent envelopes wrap MK with XChaCha20-Poly1305:
  1. **Passphrase envelope**: KEK = Argon2id(passphrase, 16-byte random salt, m=64 MiB, t=3, p=1). Parameters are stored with the envelope.
  2. **Recovery-key envelope**: a separate random 32-byte recovery key, shown to the user ONCE as grouped Base32 (e.g. `ABCD-EFGH-...`), with a "type it back to confirm" step and a print/save option.
- Subkeys derived from MK with HKDF-SHA256 and distinct `info` labels: `file-wrap`, `manifest`, `db-snapshot`, `audit`.
- Both envelopes live in `vault.keys.json` (versioned JSON: salt, KDF params, nonce, ciphertext) in the Drive vault folder AND in a local copy. It contains no plaintext secrets.
- Changing the passphrase re-wraps MK only. It never re-encrypts files.
- A convenience copy of MK may be cached in Windows Credential Manager (`keyring`, DPAPI-protected) when the user enables "remember on this PC". Default OFF in kiosk or shared-PC mode. Provide an idle auto-lock timeout. `zeroize` all key material after use.

**File encryption**
- Per-file random 32-byte DEK, wrapped by the `file-wrap` subkey.
- Content encrypted in 1 MiB chunks with XChaCha20-Poly1305 STREAM construction (`aead::stream`), final-chunk flag set so truncation is detected.
- File format: `magic | version | wrapped DEK | stream nonce prefix | encrypted metadata block | chunks`. The metadata block (relative path, original name, size, plaintext mtime, BLAKE3 of plaintext) is itself encrypted, and the header is bound as AAD.
- Drive object names are random UUIDs, e.g. `data/<uuid>.vault`. **No plaintext file names or paths ever reach Drive.**
- Because nonces are random, ciphertext changes on every encryption. Therefore: never re-encrypt unchanged files. Detect local change with BLAKE3 of the plaintext against `base_hash`; detect remote change with Drive `headRevisionId`/`md5Checksum` of the ciphertext.
- Authentication failure on decrypt = hard error, quarantine the file, log to audit, never write partial plaintext into `C:\MyFiles` (download to `.part`, verify, then atomic rename).

**Other**
- Local SQLite is encrypted with SQLCipher; its key comes from the `db-snapshot`-independent local key stored in Credential Manager, with a fallback derived from MK when unlocked.
- OAuth: PKCE + loopback redirect, scope **`drive.file` only**. Tokens only in Credential Manager. Treat remote names and metadata as untrusted input.
- Tauri capabilities: minimum permissions, fs scope limited to the vault folder and app data dir, strict CSP, no remote code.
- Never log tokens, keys, file contents or plaintext paths. Redact.
- **Google Docs/Sheets/Slides are out of scope** (they cannot be client-side encrypted and, with `drive.file`, the app only sees files it created). Document this in the UI.

## 5. Drive layout and disaster recovery (CRITICAL)

Each client signs in with their own Google account. Layout under one app-created folder `VaultSync` (the `drive.file` scope lets the same app on a new PC see files it created, as long as the same OAuth client ID is used):

```
VaultSync/
  vault.keys.json              (key envelopes)
  data/<uuid>.vault            (encrypted files and encrypted old versions)
  _meta/manifest/              (encrypted manifest segments: path -> uuid, hashes, versions)
  _meta/db-snapshots/          (encrypted SQLite snapshots)
  _meta/audit/                 (encrypted audit-log segments)
```

**Goal: if Windows crashes, the disk dies, or the PC is replaced, a fresh install can fully restore the vault, the app state and the audit log from Drive using only the Google account + (passphrase OR recovery key).**

Implement:
1. **DB snapshots**: after each successful sync run (at most every 15 min) and on clean quit, write a consistent snapshot using the SQLite backup API / `VACUUM INTO`, encrypt it with the `db-snapshot` subkey, upload to `_meta/db-snapshots/`. Retention: last 14 daily + 8 weekly. Also keep the same snapshots locally in `%LOCALAPPDATA%\VaultSync\backups\` and optionally in a user-chosen second location (e.g. `D:\` or USB).
2. **Manifest**: encrypted incremental manifest segments upload with the queue, so the file index can be rebuilt even if no snapshot is available.
3. **Index rebuild fallback**: if no manifest/snapshot is usable, scan `data/` and read each object's header (HTTP Range request) to recover paths and versions.
4. **Startup integrity**: run `PRAGMA integrity_check` and a WAL recovery on every start. If the DB is corrupt, automatically restore the newest valid local snapshot, then reconcile with Drive. Offer a "Verify vault" tool that decrypts a sample and checks hashes.
5. **Atomic writes** for all local files the app creates (write temp, fsync, rename).
6. **Restore wizard (fresh PC)**: sign in with Google -> find the `VaultSync` folder -> enter passphrase or recovery key -> download `vault.keys.json` and unwrap MK -> download latest DB snapshot (or rebuild from manifest/headers) -> verify -> choose "download everything" or "on-demand" -> resume normal sync. Provide this as a UI flow AND a `restore_vault` command.
7. **Write an automated test** that simulates a total wipe (delete local DB, keys cache, tokens, and the `C:\MyFiles` folder) and restores everything from a mock Drive backend.

Known limits to surface honestly in the UI and README:
- Changes not yet synced when a disk dies are lost, so sync quickly and show "N changes not yet backed up".
- If the user loses BOTH the passphrase and the recovery key, the data is unrecoverable by design.
- If the user loses their Google account, the cloud copy is lost (offer periodic "export encrypted backup" to an external drive).
- **Gotcha**: while the Google Cloud OAuth consent screen is in "Testing" status, refresh tokens expire after 7 days. Move the OAuth app to "In production" (drive.file is a low-friction scope) before pilots, and handle `invalid_grant` gracefully.

## 6. Sync engine rules

Triggers (all feed one **single-flight** runner): file watcher (2 s debounce), 5-min poll of `changes.list`, network reconnect, manual sync, app start.

Per-file base state: `base_hash` (BLAKE3 of plaintext at last sync), `remote_md5`, `remote_rev`, NTFS file index for local rename detection. Conflict = both sides changed since base with different content (compare hashes, never clock times).

| Local vs base | Remote vs base | Action |
|---|---|---|
| Changed | Unchanged | Encrypt + upload |
| Unchanged | Changed | Download + decrypt |
| Changed | Changed, same plaintext hash | Update base only |
| Changed | Changed, different | Keep both: remote keeps the name, local saved as `name (conflict PCNAME YYYY-MM-DD).ext`; upload both |
| Deleted | Unchanged | Mark deleted in vault (soft, see retention) |
| Deleted | Changed | Edit wins: restore remote |
| Unchanged | Deleted | Send local to Recycle Bin (`trash` crate) |
| Changed | Deleted | Edit wins: re-upload |
| Deleted | Deleted | Drop mapping |

- **Mass-delete guard**: if a run would delete more than 20 files or 30% of the total, pause and ask the user.
- **Retry policy**: exponential backoff 1 s, 2 s, 4 s ... capped at 5 min, full jitter, honour `Retry-After`; retry 429, 5xx and Drive 403 rate-limit reasons; refresh token once on 401; never retry 400/404; per-file isolation; max 3 parallel transfers; dead-letter after 8 attempts and notify.
- **Interrupted transfers**: resumable upload sessions (chunks in multiples of 256 KB) with the session URI stored in the DB; every queue item has an idempotency `op_id`, tagged on the Drive object via `appProperties` so a replay never duplicates.
- **Windows naming**: strip forbidden chars `< > : " / \ | ? *`, trailing dots/spaces, reserved names (CON, PRN, AUX, NUL, COM1-9, LPT1-9), reject `..` and path separators in remote-derived names, support long paths, handle case-insensitive collisions.
- **Locked files**: on sharing violation, defer without counting toward the 8 attempts. Ignore `~$*`, `*.tmp`, `Thumbs.db`, `desktop.ini`.
- **Auth state machine**: `signed_out | authorised | refreshing | auth_required`. On `auth_required`, pause sync, prompt sign-in, keep local use working.
- **Crash recovery on start**: queue items left `in_progress` go back to `pending`.

## 7. Clean shutdown

On Quit: stop the watcher, let in-flight transfers finish (10 s timeout), write a final DB snapshot, write an audit entry `app_stop`, release locks.

## 8. Audit log

Append-only table `audit_log`, **hash-chained**: `entry_hash = BLAKE3(prev_hash || canonical_json(entry))`. Fields: id, timestamp (UTC), actor (Windows user + app user label), event, object reference, result, details (no contents, no secrets).

Events: vault_created, unlock/lock, passphrase_changed, recovery_key_used, signin/signout, file_created/modified/renamed/moved/opened_via_app, delete_soft, delete_purged, restored_version, conflict_created, sync_started/finished/failed, mass_delete_guard_triggered, legal_hold_set/cleared, retention_policy_changed, export, snapshot_created, restore_performed, publish_to_cloudinary, settings_changed.

Requirements: `verify_audit_chain()` command with a clear pass/fail UI; encrypted segments uploaded to `_meta/audit/` so tampering on one PC is detectable; export to CSV and PDF; the log itself is never editable or deletable from the UI; configurable retention (default 7 years).

## 9. Retention and recovery

- Delete = soft delete into an in-app Trash, kept for a configurable period (default 30 days), then purged by a background job.
- Versioning: keep previous encrypted versions as separate objects. Default policy: last 10 versions or 90 days, whichever is longer. Configurable per vault.
- **Legal hold** flag per folder or matter: blocks purge, version pruning and permanent delete; every change audited.
- Restore UI: file history, restore a version, restore from Trash, "restore a folder to a date".
- Permanent delete = remove all ciphertext objects and versions from Drive and the manifest, with a confirmation dialog and an audit entry (cryptographic erase of that file's DEK).
- Provide a "matter/client folder" convention (top-level folders) that retention and legal hold can target.

## 10. Data protection (Kenya, Data Protection Act 2019) — build the features, do not claim legal compliance

Implement features that make compliance achievable, and write `docs/COMPLIANCE.md` listing them with the caveat that I will have a Kenyan advocate review the legal position:
- No personal data leaves the user's PC/Google account except encrypted blobs. No telemetry by default.
- Data inventory export (what is stored, where, retention rule).
- Data-subject requests: search, export and permanent-delete flows (respecting legal hold).
- Breach/incident log with timestamps (the Act has a 72-hour notification expectation to the regulator, so timestamps matter).
- Cross-border awareness: Google may store data outside Kenya; show a plain-language notice during onboarding.
- Access control for shared PCs: per-Windows-user vault, idle auto-lock, kiosk mode that never persists tokens or keys, "sign out and wipe local cache".
- Provide a privacy-notice template and a short "what the vendor can and cannot see" statement in `docs/`.

## 11. Cloudinary (optional, free plan, Phase 7 only)

- Role: **upload-only "Publish for sharing" for images and video**. Never used for confidential documents, never part of the sync/mirror.
- Files sent to Cloudinary are **unencrypted by nature**: require an explicit per-file confirmation dialog stating this, and write an audit event.
- The Cloudinary API secret must NEVER ship in the app. Use signed uploads: a tiny signing endpoint (Cloudflare Worker or Node) that I host, with rate limiting. Build against a `PublishProvider` trait so the app works with the feature disabled.
- Verify current free-plan limits before relying on them.

## 12. SQLite schema (starting point; refine via migrations)

```sql
CREATE TABLE files (
  id INTEGER PRIMARY KEY, rel_path TEXT NOT NULL UNIQUE,
  remote_id TEXT, object_uuid TEXT, local_key TEXT,
  size INTEGER, mtime INTEGER,
  base_hash TEXT, remote_md5 TEXT, remote_rev TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL,            -- synced|dirty|deleted|conflict|error|quarantined
  deleted_at INTEGER, legal_hold INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
CREATE TABLE file_versions (
  id INTEGER PRIMARY KEY, file_id INTEGER REFERENCES files(id),
  version INTEGER, remote_id TEXT, object_uuid TEXT,
  plaintext_hash TEXT, created_at INTEGER, pruned_at INTEGER
);
CREATE TABLE sync_queue (
  id INTEGER PRIMARY KEY, file_id INTEGER REFERENCES files(id),
  op TEXT NOT NULL,               -- upload|download|trash|move
  op_id TEXT NOT NULL UNIQUE, status TEXT NOT NULL, -- pending|in_progress|done|dead_letter
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER,
  last_error TEXT, upload_url TEXT
);
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT, event TEXT NOT NULL,
  object_ref TEXT, result TEXT, details TEXT,
  prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE retention_policy (scope TEXT PRIMARY KEY, trash_days INTEGER, keep_versions INTEGER, keep_days INTEGER);
CREATE TABLE sync_state (key TEXT PRIMARY KEY, value TEXT);  -- changes_page_token, last_sync_at, auth_state, last_snapshot_at
```

## 13. UI (React + shadcn/ui + Tailwind)

Screens: Onboarding wizard (Google sign-in, create passphrase, show and confirm recovery key, choose backup location, privacy notice) · Files table with sync badge and "N changes not yet backed up" · Sync status/activity · Conflict dialog (compare, keep both, choose) · File history/restore · Trash · Audit log viewer with "Verify chain" and export · Settings (retention, legal hold, backup location, auto-lock, kiosk mode, tray behaviour) · Restore-from-backup wizard · Errors/dead-letter list · Sign-in required banner.

Tauri commands (minimum): `create_vault`, `unlock`, `lock`, `change_passphrase`, `list_files`, `sync_now`, `resolve_conflict`, `list_versions`, `restore_version`, `restore_from_trash`, `soft_delete`, `purge`, `set_legal_hold`, `verify_audit_chain`, `export_audit`, `create_backup_now`, `restore_vault`, `verify_vault`, `get_sync_status`. Events: `sync-progress`, `sync-finished`, `auth-required`, `conflict-detected`, `mass-delete-guard`, `backup-created`, `error`.

Use TanStack Query for state, strict TypeScript, accessible components, English UI with i18n scaffolding (Swahili later).

## 14. Phases and acceptance criteria

1. **Scaffold + local core.** Tauri 2 project, module skeleton, SQLCipher DB + migrations, watcher, hashing, path sanitising, React shell with the Files table. *Accept:* works fully offline; unit tests for path rules and hashing.
2. **Crypto + vault creation.** Key hierarchy, both envelopes, recovery key flow, chunked file encryption/decryption, truncation/tamper tests. *Accept:* round-trip tests, wrong passphrase fails, tampered chunk detected, passphrase change re-wraps only.
3. **Auth + Drive client.** PKCE loopback OAuth, Credential Manager storage, auth state machine, Drive create/upload (resumable)/download/changes.list/trash. *Accept:* integration tests against a mock Drive trait, manual test against a real account.
4. **Sync engine.** Queue, diff, decision matrix, retry scheduler, mass-delete guard, crash recovery, tray + clean shutdown. *Accept:* property/scenario tests for every matrix row and for kill-mid-upload recovery.
5. **Disaster recovery.** Snapshots (Drive + local + optional second location), manifest, index rebuild, integrity check, restore wizard, the total-wipe test. *Accept:* the wipe-and-restore test passes with and without a usable snapshot.
6. **Audit, retention, legal hold, UI completion.** Hash-chained audit with verify/export, trash purge, version pruning, history/restore screens, settings. *Accept:* tamper test breaks `verify_audit_chain`; legal hold blocks purge.
7. **Compliance docs + optional Cloudinary publish + hardening.** `docs/COMPLIANCE.md`, privacy notice template, signed-upload publish role, security review pass (capabilities, CSP, logging, dependency audit with `cargo audit`), installer signing notes. *Accept:* security checklist in README fully ticked or justified.

## 15. Working rules

- Rust edition 2021+, `clippy` clean, `cargo fmt`, `cargo audit` in CI. Errors via `thiserror`; no `unwrap()` in non-test code.
- Define traits (`StorageProvider`, `PublishProvider`, `Clock`) so everything is testable with mocks.
- Write tests alongside code. Do not mark a phase done until its acceptance criteria pass.
- Keep a `docs/ARCHITECTURE.md` and `docs/SECURITY.md` updated as you go. Record every security decision and its reason.
- If something in this brief is ambiguous or conflicts, stop and ask me. Do not silently choose.
- Start now with Phase 1: first print your plan (files you will create, crates and versions you will use), then implement.
