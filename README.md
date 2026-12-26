# Vault Sync

Vault Sync is an offline-first encrypted Windows file manager built with **Tauri 2 (Rust)** and **React + TypeScript**.

## Status

Phases 1–7 and the follow-up hardening phases A–E are implemented:

- Tauri 2 + React/TS + Tailwind v4 semantic theme tokens
- Managed Rust backend state (`PendingVault`, `VaultSession`, `AuthRuntime`, `DbRuntime`, `SyncController`)
- SQLCipher-encrypted local SQLite database with an explicit open state machine (`Ready`, `Fresh`, `KeyMissing`, `WrongKey`, `NotEncrypted`, `Corrupt`, `SecureStorageUnavailable`, `OpenFailed`), pinned cipher settings, serialized first open, cached failures, explicit `retry_db_open`, and move-aside recovery after confirmation
- Persistent OS credential storage per platform (Linux Secret Service, Windows Credential Manager, macOS Keychain) with a startup write/read/delete probe and chunked OAuth token storage for the ~2.5 KB Windows Credential Manager limit
- Passphrase policy (minimum 12 characters plus zxcvbn score >= 3) on vault creation and passphrase change, with confirm fields and offline-attack warning in the UI
- Windows-safe path sanitization (extension-preserving reserved names, `\\?\` extended-length paths, sharing-violation retries, atomic writes)
- Streaming and in-memory XChaCha20-Poly1305 chunked file encryption/decryption with header-bound metadata AAD; Argon2id passphrase envelope and Base32 recovery-key envelope
- OAuth 2.0 PKCE loopback sign-in (`drive.file` scope), serialized token refresh, and auth state machine
- Google Drive v3 client for root `VaultSync` discovery/creation, 1 MiB chunked resumable ciphertext uploads, downloads, change pages, `op_id` lookup, and trash
- S3-compatible storage adapter (`rust-s3`) for Cloudflare R2, Backblaze B2, AWS S3, and Wasabi: path-style HTTPS endpoints, configurable key prefix under `VaultSync/`, lazy folder markers, snapshot-diff change tracking, unique immutable ciphertext keys with logical UUID names and `op_id` metadata, and safe error mapping. Access keys and secrets are stored together in the OS credential store (chunked for the Windows limit) and are never returned to the frontend or written to logs
- Provider selection in Settings and the setup wizard. Google Drive remains the default; switching provider while a vault exists clears local sync state, resets remote mappings, and marks active local files dirty so they re-upload to the new provider
- Sync engine with 9-row conflict decision matrix, mass-delete guard, exponential backoff/dead-letter retry policy, `in_progress` crash recovery, file-identity rename detection (NTFS file index on Windows, inode on Unix), OS Recycle Bin deletion via the `trash` crate with app-managed fallback, ciphertext quarantine for undecryptable or hash-mismatched downloads, conflict copies, preserved `file_versions` history for uploads/downloads, and stable object-UUID mapping for new Drive objects
- Disaster recovery with `VaultSync` Drive layout, encrypted `VACUUM INTO` DB snapshots (local + optional second location + Drive), encrypted manifest segments (including soft-delete, legal-hold, and retention state), encrypted audit segments, `data/*.vault` header rebuild fallback, `verify_vault`, and `restore_vault`
- Keyed BLAKE3 v2 audit hash chain using the `audit` HKDF subkey, legacy v1 chain migration, chain-head display/export, and UI/security documentation that the log is tamper-evident (not tamper-proof) and app-observed only
- Retention policy, soft-delete Trash, version pruning, permanent purge, legal hold, and a scheduled maintenance loop (hourly plus after unlock/restore) that purges expired trash and prunes expired versions
- Safety hardening: native folder/save dialogs, default absolute sync folder under Documents (`VaultSync`), best-effort BitLocker notice for the plaintext local sync folder, single-instance lock, opt-in start-with-Windows autostart, and kiosk/shared-PC lock (flush sync, lock vault, remove tokens and cached DB key from keyring, optional plaintext cache removal)
- Bulk import of selected files or folders into the local sync folder with Windows-safe sanitized paths, symlink/hidden/system-junk skipping, `skip` (default) or numbered `rename` collision handling, cancellable progress events, and automatic follow-up sync
- Mandatory first-run production setup checklist after unlock (storage provider connection, local folder, disk-encryption review or explicit risk acceptance, first encrypted backup snapshot, retention policy saved, audit-chain verification, and 8-hour auto-sync acknowledgement) with a per-device completion marker
- In-app 8-hour automatic sync while Vault Sync is open, unlocked, storage-authorized, and configured with a local folder (plus catch-up after unlock, after imports, and manual sync); custom ink/citron desktop icon set generated from `src-tauri/icons/app-icon.svg`
- Storage providers: Google Drive is the active default; S3-compatible storage supports Cloudflare R2, Backblaze B2, AWS S3, and Wasabi. Cloudinary is intentionally not part of the design
- Optional `PublishProvider` boundary (disabled by default; explicit unencrypted confirmation)
- GitHub Actions CI for Ubuntu and Windows (`fmt`, `clippy`, `test`, `npm build`, `cargo audit`) plus an unsigned Windows MSI/NSIS artifact job
- Compliance and privacy documentation (`docs/COMPLIANCE.md`, `docs/PRIVACY_NOTICE.md`)

Real-account acceptance testing requires a Google OAuth Desktop client ID
(`VAULT_SYNC_GOOGLE_CLIENT_ID`) and Desktop client secret
(`VAULT_SYNC_GOOGLE_CLIENT_SECRET`) and is tracked in
[docs/LIVE_TEST_CHECKLIST.md](docs/LIVE_TEST_CHECKLIST.md). The Windows
installer workflow embeds these values at build time from the repository
secrets of the same names; runtime environment variables override them.

## Recovery limits

- **Lost passphrase and lost recovery key = unrecoverable.** Vault Sync has no
  server-side key escrow or backdoor; if both credentials are lost, the vault
  contents cannot be decrypted.
- **Unsynced changes are lost if the disk dies.** Encrypted remote backup only
  includes what has been synced or backed up; run `Sync now` and
  `Create backup now` before hardware changes.
- **The local sync folder is plaintext on disk.** Protect it with OS disk
  encryption (BitLocker on Windows); the app warns when BitLocker is off or
  cannot be determined.
- **The audit log is tamper-evident, not tamper-proof.** It records what the app
  observes (not files opened or changed outside Vault Sync), and someone who
  controls the machine and vault keys can still alter local data.

## Run locally

```bash
npm install
npm run build
npm run tauri dev
```

For Google Drive development, configure a Google OAuth **Desktop app** client ID
and secret in the shell that launches the app:

```bash
VAULT_SYNC_GOOGLE_CLIENT_ID="your-desktop-client-id" \
VAULT_SYNC_GOOGLE_CLIENT_SECRET="your-desktop-client-secret" \
npm run tauri dev
```

For a local release build (`npm run tauri build`), export the same variables
before building to embed them as defaults in the installer. CI does this for
Windows installers from the `VAULT_SYNC_GOOGLE_CLIENT_ID` and
`VAULT_SYNC_GOOGLE_CLIENT_SECRET` repository secrets. Values supplied to the
installed app at runtime take precedence over the embedded defaults.

The client ID is public application configuration. Google also issues a client
secret for **Desktop app** clients and requires it on the token endpoint;
Google documents this value as non-confidential for installed apps. Vault Sync
sends it only to Google's token endpoint (authorization-code exchange and
refresh), never in the browser authorization URL, logs, or frontend. Tokens and
the local SQLCipher database key are stored in the OS credential store and are
never returned to the frontend. The app requests only the `drive.file` scope.
During OAuth consent-screen testing, Google refresh tokens may expire after
seven days; set the OAuth app to **In production** for durable refresh tokens.

The database key requires persistent OS credential storage: Linux uses Secret
Service (for example GNOME Keyring or KWallet), Windows uses Windows Credential
Store, and macOS uses Keychain. On Linux, unlock the desktop keyring before
launching the app. If secure storage is unavailable, Vault Sync stops database
initialization instead of creating a temporary key. An existing database whose
key is missing is preserved and reported as `KeyMissing`; use Restore from Drive
or explicitly confirm the move-aside recovery action in the UI.

### Windows build prerequisites

Building the Windows MSI/NSIS installer from source (`npm run tauri build`)
requires:

- Windows 10/11 x64 with WebView2 Runtime
- Visual Studio Build Tools with the **Desktop development with C++** workload
  (MSVC toolchain and Windows SDK)
- Rust stable with the `x86_64-pc-windows-msvc` toolchain
- Node.js 22 (with npm)
- **Perl** (for example Strawberry Perl) and **NASM** available on `PATH` —
  required to build the vendored OpenSSL used by
  `bundled-sqlcipher-vendored-openssl`
- Git

The CI workflow builds an **unsigned** MSI/NSIS artifact on `windows-latest`.
Sign the installer with an Authenticode certificate before distribution.

### Linux development prerequisites

CI uses Ubuntu with `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`,
`librsvg2-dev`, `patchelf`, `libgtk-3-dev`, and `libssl-dev`. Builds use the
vendored SQLCipher + OpenSSL feature, so Perl and NASM are also needed if the
vendored OpenSSL build is triggered from source.

### Arch Linux runtime note

If launch fails with:
`error while loading shared libraries: libjxl.so.0.12`

your system is in a partial-upgrade state (older `libjxl` soname installed).
Update system packages fully:

```bash
sudo pacman -Syu
```

## Security & verification status

Automated checks that have been run on the current tree:

- [x] Client-side XChaCha20-Poly1305 STREAM encryption + Argon2id passphrase and Base32 recovery envelopes
- [x] SQLCipher-encrypted local SQLite database with raw 256-bit key, pinned cipher settings, and `PRAGMA integrity_check`
- [x] DB-open state machine tests (fresh, key missing, wrong key, plaintext file, corrupt page, secure storage unavailable, concurrent open serialization)
- [x] OAuth 2.0 PKCE (`drive.file` scope only) + OS credential storage + token chunking tests
- [x] Strict Tauri CSP (`default-src 'self'`) and minimal capabilities (`core:default`, `opener:default`, `dialog:default`)
- [x] Passphrase strength policy tests, keyed audit-chain/tamper/legacy-migration tests, retention scheduler and legal-hold tests, total-wipe restore tests, conflict/retry/quarantine tests
- [x] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `npm run build` pass locally
- [x] GitHub Actions CI passes on both `ubuntu-latest` and `windows-latest`
- [x] `cargo audit` passes against the online advisory database
- [x] Unsigned Windows MSI/NSIS artifact builds and uploads in CI

Manual Windows VM checks confirmed against the installed CI artifact:

- [x] Install the CI-built MSI/NSIS artifact on a Windows VM
- [x] Google Desktop OAuth sign-in/refresh and opaque Drive ciphertext
- [x] BitLocker protection notice, Start with Windows, and single-instance focus
- [x] `\\?\` long paths, Recycle Bin delete/restore re-upload, and NTFS rename detection
- [x] Backup snapshots and `verify_vault`

Remaining manual verification:

- [ ] Sign Windows MSI/NSIS installer with an Authenticode certificate before distribution
- [ ] Complete live Google OAuth revoke/reconnect, second-machine conflict, and clean-VM disaster restore (`docs/LIVE_TEST_CHECKLIST.md`)
- [ ] Manual Windows checks for the mandatory setup wizard, 8-hour auto-sync schedule, bulk import (collision policies, sanitization, cancellation), legal-hold folder picker/typed paths, custom app icon in Explorer/taskbar/tray, Credential Manager chunking/rotation, reserved names/sharing retries, remote `data/*.vault` removal fallback, kiosk lock, and audit tamper/retention behavior

## Architecture, security, compliance, and UI docs

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/SECURITY.md](docs/SECURITY.md)
- [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md)
- [docs/LIVE_TEST_CHECKLIST.md](docs/LIVE_TEST_CHECKLIST.md)
- [docs/COMPLIANCE.md](docs/COMPLIANCE.md)
- [docs/PRIVACY_NOTICE.md](docs/PRIVACY_NOTICE.md)
- [ui-registry.md](ui-registry.md)
