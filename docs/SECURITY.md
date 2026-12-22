# Vault Sync Security Baseline

This document tracks implementation decisions from the project brief security model.

## Core principles

- Offline-first behavior.
- Zero-knowledge cloud storage.
- No vendor-side telemetry or content access.
- No silent data loss.

## Current baseline

- Tauri app identifier (`com.murrey.vault-sync`) and strict CSP
  (`default-src 'self'`; no remote scripts) are enforced in `tauri.conf.json`.
- Minimal capabilities: `core:default`, `opener:default`, and `dialog:default`
  for native folder/save pickers. The frontend has no filesystem plugin access;
  backend commands act only on paths the user selects or vault-derived values.
- Command boundary is in Rust; no tokens, keys, or plaintext contents are
  serialized to the webview. Logging never includes keys, tokens, plaintext file
  paths, or file contents.
- Local SQLite is encrypted with SQLCipher
  (`bundled-sqlcipher-vendored-openssl`):
  - A random 256-bit key is stored in OS credential storage via `keyring` and
    wrapped in `Zeroizing`. Platform features enabled: Secret Service (Linux),
    Windows Credential Manager (`windows-native`), and Keychain (macOS).
  - `PRAGMA key = "x'<64 hex>'"` is the first statement on every connection,
    followed by pinned cipher settings (`cipher_compatibility = 4`,
    `cipher_page_size = 4096`, `kdf_iter = 256000`, HMAC-SHA512,
    PBKDF2-HMAC-SHA512) so a SQLCipher upgrade cannot silently change settings
    and make an existing database unreadable.
  - A startup write/read/delete keyring self-test must pass; failure produces
    `SecureStorageUnavailable` rather than a throwaway key.
  - Explicit DB-open state machine: `Ready`, `Fresh`, `KeyMissing`, `WrongKey`,
    `NotEncrypted`, `Corrupt`, `SecureStorageUnavailable`, `OpenFailed`. Only
    `Fresh` (no database file) may create a key and database. Failures are
    cached and never overwrite or delete existing data; recovery is Restore
    from Drive or an explicitly confirmed move-aside to
    `vault.db.damaged-<timestamp>`.
  - First open is serialized and diagnostics record only the keyring backend,
    key loaded/generated status, absolute DB path, size, mtime, and whether the
    16-byte header is plaintext SQLite.
- Vault key hierarchy:
  - Random 32-byte master key (`OsRng`) and HKDF-SHA256 subkeys
    (`file-wrap`, `manifest`, `db-snapshot`, `audit`).
  - Passphrase envelope with Argon2id (`m=64MiB, t=3, p=1`).
  - Passphrase policy on create and change: minimum 12 characters and zxcvbn
    score >= 3. The UI explains that the encrypted key file lives in Google
    Drive, so a weak passphrase can be attacked offline, and requires a confirm
    field.
  - Separate recovery-key envelope with grouped Base32 display and confirmation
    before `vault.keys.json` is written atomically.
  - Unwrapped master keys, DEKs, and decrypted metadata/chunk buffers use
    `Zeroizing` wrappers.
  - **Recovery limit:** losing both the passphrase and the recovery key makes
    the vault unrecoverable. Unsynced local changes are lost if the disk dies.
- File crypto:
  - Bounded-memory streaming (`encrypt_stream` / `decrypt_stream`) and
    byte-slice helpers using 1 MiB XChaCha20-Poly1305 STREAM chunks and
    header-bound metadata AAD.
  - Downloaded objects are decrypted and verified against the header-bound
    BLAKE3 `plaintext_hash` before atomic write to the local sync folder.
    Truncated, undecryptable, or hash-mismatched ciphertext is quarantined
    outside the sync folder instead of being written into it.
- Google OAuth:
  - PKCE S256, random `state`, and a loopback listener bound to `127.0.0.1`
    that validates method, path, and CSRF `state` before returning HTTP `200 OK`.
  - Requests only `drive.file`.
  - Tokens are persisted through `keyring`, zeroized on drop, and split into
    chunks when larger than the ~2.5 KB Windows Credential Manager blob limit.
- Sync engine:
  - Unlocked master key lives only in Rust `VaultSession`
    (`Zeroizing<[u8; 32]>`) and is cleared on `lock`.
  - Conflicts preserve both versions
    (`name (conflict PCNAME YYYY-MM-DD).ext`).
  - Remote deletes move local files through the `TrashHandler` into the OS
    Recycle Bin / Trash via the `trash` crate, with an app-managed staging
    folder (`%LOCALAPPDATA%\com.murrey.vault-sync\trash` on Windows) as a
    deterministic fallback; undecryptable or
    hash-mismatched ciphertext is quarantined only in app-managed storage, never
    the OS Recycle Bin. Mass-delete guard pauses runs deleting `>20` files or
    `>30%` of tracked files. Restoring a locally deleted/trashed file from the
    Recycle Bin makes the next sync re-upload it as a new version; the app's
    retention soft-delete (`soft_deleted`) leaves an unchanged local copy alone.
  - Local file identity is persisted (`volume_serial_number` + `file_index` on
    Windows via `GetFileInformationByHandle`, `dev` + `ino` on Unix) so renames
    are detected and preserve the tracked row, version history, and remote
    mapping; the renamed content is uploaded and the old remote object trashed
    only after the new upload succeeds. Ambiguous identities are ignored.
  - Interrupted uploads use idempotency `op_id` (`appProperties`) checked via
    `find_by_op_id` before re-uploading.
  - Windows path handling uses sanitized relative paths, extension-preserving
    reserved-name protection, `\\?\` extended-length paths, atomic temp-file
    writes, and retry on sharing violations.
- Disaster recovery:
  - Drive layout has `VaultSync/data/`, `_meta/manifest/`,
    `_meta/db-snapshots/`, and `_meta/audit/`; `vault.keys.json` holds only
    encrypted envelopes.
  - DB snapshots, manifest segments, and audit segments are encrypted with
    separate HKDF subkeys and bound to `FileMetadata` AAD + BLAKE3 plaintext
    hashes. Manifest segments carry soft-delete, legal-hold, and retention
    state; audit segments carry the keyed chain.
  - Restore tries newest valid DB snapshot, then encrypted manifest, then
    `data/*.vault` header rebuild. All paths assert byte-for-byte file restore
    in tests.
- Audit, retention & publishing:
  - `audit_log` is a keyed BLAKE3 v2 hash chain using the `audit` HKDF subkey
    (`entry_hash = keyed_BLAKE3(audit_key, prev_hash || canonical_json(entry))`,
    with `chain_version`). Legacy unkeyed v1 entries are migrated into the
    keyed chain. `verify_audit_chain` returns validity, checked count, broken
    entry id, and the chain-head hash; CSV/PDF exports include the chain version
    and chain head.
  - The audit log is **tamper-evident, not tamper-proof**. It records what the
    app observes and cannot see files opened or changed outside Vault Sync.
    Entries are not editable or deletable from the UI, but a party controlling
    the machine and vault keys could still alter local data.
  - Legal hold blocks permanent deletion and version pruning; the retention
    scheduler runs expired-trash purge and version pruning at startup, hourly,
    and after unlock/restore, skipping held files. Legal-hold prefixes are
    normalized and SQL `LIKE` wildcards (`%`, `_`, `\`) are escaped so typed
    matter paths match literally; `/` applies the hold to all tracked files.
  - Optional media publishing (`publish/`) is disabled by default
    (`DisabledPublishProvider`), contains no API secrets, and requires explicit
    confirmation that published media is unencrypted.
- Local plaintext and shared-PC controls:
  - The local sync folder contains plaintext working copies. Windows onboarding
    performs a best-effort BitLocker check for the sync folder volume via
    PowerShell/CIM (no admin required) and warns when protection is off; when
    detection fails it reports "could not determine" without alarming.
  - Kiosk/shared-PC mode flushes sync best-effort on sign-out or idle lock,
    clears the in-memory master key, deletes OAuth tokens and the cached DB key
    from the OS credential store (forcing sign-in/restore next time), and offers
    best-effort overwrite/removal of the local plaintext cache. Secure erasure
    on SSDs is best-effort, not guaranteed.
  - Single-instance plugin prevents two processes racing on the database.
  - Optional start-with-Windows autostart is off by default and user-controlled.
- Bulk import, auto-sync, and setup wizard:
  - `import_into_vault` copies user-selected files/folders into the plaintext
    local sync folder with sanitized relative paths, skipping symlinks, hidden
    names, ignored temp/OS junk (`Thumbs.db`, `desktop.ini`, `~$*`, `*.tmp`,
    `*.part`), and sources located inside the sync folder. Copies use temporary
    files plus no-clobber persistence (default `skip`; optional numbered
    `rename`), never overwrite an existing destination, and report progress via
    events without exposing file contents.
  - The mandatory first-run setup wizard records only a per-device boolean
    completion marker in `localStorage`; it performs real backend operations
    (Drive connection, backup snapshot, retention save, audit verification) and
    requires explicit acceptance if disk encryption is unprotected or unknown.
  - In-app 8-hour auto-sync uses the same `sync_now` pipeline and auth/session
    checks while Vault Sync is open, unlocked, Drive-authorized, and configured
    with a local folder; it does not add a background service or change the
    crypto model. Locking pauses scheduling.
  - Local BLAKE3 hash reuse only skips re-reading a file when persisted file
    identity, byte size, and nanosecond mtime all still match; all other files
    are streamed through BLAKE3 before upload comparison.
- Hardening:
  - No `unwrap()` in non-test Rust code, `clippy -- -D warnings` clean, and
    `cargo fmt --check` clean.
  - GitHub Actions CI checks Ubuntu and Windows builds and runs `cargo audit`
    plus an unsigned Windows installer job. CI actions use Node-24-compatible
    majors while the app builds on Node 22.
  - Desktop icon assets (`src-tauri/icons/`) are generated from the ink/citron
    `app-icon.svg` brand mark; no default framework icon remains.

## Security decisions to enforce in implementation

- Keep all tokens/keys in OS credential storage.
- Never log keys, tokens, plaintext paths, or file contents.
- Use only approved RustCrypto primitives.
- Use encrypted object names and encrypted metadata only.
- Treat all remote metadata as untrusted input.
- Ask before changing the security model.

## Open items

- Confirm CI is green on both `ubuntu-latest` and `windows-latest` and produce
  the unsigned Windows MSI/NSIS artifact.
- Complete interactive testing with a real Google OAuth Desktop client and
  account, including revoke/recover and clean-VM restore
  (`docs/LIVE_TEST_CHECKLIST.md`).
- Verify Recycle Bin deletion/restore, NTFS file-index rename detection
  (including directory and case-only renames), Credential Manager, BitLocker
  detection, start-with-Windows, single-instance focus, and `\\?\` long paths
  on a Windows VM.
- Sign Windows installers with an Authenticode certificate before distribution.
- Have a Kenyan advocate review `docs/COMPLIANCE.md` and `docs/PRIVACY_NOTICE.md`
  prior to pilot rollout.
