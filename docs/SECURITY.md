# Vault Sync Security Baseline

This document tracks implementation decisions from the project brief security model.

## Core principles

- Offline-first behavior.
- Zero-knowledge cloud storage.
- No vendor-side telemetry or content access.
- No silent data loss.

## Current baseline

- Tauri app identifier (`com.murrey.vault-sync`) and CSP (`default-src 'self'`; no remote scripts) are enforced in `tauri.conf.json`.
- Command boundary is in Rust; no tokens, keys, or plaintext contents are serialized to the webview.
- Local SQLite is encrypted with SQLCipher (`bundled-sqlcipher`):
  - A 256-bit random key is stored in OS credential storage (`com.murrey.vault-sync.db` / `sqlcipher-key`) via `keyring` and wrapped in `Zeroizing`.
  - `db::open_or_create` applies `PRAGMA key`, verifies `PRAGMA cipher_version` is non-empty, enables WAL/FULL/foreign_keys, and runs `PRAGMA integrity_check` on open.
- Vault key hierarchy core:
  - Random 32-byte master key (`OsRng`).
  - Passphrase envelope with Argon2id (`m=64MiB, t=3, p=1`).
  - Separate recovery-key envelope with grouped Base32 display and confirmation before `vault.keys.json` is written atomically.
  - HKDF-SHA256 subkey derivation returning `Zeroizing<[u8; 32]>`.
  - Unwrapped master keys, DEKs, and decrypted metadata/chunk buffers use `Zeroizing` wrappers.
- File crypto core supports bounded-memory streaming (`encrypt_stream` / `decrypt_stream`) and byte-slice helpers using 1 MiB XChaCha20-Poly1305 STREAM chunks and header-bound metadata AAD.
- Google OAuth uses PKCE S256, random `state`, and a loopback listener bound to `127.0.0.1` that validates method, path, and CSRF `state` before returning HTTP `200 OK`.
- OAuth requests only `drive.file`; tokens and SQLCipher keys are persisted through `keyring` and zeroized on drop.
- Drive upload helper takes a UUID and produces `<uuid>.vault` with `op_id` metadata; `upload_resumable` transfers ciphertext in 1 MiB chunks (256 KiB multiple).
- Vault folder discovery filters `'root' in parents` and searches only for the app's `VaultSync` folder.
- Sync engine security controls:
  - Unlocked master key lives only in Rust `VaultSession` (`Zeroizing<[u8; 32]>`) and is cleared on `lock`.
  - Downloaded objects are decrypted and verified against header-bound BLAKE3 `plaintext_hash` before atomic write to the local sync folder.
  - Conflicts preserve both versions (`name (conflict PCNAME YYYY-MM-DD).ext`); remote deletes move local files to `.vault-trash` via `TrashHandler`; mass-delete guard pauses runs deleting `>20` files or `>30%` of tracked files.
  - Interrupted uploads use idempotency `op_id` (`appProperties`) checked via `find_by_op_id` before re-uploading.
- Disaster recovery security controls:
  - DB snapshots and manifest segments are encrypted with separate HKDF subkeys (`db-snapshot`, `manifest`) and bound to `FileMetadata` AAD + BLAKE3 plaintext hashes.
- Audit, retention & publishing controls:
  - `audit_log` entries are BLAKE3 hash-chained (`entry_hash = BLAKE3(prev_hash || canonical_json)`), verified via `verify_audit_chain`, and never editable or deletable from the UI.
  - Legal hold (`set_legal_hold`) blocks permanent deletion and trash purge.
  - Optional media publishing (`publish/`) is disabled by default (`DisabledPublishProvider`), contains no API secrets, and requires explicit confirmation that published media is unencrypted.
- Hardening:
  - Minimal Tauri capabilities (`core:default`, `opener:default`), strict CSP (`default-src 'self'`), no `unwrap()` in non-test Rust code, and `clippy -- -D warnings` clean.

## Security decisions to enforce in implementation

- Keep all tokens/keys in OS credential storage.
- Never log keys, tokens, plaintext paths, or file contents.
- Use only approved RustCrypto primitives.
- Use encrypted object names and encrypted metadata only.
- Treat all remote metadata as untrusted input.

## Open items

- Complete interactive testing with a real Google OAuth Desktop client and account.
- Run `cargo audit` in an online CI environment and sign Windows installers with an Authenticode certificate before distribution.
- Have a Kenyan advocate review `docs/COMPLIANCE.md` and `docs/PRIVACY_NOTICE.md` prior to pilot rollout.
- Add TanStack Query when installing frontend packages online if desired for query caching/invalidation.
