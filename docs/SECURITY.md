# Vault Sync Security Baseline

This document tracks implementation decisions from the project brief security model.

## Core principles

- Offline-first behavior.
- Zero-knowledge cloud storage.
- No vendor-side telemetry or content access.
- No silent data loss.

## Current baseline

- Tauri app identifier and product naming are set for Vault Sync.
- Tauri CSP is explicitly set (no remote script sources).
- Command boundary is in Rust; no secrets are exposed to the webview by design.
- SQLCipher-capable SQLite dependency is included (`rusqlite` with `bundled-sqlcipher`).
- Vault key hierarchy core is implemented:
  - Random 32-byte master key.
  - Passphrase envelope with Argon2id (`m=64MiB, t=3, p=1`).
  - Separate recovery-key envelope with grouped Base32 display.
  - HKDF-SHA256 subkey derivation for labeled subkeys.
- File crypto core is implemented with XChaCha20-Poly1305 stream chunks and encrypted metadata bound to header AAD.
- Google OAuth uses PKCE S256, random `state`, and a temporary loopback listener bound to `127.0.0.1`.
- OAuth requests only `drive.file`; tokens are persisted through `keyring` and are not serialized into Tauri command responses.
- Token-bearing data structures are not exposed to the UI; stored token structs and credential JSON strings are zeroized when dropped.
- Drive data upload helper takes a UUID and produces an opaque `<uuid>.vault` object name. Its input is treated as ciphertext and must be encrypted before calling it.
- Vault folder creation is idempotent and only searches for the app's fixed `VaultSync` folder.

## Security decisions to enforce in implementation

- Keep all tokens/keys in OS credential storage.
- Never log keys, tokens, plaintext paths, or file contents.
- Use only approved cryptography primitives from the brief.
- Use encrypted object names and encrypted metadata only.
- Treat all remote metadata as untrusted input.

## Open items

- Complete interactive testing with a real Google OAuth Desktop client and account.
- Review the deployment configuration and app verification requirements for Google OAuth.
- Expand zeroize coverage across all future long-lived key buffers.
- Add audit hash-chain verification and tamper tests.
- Add restore/disaster-recovery validation flow.
