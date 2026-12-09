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

## Security decisions to enforce in implementation

- Keep all tokens/keys in OS credential storage.
- Never log keys, tokens, plaintext paths, or file contents.
- Use only approved cryptography primitives from the brief.
- Use encrypted object names and encrypted metadata only.
- Treat all remote metadata as untrusted input.

## Open items

- Implement key hierarchy and envelope format.
- Add secure wipe/zeroize for key material handling.
- Add audit hash-chain verification and tamper tests.
- Add restore/disaster-recovery validation flow.
