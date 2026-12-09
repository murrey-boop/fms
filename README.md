# Vault Sync

Vault Sync is an offline-first encrypted Windows file manager built with **Tauri 2 (Rust)** and **React + TypeScript**.

## Status

Phase 1 and Phase 2 foundations are in place:
- Tauri 2 + React/TS initialized
- Rust backend module skeleton created (`auth`, `crypto`, `db`, `drive`, `sync`, `vault`, `audit`, `retention`, `paths`, `publish`)
- SQLCipher-ready SQLite bootstrap + initial schema migrations
- Path sanitization implementation for Windows-safe relative paths
- Sync core baseline with BLAKE3 hashing and file watcher entrypoint
- Unit tests for hashing and path sanitization
- Initial Tauri command surface (`get_sync_status`, `list_files`) and Files table shell
- Project/product naming and identifier updated to Vault Sync
- Vault key hierarchy core (`MK`, Argon2id passphrase envelope, recovery-key envelope, HKDF subkeys)
- Chunked file encryption/decryption core (XChaCha20-Poly1305 stream + encrypted metadata)
- `create_vault` backend command writing local `vault.keys.json`

## Run locally

```bash
npm install
npm run build
npm run tauri dev
```

### Arch Linux runtime note

If launch fails with:
`error while loading shared libraries: libjxl.so.0.12`

your system is in a partial-upgrade state (older `libjxl` soname installed). Update system packages fully:

```bash
sudo pacman -Syu
```

## Architecture and security docs

- `docs/ARCHITECTURE.md`
- `docs/SECURITY.md`
