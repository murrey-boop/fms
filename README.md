# Vault Sync

Vault Sync is an offline-first encrypted Windows file manager built with **Tauri 2 (Rust)** and **React + TypeScript**.

## Status

Project scaffold is ready and aligned with the product brief baseline:
- Tauri 2 + React/TS initialized
- Rust backend module skeleton created (`auth`, `crypto`, `db`, `drive`, `sync`, `vault`, `audit`, `retention`, `paths`, `publish`)
- Initial Tauri command surface added (`get_sync_status`)
- Project/product naming and identifier updated to Vault Sync

## Run locally

```bash
npm install
npm run build
npm run tauri dev
```

## Architecture and security docs

- `docs/ARCHITECTURE.md`
- `docs/SECURITY.md`
