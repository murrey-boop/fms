# FOLLOW-UP BRIEF: stabilise Vault Sync (fix launch failure, prove it works, prepare for Windows)

Context: Vault Sync (Tauri 2 + Rust + React/TS, SQLCipher, Drive sync, client-side encryption) has Phases 1-7 implemented. A review found a launch failure and several unproven areas. **Do not add new features.** Work through the phases below in order, one at a time. After each phase: run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `npm run build`, summarise what changed and what you verified, then wait for my go-ahead.

Ground rules (unchanged): no custom crypto, never log keys/tokens/plaintext paths/file contents, no `unwrap()` in non-test code, ask me before changing the security model, and if something is ambiguous stop and ask.

---

## Phase A: Fix the SQLCipher "unreadable with the current key" failure (highest priority)

### Observed symptoms
On launch the UI shows, three times: `database integrity check failed: database is unreadable with the current key; it may be damaged` (Sync status, Files, Dead letters). The terminal shows ~10 repeats of:

```
ERROR CORE sqlcipher_page_cipher: hmac check failed for pgno=1
ERROR CORE sqlite3Codec: error decrypting page 1 data: 1
ERROR CORE sqlcipher_codec_ctx_set_error 1
```
Also (Linux/WebKitGTK only): `Gtk-CRITICAL: gtk_widget_get_scale_factor: assertion 'GTK_IS_WIDGET (widget)' failed` (twice, at startup).

### What this means
`hmac check failed for pgno=1` = SQLCipher could open the file but page 1 does not authenticate with the key supplied. This is a **key or cipher-settings mismatch** (or a file that was written by a different key), not necessarily corruption. The repetition shows that several commands (`get_sync_status`, `list_files`, `list_dead_letter_errors`) each try to open the DB independently and each retry the failing open.

### Hypotheses to test, most likely first
1. **The keyring is not persisting.** In `keyring` 3.x the platform backends are opt-in Cargo features. If none are enabled it silently uses an in-memory mock store, so every launch generates a NEW db key and the previous DB can never be opened again. Check `Cargo.toml` for the `keyring` features. On Linux also check that a Secret Service provider (gnome-keyring/KWallet) is running and unlocked. On Windows the feature is `windows-native`.
2. A **stale dev database** created by an earlier phase (different key, or created before encryption), or created in a different working directory.
3. `PRAGMA key` is not the first statement on the connection, or cipher settings (`cipher_page_size`, `kdf_iter`, `cipher_compatibility`, hmac/kdf algorithm) differ between code versions.
4. The key is formatted differently between creation and reopen (passphrase text vs raw hex `x'...'`, trailing newline, different encoding).

### Required work
1. **Add safe diagnostics** (never print the key): at startup log (a) which keyring backend is active and whether it is a mock/in-memory store, (b) whether the DB key was *loaded* or *freshly generated*, (c) the DB file's absolute path, size and mtime, (d) whether the first 16 bytes of the file are the plaintext `SQLite format 3\0` header (means NOT encrypted) or not. Reproduce the failure and tell me which hypothesis was true.
2. **Fix the root cause.** Enable the correct `keyring` platform features for Linux dev (`sync-secret-service` or the documented equivalent) and Windows (`windows-native`) and add a startup self-test: write a probe secret, read it back, delete it. If the self-test fails, show a clear blocking error ("secure storage unavailable") instead of generating throwaway keys.
3. **Never silently generate a new key when a DB file already exists.** Implement an explicit state enum for DB open:
   `Ready | Fresh (no file, create) | KeyMissing (file exists, no key in keyring) | WrongKey (hmac failure) | NotEncrypted (plaintext header) | Corrupt (integrity_check fails after a successful key)`.
   Only `Fresh` may create a key and a database.
4. **Use a raw 256-bit key** via `PRAGMA key = "x'<64 hex chars>'"` (no passphrase KDF for the DB key), and **pin all cipher settings explicitly** right after `PRAGMA key` (page size, kdf_iter or raw-key equivalents, `cipher_compatibility`/version) so that a future SQLCipher upgrade cannot change them silently. `PRAGMA key` must be the first statement. Zeroize the key material.
5. **Open once, share everywhere.** `DbRuntime::open_if_needed` must be guarded (Mutex/OnceCell) so concurrent commands never open the file in parallel. Cache a failed state and do NOT retry on every command; expose a `retry_db_open` command instead. This removes the repeated-error spam.
6. **Dev DB location:** store the DB under Tauri's `app_data_dir()` (absolute), never a path relative to the working directory.
7. **Recovery path for WrongKey / KeyMissing / Corrupt:** never auto-delete. Show one friendly error with two actions: "Restore from Drive" (existing wizard) and "Move damaged database aside and start fresh" (renames the file to `vault.db.damaged-<timestamp>` after a confirmation dialog, then creates a fresh DB). Write an audit entry only after a fresh DB exists.
8. **UI error handling:** show a single error banner (deduplicated), not one per panel. Replace the false reassurance: when sync state is `unavailable` or the DB is not `Ready`, "N changes not yet backed up" must display **"unknown"**, never `0`. Add a proper `Unknown` variant to the status type so the frontend cannot accidentally show 0.
9. **Tests:** (a) key persists across two simulated launches using the real keyring backend where available and a trait-injected fake otherwise; (b) each DB-open state in the enum is produced by a dedicated test fixture (fresh, key missing, wrong key, plaintext file, corrupted page after valid key); (c) concurrent `open_if_needed` calls result in exactly one open attempt.
10. **Gtk-CRITICAL warning:** investigate briefly. It is a Linux/WebKitGTK warning that usually comes from tray or window setup running before the window is realised, or from a custom title bar. Check tray-icon creation timing (create it after the window is built / in `setup`). If a clean fix is not obvious within a small effort, document it in `docs/KNOWN_ISSUES.md` as harmless-on-Windows and move on. Do not let this block Phase A.

**Acceptance:** launching twice in a row on Linux keeps the same DB readable; deleting the key from the keyring produces the `KeyMissing` UI (not a crash or silent reset); the terminal no longer prints repeated `hmac check failed` lines; the UI shows "unknown" instead of 0 when the DB is unavailable.

---

## Phase B: Windows build and CI (we develop on Linux but ship on Windows)

1. Add a GitHub Actions workflow with `windows-latest` and `ubuntu-latest` jobs: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `npm ci && npm run build`, and `cargo audit`. Add a separate job that builds the Windows MSI/NSIS installer (unsigned) and uploads it as an artifact.
2. Make SQLCipher build on Windows (use `bundled-sqlcipher-vendored-openssl` or the documented alternative; document required tools such as Perl/NASM in the README).
3. Verify the Windows-specific code paths compile and have tests where possible: Credential Manager storage (note the secret size limit of roughly 2.5 KB; keep stored token blobs small, split or compress if needed), `\\?\` long paths, reserved names, NTFS file-index rename detection, sharing-violation handling, Recycle Bin via the `trash` crate.
4. Add the single-instance plugin so two app instances cannot race on the DB, and add an opt-in "start with Windows" setting.
5. Report any Windows-only code that cannot be tested in CI so I can test it manually on a Windows VM.

**Acceptance:** CI green on both OSes; an unsigned MSI artifact is produced; README lists the Windows build prerequisites.

---

## Phase C: Prove disaster recovery (wipe-and-restore)

1. Confirm whether the automated "total wipe" test from the original brief exists. If not, write it: using a mock `DriveApi`, create a vault with several files (including a conflict copy, a soft-deleted file and a file under legal hold), sync, take a snapshot, then delete the local DB, keyring entries, token store and sync folder, and restore via `restore_vault_from_drive` with (a) the passphrase and (b) the recovery key. Assert that file contents (byte-for-byte), retention state, legal hold flags and the audit chain (still verifies) are restored.
2. Run the same test with **no usable snapshot** (manifest fallback) and with **no manifest** (header-scan fallback).
3. Add tests for: process killed mid-upload then restarted (no duplicates thanks to `op_id`), truncated or tampered ciphertext (quarantined, nothing written to the sync folder), and two devices modifying the same file (conflict copy created, nothing lost).
4. Produce `docs/LIVE_TEST_CHECKLIST.md`: a step-by-step manual script for a real Google account (OAuth app set to "In production"; remind me that "Testing" status expires refresh tokens after 7 days), covering sign-in, upload, download on a second machine, revoke access then recover, and full restore on a clean Windows VM.

**Acceptance:** all scenarios pass in `cargo test`; the checklist exists.

---

## Phase D: Safety and onboarding hardening

1. **Passphrase quality:** minimum 12 characters plus a strength check (e.g. the `zxcvbn` crate, require score >= 3) on vault creation and passphrase change, with a **confirm field** in both flows. Explain in the UI that the encrypted key file lives in Drive, so a weak passphrase can be attacked offline.
2. **Disk encryption notice (Windows):** best-effort check whether the sync folder's volume is BitLocker-protected (without requiring admin, e.g. via the shell property `System.Volume.BitLockerProtection`). If protection is off, show a clear warning during onboarding; if it cannot be determined, say "could not determine" and do not alarm. Explain that the local sync folder is plaintext.
3. **Kiosk / shared-PC mode:** make it actually do what it says: on sign-out or idle lock, flush sync, lock the vault, remove cached keys and tokens from the keyring, and offer to securely remove the local plaintext cache. Add a test.
4. **Absolute paths and native pickers:** replace free-text paths with `tauri-plugin-dialog` pickers (sync folder, second backup location, audit export save dialog, legal-hold folder chosen from the vault tree). Default the sync folder to an absolute path under the user's Documents (e.g. `Documents\VaultSync`), never a relative path. Update capability scopes to the chosen folders only. Remove Linux-specific placeholders such as `/mnt/usb/...` from the UI (use a platform-neutral hint).
5. **Audit log hardening:** switch the chain to BLAKE3 **keyed mode** using the `audit` subkey, add a chain version field, show/export the current chain-head hash, and document clearly in the UI and `docs/SECURITY.md` that the log records what the app observes (it cannot see files opened outside the app) and is tamper-evident, not tamper-proof. Provide a migration for existing dev data.
6. Verify (and write a test if missing) that the retention scheduler actually runs trash purge and version pruning on a timer and at startup, and that legal hold blocks both.

**Acceptance:** tests for each item; manual checklist items added to `docs/LIVE_TEST_CHECKLIST.md`.

---

## Phase E: Documentation and handover

Update `README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md` and `docs/KNOWN_ISSUES.md` to reflect everything above, including: the DB-open state machine, the keyring requirements per OS, the Windows build prerequisites, the recovery limits (lost passphrase + recovery key = unrecoverable; unsynced changes are lost if the disk dies), and an updated checklist where each box is ticked only if a test or manual step proves it.

**Do NOT start the UI restructure (sidebar, onboarding wizard, shadcn/ui migration), Cloudinary work or any new features until I ask.**

Start now with Phase A, step 1 (diagnostics). Report what you find before applying fixes.
