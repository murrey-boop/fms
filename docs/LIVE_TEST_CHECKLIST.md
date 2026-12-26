# Vault Sync — Live Test Checklist

This is the manual acceptance script for a real Google account and a clean
Windows VM. Run the automated suites first (`cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test`, `npm run build`).

## Current verification status (2026-12-22)

- Automated validation passes on the current tree: `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`, `cargo test` (including upload
  and new-remote-object version history/conflict tests), and `npm run build`.
- The redesigned "editorial vault ledger" frontend was visually checked in
  Chromium in dark, light, mobile, modal, locked-vault, and onboarding states
  with no console errors.
- The Windows VM acceptance pass confirmed the items marked `[x]` below:
  unsigned MSI/NSIS installation, Google Desktop OAuth sign-in/refresh and
  opaque Drive ciphertext, BitLocker warning behavior, Start with Windows,
  single-instance focus, `\\?\` long paths, Recycle Bin delete/restore
  re-upload, NTFS rename detection, backup snapshots, and `verify_vault`.
- Items left unchecked still require a live account/VM pass. The sync engine
  now populates `file_versions` on upload/download and maps new Drive objects
  by stable object UUID, so version history and real Drive conflicts can be
  exercised by the checklist items below.

## 0. Google OAuth app setup

- [ ] Create a Google Cloud project and an OAuth **Desktop app** client ID.
- [x] Configure the OAuth consent screen. For long-lived refresh tokens set the
      app publishing status to **In production**. While the app is in
      **Testing**, Google expires refresh tokens after 7 days.
- [ ] Launch with the client ID and secret (both are public app configuration
      for installed apps, not user secrets):

  ```bash
  VAULT_SYNC_GOOGLE_CLIENT_ID="your-desktop-client-id" \
  VAULT_SYNC_GOOGLE_CLIENT_SECRET="your-desktop-client-secret" \
  npm run tauri dev
  ```

  For installed builds, export the same variables before `npm run tauri build`
  to embed them, or configure the `VAULT_SYNC_GOOGLE_CLIENT_ID` and
  `VAULT_SYNC_GOOGLE_CLIENT_SECRET` GitHub repository secrets so the CI
  Windows installer embeds them. Runtime environment variables override the
  embedded defaults. If the secret is missing, Google rejects the token
  exchange with `HTTP 400, error: invalid_request`.

## 1. First launch, vault creation, passphrase policy

- [ ] Launch on a clean profile (no `vault.db`, `vault.keys.json`, keyring
      entries).
- [ ] Create a vault with a weak passphrase (`password123`) — rejected with a
      strength/length message.
- [ ] Confirm field mismatch is rejected in the UI.
- [ ] Create a vault with a strong passphrase (12+ chars, score >= 3). Confirm
      the recovery key is shown once and must be typed back.
- [ ] Cancel/close and relaunch: no repeated `hmac check failed` spam in the
      terminal; DB status is `Ready` on the second launch.

## 2. Keyring and DB-open states

- [ ] Delete the `com.murrey.vault-sync.db` / `sqlcipher-key` entry from the OS
      credential store, relaunch: UI shows `key_missing` with Retry / Restore
      from Drive / Move damaged database aside options; no database is
      overwritten.
- [ ] Confirm "Move damaged database aside and start fresh" preserves the old
      file as `vault.db.damaged-<timestamp>` and creates a new DB.
- [ ] On Linux with the keyring daemon stopped, launch: blocking
      "secure storage unavailable" state; no temporary key is generated.
- [ ] UI shows `N changes not yet backed up: unknown` when the DB is not ready.

## 3. Google Drive sign-in and sync

- [x] Connect Google Drive; consent screen requests only `drive.file`.
- [x] Sign-in succeeds through the loopback PKCE callback; auth state becomes
      `authorized`.
- [x] Create a `VaultSync` folder in Drive.
- [x] Pick the local sync folder with the native picker (defaults to an
      absolute path under Documents).
- [x] Sync a few files; verify Drive contains only opaque `<uuid>.vault`
      objects and `vault.keys.json` / encrypted meta segments — no plaintext
      names or contents.
- [ ] Modify a file and sync; verify the new version uploads and version history
      retains the old one.

## 4. Second machine / conflict handling

- [ ] Sign in on a second Windows machine with the same Google account and a
      fresh app data directory.
- [ ] Restore from Drive using the passphrase (or recovery key); verify
      byte-for-byte file contents.
- [ ] Edit the same file on both machines and sync both. Verify a conflict copy
      `name (conflict PCNAME YYYY-MM-DD).ext` is created and neither version is
      lost.

## 5. OAuth revoke and recovery

- [ ] Revoke Vault Sync access in the Google account permissions page.
- [ ] Trigger a sync: auth moves to `auth_required` and the UI prompts to
      reconnect.
- [ ] Sign in again; sync resumes without duplicating files.

## 6. Disaster recovery on a clean Windows VM

- [ ] Create a vault, upload files, create a backup snapshot, soft-delete one
      file, place one folder under legal hold, and verify the audit chain.
- [ ] Wipe the VM app data (DB, keys, keyring entries, sync folder).
- [ ] Restore using the passphrase: verify files, trash state, legal-hold flags,
      and audit chain validity.
- [ ] Repeat restore with the recovery key.
- [ ] Repeat with Drive DB snapshots removed (manifest fallback) and with
      manifests removed (`data/*.vault` header rebuild fallback).

## 7. Safety and onboarding hardening

- [x] On a non-BitLocker volume, the disk-encryption notice warns; on a
      BitLocker-protected volume it reports protected; when detection cannot
      determine, it says so without alarming.
- [ ] Sign out / idle lock with Kiosk / shared-PC mode enabled: vault locks,
      OAuth tokens and the cached DB key are removed from keyring, and the UI
      offers to remove the local plaintext cache.
- [x] Enable "Start with Windows"; sign out and back in and confirm Vault Sync
      launches automatically; disable it and confirm it no longer does.
- [x] Launch the app twice: the single-instance plugin focuses the existing
      window instead of opening a second process.

## 8. Audit, retention, legal hold

- [ ] Verify the audit chain in the UI; confirm the chain-head hash is shown
      and included in CSV/PDF exports.
- [ ] Tamper with a row in the encrypted DB directly; verify the chain is
      reported `TAMPERED`.
- [ ] Leave the app running past the scheduler interval (or restart it):
      expired trash is purged and old versions pruned on the timer and at
      startup.
- [ ] Confirm legal hold blocks both permanent deletion and version pruning for
      held items.
- [ ] Confirm the UI and `docs/SECURITY.md` state the audit log is
      tamper-evident (not tamper-proof) and only records what the app observes.

## 9. Windows packaging

- [x] Build the unsigned MSI/NSIS installer in CI and install on the VM.
- [x] Confirm `\\?\` extended-length paths behave as expected.
- [ ] Confirm reserved names (`CON.txt` etc.) and sharing-violation retries
      behave as expected.
- [ ] Confirm Credential Manager stores tokens/keys successfully (including
      after refresh-token rotation) and that secrets over ~2.5 KB are split.
- [x] Delete a synced file from the local sync folder in Explorer: it lands in
      the Windows Recycle Bin, and `Sync now` trashes its remote object. Restore
      it from the Recycle Bin and run `Sync now` again: it must reappear in the
      app and upload as a new version.
- [ ] Remove a remote `data/*.vault` object in Google Drive and run `Sync now`:
      the local copy moves to the Windows Recycle Bin (fallback
      `%LOCALAPPDATA%\com.murrey.vault-sync\trash` if the Recycle Bin is
      unavailable). Restoring it and syncing must re-upload it.
- [x] Note: the app's file-list **Trash** button is the retention soft-delete;
      it hides the row without touching the local file or the Windows Recycle
      Bin.
- [x] Confirm NTFS file-index rename detection on a real NTFS volume: rename a
      file while the app is closed, rename a folder, perform a case-only rename,
      and edit-plus-rename. Each rename must keep one tracked row (same id and
      version history), upload only the renamed content, trash the old remote
      object, and not create a conflict copy or a delete/upload pair.

## 10. Setup wizard, auto-sync, bulk import, and branding

- [ ] On a clean app-data profile (or after clearing the
      `vault-sync:setup-complete:v1` localStorage entry), unlock the vault: the
      mandatory production setup wizard must appear before the main shell.
- [ ] Confirm "Complete setup & enter vault" stays disabled until the active
      storage provider is connected, a local folder is set, disk encryption is protected or the risk
      checkbox is accepted, the first backup snapshot is created, retention is
      saved, and the audit chain verifies. Relaunching after completion skips
      the wizard on that device.
- [ ] On the Overview page confirm the auto-sync line shows the next 8-hour
      window after a sync; locking the vault pauses scheduling and unlocking
      catches up immediately.
- [ ] In Files, import nested files and a folder: confirm hidden files,
      `Thumbs.db`, `*.tmp`, and symlinks are skipped, unsafe characters are
      sanitized, the default "Skip existing" policy never overwrites, and
      "Keep both" creates numbered copies. Confirm progress updates, Cancel
      stops further copies, and sync starts automatically after an authorized
      import.
- [ ] In Settings, use "Choose folder" for legal hold to pick a nested folder
      inside the local sync folder and confirm the relative prefix is filled;
      confirm `/` protects all tracked files and a typed path containing `%`
      or `_` matches literally.
- [ ] Confirm Settings shows Google Drive as the active default provider and
      S3-compatible storage with a configuration form for Cloudflare R2,
      Backblaze B2, AWS S3, and Wasabi.
- [ ] With a disposable S3-compatible bucket, save R2/B2/AWS/Wasabi settings and
      confirm "Test connection & save" verifies list access before storing
      credentials. Confirm keys are never shown again in the UI.
- [ ] Upload, download, and delete files against the S3 bucket; confirm objects
      live under the configured prefix + `VaultSync/`, `.vault` objects use the
      encoded unique key and logical UUID name, and folder markers appear only
      for empty folders.
- [ ] Switch from Google Drive to S3 (and back) with an existing vault/DB and
      confirm the UI warning, local sync state reset, dirty active files, and
      full re-upload to the newly active provider.
- [ ] Create a backup, verify vault, restore from backup, and purge trash on the
      S3 provider.
- [ ] Confirm the custom ink/citron app icon appears in Explorer, the taskbar,
      the system tray, and the installed MSI/NSIS shortcuts.
