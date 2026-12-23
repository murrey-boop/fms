# Known Issues

## Linux / WebKitGTK `Gtk-CRITICAL` startup warning

On Linux, launching the app may print two lines similar to:

```
Gtk-CRITICAL: gtk_widget_get_scale_factor: assertion 'GTK_IS_WIDGET (widget)' failed
```

This comes from the WebKitGTK/Tauri webview initialisation during startup, not
from Vault Sync application logic. The system tray icon is created in Tauri's
`setup` hook after the main window has been built, so the warning is not caused
by tray creation timing. It is harmless and Linux-only; Windows builds do not
use WebKitGTK and do not emit this warning. Tracking upstream: Tauri / wry issue
around WebKitGTK scale-factor queries on unrealised widgets.

## Live Google OAuth acceptance test still manual

Automated tests use a mock `DriveApi` and a fake/in-memory OAuth token store.
Initial sign-in, token refresh, and opaque Drive ciphertext have been confirmed
against a real Google OAuth Desktop client
(`VAULT_SYNC_GOOGLE_CLIENT_ID` and `VAULT_SYNC_GOOGLE_CLIENT_SECRET`) and a
real Google Drive account. The remaining live account checks (revoke /
reconnect, second-machine conflict, and clean-VM restore) are covered by
`docs/LIVE_TEST_CHECKLIST.md` and must be run manually. Remember that Google
expires refresh tokens after 7 days while the OAuth consent screen is in
**Testing** status; publish to **In production** for durable tokens.

## Windows-only behavior needs a Windows VM pass

The following behaviors depend on Windows services or paths that are not
available in Linux CI. Their platform-independent logic has unit tests, and the
Windows VM has confirmed the installer, BitLocker notice, Start with Windows,
single-instance focus, `\\?\` long paths, Recycle Bin delete/restore
re-upload, NTFS rename detection, backup, and `verify_vault`. Remaining checks
are tracked in `docs/LIVE_TEST_CHECKLIST.md`:

- Windows Credential Manager storage (`keyring` `windows-native`), including
  chunking for secrets above the ~2.5 KB Credential Manager blob limit and
  refresh-token rotation. The chunking logic is unit-tested on Linux.
- Reserved-name and sharing-violation retry behavior on locked files;
  detection logic is unit-tested, real NTFS sharing semantics require Windows.
- Remote `data/*.vault` removal fallback trash path, kiosk lock, and audit
  tamper/retention behavior on the VM.

## `cargo audit` needs advisory database access

`cargo audit` is wired into GitHub Actions CI and currently passes there. Local
offline environments need a cached advisory database (or network access) to run
the same check.

## Unsigned Windows installer

The Windows MSI/NSIS artifact produced by CI is unsigned until an Authenticode
certificate is configured. Sign before distribution.

## Live S3-compatible acceptance testing is manual

S3-compatible storage (Cloudflare R2, Backblaze B2, AWS S3, Wasabi) is
implemented behind the same `DriveApi` contract as Google Drive. Unit tests
cover configuration normalization, endpoints, credential chunking, synthetic
IDs/path validation, folder markers, key encoding, and snapshot-diff change
tokens, but live bucket checks require real provider credentials and an
internet connection. Use `docs/LIVE_TEST_CHECKLIST.md` with a disposable bucket
to verify save/test connection, upload, download, change replay, trash, backup,
and restore on Windows. Cloudinary is intentionally not part of the design.

## In-app auto-sync only runs while the app is open and unlocked

The approved sync model is an in-app 8-hour timer while Vault Sync is open in
the tray/window, the vault is unlocked, the active storage provider is authorized, and a local
folder is configured. Quitting the app, locking the vault, or revoking access
pauses or stops automatic sync until the next unlock/manual sync; no Windows Task
Scheduler job or headless service is installed.

## Setup wizard completion is per-device

The mandatory production setup checklist is remembered with a small
`localStorage` marker on the current Windows profile/app data. Clearing app
data or using another device/profile shows the wizard again; it is not synced
through Drive and does not store secrets.

## Lost credentials are unrecoverable

If both the vault passphrase and the recovery key are lost, the vault contents
cannot be decrypted. There is no server-side recovery or escrow. Unsynced local
changes are lost if the disk fails; run `Sync now` and `Create backup now`
before hardware changes.

## Local plaintext working copies

The local sync folder stores plaintext working copies of vault files. Disk
encryption (for example BitLocker on Windows) is required to protect them at
rest. The app warns when BitLocker protection appears off or cannot be
determined. Kiosk cache removal is best-effort and cannot guarantee physical
erasure on SSDs.

## Audit log is tamper-evident, not tamper-proof

The keyed BLAKE3 chain detects modifications made without the vault audit key,
but it only records events Vault Sync observes. It cannot see files opened or
changed outside the app, and an attacker controlling the machine and vault keys
can still alter local data. The UI and `docs/SECURITY.md` state this limitation.

## Legal review pending

`docs/COMPLIANCE.md` and `docs/PRIVACY_NOTICE.md` are technical summaries and
privacy templates, not legal advice. Have a qualified Kenyan advocate review
them before commercial deployment.
