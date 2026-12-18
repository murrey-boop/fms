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
Interactive sign-in with a real Google OAuth Desktop client
(`VAULT_SYNC_GOOGLE_CLIENT_ID` and `VAULT_SYNC_GOOGLE_CLIENT_SECRET`) and a
real Google Drive account is covered by `docs/LIVE_TEST_CHECKLIST.md` and must
be run manually. Remember that Google
expires refresh tokens after 7 days while the OAuth consent screen is in
**Testing** status; publish to **In production** for durable tokens.

## Windows-only behavior needs a Windows VM pass

The following behaviors depend on Windows services or paths that are not
available in Linux CI. Their platform-independent logic has unit tests, but final
acceptance requires a Windows VM run (see `docs/LIVE_TEST_CHECKLIST.md`):

- Windows Credential Manager storage (`keyring` `windows-native`), including
  chunking for secrets above the ~2.5 KB Credential Manager blob limit. The
  chunking logic is unit-tested on Linux.
- `\\?\` extended-length path handling against the 260-character `MAX_PATH`
  limit; helper logic is unit-tested on Linux.
- Sharing-violation retry behavior on locked files; detection logic is
  unit-tested, real NTFS sharing semantics require Windows.
- BitLocker volume protection detection via PowerShell/CIM
  (`Win32_EncryptableVolume.ProtectionStatus`); parser/drive-letter logic is
  unit-tested, live WMI query requires Windows.
- Start-with-Windows autostart enable/disable and single-instance focus
  behavior.
- Unsigned MSI/NSIS installer build and installation.
- Recycle Bin integration: local sync deletes go through the OS (Explorer moves
  them to Recycle Bin) and remote deletes move remaining local copies with the
  `trash` crate to the OS Recycle Bin (fallback
  `%LOCALAPPDATA%\com.murrey.vault-sync\trash` if the platform trash is
  unavailable). Restoring a file from the Recycle Bin makes the next sync
  re-upload it. The app's **Trash** button is a separate retention soft-delete
  that does not use the OS Recycle Bin. Verify placement and recovery in the
  Windows Recycle Bin on the Windows VM; the fallback path is unit-tested on
  Linux.
- NTFS file-index rename detection uses `volume_serial_number` + `file_index`
  (obtained via `GetFileInformationByHandle`) on Windows and `dev` + `ino` on
  Unix. Renames preserve the tracked row, version history, and remote identity
  mapping, then upload the renamed ciphertext and trash the old remote object
  after the new upload succeeds. Verify renames (including directory renames,
  case-only renames, and edit-plus-rename) on a real NTFS volume in the Windows
  VM; cross-platform rename logic is integration-tested on Linux.

## `cargo audit` needs advisory database access

`cargo audit` is wired into GitHub Actions CI and currently passes there. Local
offline environments need a cached advisory database (or network access) to run
the same check.

## Unsigned Windows installer

The Windows MSI/NSIS artifact produced by CI is unsigned until an Authenticode
certificate is configured. Sign before distribution.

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
