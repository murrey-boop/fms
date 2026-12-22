import type { FormEvent } from "react";
import type { AuthState, FileRow, RetentionPolicy } from "../types";
import { driveStateLabel } from "../lib/format";
import { Icon } from "../components/Icon";
import {
  Badge,
  Callout,
  Card,
  PageHeader,
  SectionHeading,
  Switch,
  btn,
  cx,
  inputClass,
} from "../components/ui";

export function SettingsPage({
  policy,
  onPolicyChange,
  onSaveRetention,
  files,
  trash,
  holdPrefix,
  onHoldPrefix,
  onPickHoldFolder,
  onLegalHold,
  vaultUnlocked,
  currentPassphrase,
  onCurrentPassphrase,
  newPassphrase,
  onNewPassphrase,
  newPassphraseConfirm,
  onNewPassphraseConfirm,
  onChangePassphrase,
  settingsMessage,
  startWithWindows,
  onToggleAutostart,
  kioskMode,
  onKioskMode,
  kioskRemoveCache,
  onKioskRemoveCache,
  onKioskLock,
  vaultBusy,
  authState,
  authBusy,
  authError,
  driveMessage,
  onSignIn,
  onSignOut,
  onCreateDriveFolder,
}: {
  policy: RetentionPolicy;
  onPolicyChange: (next: RetentionPolicy) => void;
  onSaveRetention: (event: FormEvent) => void;
  files: FileRow[];
  trash: FileRow[];
  holdPrefix: string;
  onHoldPrefix: (value: string) => void;
  onPickHoldFolder: () => void;
  onLegalHold: (hold: boolean) => void;
  vaultUnlocked: boolean;
  currentPassphrase: string;
  onCurrentPassphrase: (value: string) => void;
  newPassphrase: string;
  onNewPassphrase: (value: string) => void;
  newPassphraseConfirm: string;
  onNewPassphraseConfirm: (value: string) => void;
  onChangePassphrase: (event: FormEvent) => void;
  settingsMessage: string | null;
  startWithWindows: boolean;
  onToggleAutostart: (enabled: boolean) => void;
  kioskMode: boolean;
  onKioskMode: (enabled: boolean) => void;
  kioskRemoveCache: boolean;
  onKioskRemoveCache: (enabled: boolean) => void;
  onKioskLock: () => void;
  vaultBusy: boolean;
  authState: AuthState;
  authBusy: boolean;
  authError: string | null;
  driveMessage: string | null;
  onSignIn: () => void;
  onSignOut: () => void;
  onCreateDriveFolder: () => void;
}) {
  const authorized = authState === "authorized";
  const holdFolders = Array.from(
    new Set(
      [...files, ...trash].flatMap((file) => {
        const parts = file.rel_path.split("/");
        const folders: string[] = [];
        for (let index = 1; index < parts.length; index += 1) {
          folders.push(parts.slice(0, index).join("/"));
        }
        return folders;
      })
    )
  ).sort();
  const heldFiles = files.filter((file) => file.legal_hold);

  return (
    <>
      <PageHeader
        description="Connection, retention, legal hold, passphrase, and shared-device controls for this vault."
        eyebrow="Controls"
        title="Settings"
      />

      {settingsMessage && (
        <Callout icon="checkCircle" tone="success">
          {settingsMessage}
        </Callout>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="space-y-4 p-5 sm:p-6">
          <SectionHeading
            description="OAuth 2.0 PKCE with the drive.file scope. Only files created by Vault Sync are accessible."
            icon="cloud"
            title="Google Drive connection"
          />
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-muted/35 px-4 py-3">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
                Authorization
              </p>
              <p className="mt-1 text-sm font-medium text-foreground">
                {driveStateLabel(authState)}
              </p>
            </div>
            <Badge
              tone={
                authorized
                  ? "primary"
                  : authState === "auth_required"
                    ? "warning"
                    : "neutral"
              }
            >
              <span
                className={cx(
                  "size-1.5 rounded-full",
                  authorized ? "bg-primary" : "bg-current"
                )}
              />
              {authState.replace(/_/g, " ")}
            </Badge>
          </div>

          <div className="flex flex-wrap gap-2">
            {authorized ? (
              <>
                <button
                  className={btn.secondary}
                  disabled={authBusy}
                  onClick={onCreateDriveFolder}
                  type="button"
                >
                  <Icon name="folder" size={15} />
                  Create VaultSync folder
                </button>
                <button
                  className={btn.ghost}
                  disabled={authBusy}
                  onClick={onSignOut}
                  type="button"
                >
                  Sign out
                </button>
              </>
            ) : (
              <button
                className={btn.primary}
                disabled={authBusy}
                onClick={onSignIn}
                type="button"
              >
                <Icon name="cloud" size={16} />
                {authBusy ? "Waiting for Google…" : "Connect Google Drive"}
              </button>
            )}
          </div>

          {authError && (
            <Callout icon="alert" tone="danger">
              {authError}
            </Callout>
          )}
          {driveMessage && (
            <Callout icon="checkCircle" tone="success">
              {driveMessage}
            </Callout>
          )}
          <p className="text-xs leading-relaxed text-muted-foreground">
            Google Docs, Sheets, and Slides are not supported. Tokens stay in the operating
            system credential store and are never returned to this interface.
          </p>
        </Card>

        <Card className="space-y-4 p-5 sm:p-6">
          <SectionHeading
            description="This device can start Vault Sync at sign-in, or behave like a shared kiosk when you step away."
            icon="monitor"
            title="Device & kiosk"
          />
          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="flex items-center gap-2 text-sm font-medium text-foreground">
                <Icon className="text-muted-foreground" name="refresh" size={15} />
                Start with Windows
              </p>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                Launch Vault Sync automatically when you sign in to this Windows account.
              </p>
            </div>
            <Switch
              checked={startWithWindows}
              label="Start Vault Sync with Windows"
              onChange={onToggleAutostart}
            />
          </div>

          <div className="h-px bg-border" />

          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="flex items-center gap-2 text-sm font-medium text-foreground">
                <Icon className="text-muted-foreground" name="refresh" size={15} />
                Automatic sync
              </p>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                Runs every 8 hours (three times daily) while Vault Sync is open and unlocked,
                plus after unlock and after large imports.
              </p>
            </div>
            <Badge tone="primary">8h</Badge>
          </div>

          <div className="h-px bg-border" />

          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="flex items-center gap-2 text-sm font-medium text-foreground">
                <Icon className="text-muted-foreground" name="lock" size={15} />
                Kiosk / shared-PC mode
              </p>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                Flush sync, lock the vault, and remove OAuth tokens and the cached database key
                after 10 minutes of inactivity or on lock.
              </p>
            </div>
            <Switch
              checked={kioskMode}
              label="Enable kiosk mode"
              onChange={onKioskMode}
            />
          </div>

          {kioskMode && (
            <div className="animate-rise space-y-4 rounded-xl border border-warning/30 bg-warning/[0.06] p-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="text-sm font-medium text-foreground">
                    Also remove plaintext cache
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                    Best-effort overwrite and removal of the local sync folder when locking.
                    SSD wear-levelling and snapshots can retain copies.
                  </p>
                </div>
                <Switch
                  checked={kioskRemoveCache}
                  label="Remove local plaintext cache when locking"
                  onChange={onKioskRemoveCache}
                />
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground">
                After a kiosk lock you will sign in to Google Drive and restore from Drive
                again on this device.
              </p>
              <button
                className={btn.danger}
                disabled={vaultBusy}
                onClick={onKioskLock}
                type="button"
              >
                <Icon name="lock" size={15} />
                {vaultBusy ? "Locking…" : "Lock for kiosk use now"}
              </button>
            </div>
          )}
        </Card>

        <Card className="space-y-4 p-5 sm:p-6">
          <SectionHeading
            description="Old trash is purged and versions beyond these limits are pruned during scheduled maintenance."
            icon="clock"
            title="Retention policy"
          />
          <form className="space-y-4" onSubmit={onSaveRetention}>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <label className="space-y-1.5">
                <span className="block text-xs font-medium text-muted-foreground">
                  Trash days
                </span>
                <input
                  className={cx(inputClass, "font-mono")}
                  min={1}
                  onChange={(event) =>
                    onPolicyChange({
                      ...policy,
                      trash_days: Number(event.target.value),
                    })
                  }
                  type="number"
                  value={policy.trash_days}
                />
                <span className="block text-[10px] leading-snug text-muted-foreground/80">
                  Days before trash is purged.
                </span>
              </label>
              <label className="space-y-1.5">
                <span className="block text-xs font-medium text-muted-foreground">
                  Versions kept
                </span>
                <input
                  className={cx(inputClass, "font-mono")}
                  min={1}
                  onChange={(event) =>
                    onPolicyChange({
                      ...policy,
                      keep_versions: Number(event.target.value),
                    })
                  }
                  type="number"
                  value={policy.keep_versions}
                />
                <span className="block text-[10px] leading-snug text-muted-foreground/80">
                  Minimum retained per file.
                </span>
              </label>
              <label className="space-y-1.5">
                <span className="block text-xs font-medium text-muted-foreground">
                  History days
                </span>
                <input
                  className={cx(inputClass, "font-mono")}
                  min={1}
                  onChange={(event) =>
                    onPolicyChange({
                      ...policy,
                      keep_days: Number(event.target.value),
                    })
                  }
                  type="number"
                  value={policy.keep_days}
                />
                <span className="block text-[10px] leading-snug text-muted-foreground/80">
                  Maximum age of old versions.
                </span>
              </label>
            </div>
            <button className={btn.primary} type="submit">
              <Icon name="check" size={15} />
              Save retention policy
            </button>
          </form>
        </Card>

        <Card className="space-y-4 p-5 sm:p-6">
          <SectionHeading
            description="Place a folder or matter path under hold to block permanent deletion and version pruning for every item beneath it."
            icon="shield"
            title="Legal hold"
          />
          <div className="space-y-1.5">
            <label
              className="block text-xs font-medium text-muted-foreground"
              htmlFor="legal-hold-prefix"
            >
              Folder or matter path
            </label>
            <div className="flex flex-wrap gap-2">
              <input
                className={cx(inputClass, "min-w-52 flex-1 font-mono")}
                disabled={!vaultUnlocked}
                id="legal-hold-prefix"
                list="legal-hold-folders"
                onChange={(event) => onHoldPrefix(event.target.value)}
                placeholder="clients/acme or / for all files"
                value={holdPrefix}
              />
              <button
                className={btn.secondary}
                disabled={!vaultUnlocked}
                onClick={onPickHoldFolder}
                type="button"
              >
                <Icon name="folder" size={15} />
                Choose folder
              </button>
            </div>
            <datalist id="legal-hold-folders">
              <option value="/">Entire vault (all tracked files)</option>
              {holdFolders.map((folder) => (
                <option key={folder} value={folder} />
              ))}
            </datalist>
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              Pick a folder inside your local sync folder, type any relative path, or use{" "}
              <span className="font-mono text-foreground">/</span> for every tracked file.
              Empty folders work too: the hold applies to all matching paths as they sync.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              className={btn.secondary}
              disabled={!holdPrefix.trim() || !vaultUnlocked}
              onClick={() => onLegalHold(true)}
              type="button"
            >
              <Icon name="shield" size={15} />
              Set legal hold
            </button>
            <button
              className={btn.ghost}
              disabled={!holdPrefix.trim() || !vaultUnlocked}
              onClick={() => onLegalHold(false)}
              type="button"
            >
              Clear hold
            </button>
            <button
              className={btn.ghost}
              disabled={!vaultUnlocked}
              onClick={() => onHoldPrefix("/")}
              type="button"
            >
              Protect all files
            </button>
          </div>

          <div className="rounded-xl border border-border bg-muted/35 p-3.5">
            <div className="flex items-center justify-between gap-3">
              <p className="text-xs font-medium text-foreground">Items currently held</p>
              <Badge tone={heldFiles.length > 0 ? "warning" : "neutral"}>
                {heldFiles.length} {heldFiles.length === 1 ? "item" : "items"}
              </Badge>
            </div>
            {heldFiles.length === 0 ? (
              <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
                No active files are under legal hold. Held trash items still appear in Trash
                with a protection badge.
              </p>
            ) : (
              <ul className="mt-2.5 space-y-1.5">
                {heldFiles.slice(0, 6).map((file) => (
                  <li
                    className="flex items-start gap-2 break-all font-mono text-[11px] text-muted-foreground"
                    key={file.rel_path}
                  >
                    <Icon className="mt-0.5 shrink-0 text-warning" name="shield" size={12} />
                    {file.rel_path}
                  </li>
                ))}
                {heldFiles.length > 6 && (
                  <li className="text-[11px] text-muted-foreground">
                    + {heldFiles.length - 6} more held items
                  </li>
                )}
              </ul>
            )}
          </div>
        </Card>

        <Card className="space-y-4 p-5 sm:p-6">
          <SectionHeading
            description="Re-wrap the master key with a new passphrase. Your recovery key is unchanged."
            icon="key"
            title="Change passphrase"
          />
          <form className="space-y-3" onSubmit={onChangePassphrase}>
            <label className="block space-y-1.5">
              <span className="block text-xs font-medium text-muted-foreground">
                Current passphrase
              </span>
              <input
                autoComplete="current-password"
                className={inputClass}
                onChange={(event) => onCurrentPassphrase(event.target.value)}
                required
                type="password"
                value={currentPassphrase}
              />
            </label>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block space-y-1.5">
                <span className="block text-xs font-medium text-muted-foreground">
                  New passphrase
                </span>
                <input
                  autoComplete="new-password"
                  className={inputClass}
                  minLength={12}
                  onChange={(event) => onNewPassphrase(event.target.value)}
                  placeholder="12+ chars, score 3+"
                  required
                  type="password"
                  value={newPassphrase}
                />
              </label>
              <label className="block space-y-1.5">
                <span className="block text-xs font-medium text-muted-foreground">
                  Confirm new passphrase
                </span>
                <input
                  autoComplete="new-password"
                  className={inputClass}
                  minLength={12}
                  onChange={(event) => onNewPassphraseConfirm(event.target.value)}
                  required
                  type="password"
                  value={newPassphraseConfirm}
                />
              </label>
            </div>
            <button className={btn.primary} type="submit">
              <Icon name="key" size={15} />
              Change passphrase
            </button>
          </form>
          <Callout icon="info" tone="neutral">
            A weak passphrase can be attacked offline against the encrypted key file stored in
            Google Drive. Use at least 12 characters and aim for a zxcvbn score of 3 or higher.
          </Callout>
        </Card>

        <Card className="space-y-4 p-5 sm:p-6">
          <SectionHeading
            description="Where your ciphertext lives and who can read it."
            icon="info"
            title="Data residency & privacy"
          />
          <div className="space-y-3 text-sm leading-relaxed text-muted-foreground">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-primary/25 bg-primary/[0.06] px-3.5 py-3">
              <div>
                <p className="text-sm font-medium text-foreground">Google Drive</p>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  Default provider · encrypted vault objects in your own Drive
                </p>
              </div>
              <Badge tone={authorized ? "primary" : "neutral"}>
                {authorized ? "Active" : "Primary"}
              </Badge>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-muted/35 px-3.5 py-3">
              <div>
                <p className="text-sm font-medium text-foreground">S3-compatible storage</p>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  Second provider option · Cloudflare R2, Backblaze B2, AWS S3, Wasabi
                </p>
              </div>
              <Badge tone="neutral">Planned</Badge>
            </div>
            <p>
              Encrypted ciphertext is stored in your own Google Drive account, which Google may
              host outside Kenya. The vendor cannot read your files, file names, or keys.
            </p>
            <p>
              Vault Sync requests only the <code className="font-mono text-foreground">drive.file</code>{" "}
              scope. File names, contents, and keys are encrypted locally before upload.
            </p>
            <p>
              Lost passphrase and lost recovery key means the vault is unrecoverable. There is
              no server-side escrow or backdoor.
            </p>
          </div>
        </Card>
      </div>
    </>
  );
}
