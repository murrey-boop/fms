import type { FormEvent } from "react";
import type {
  AuthState,
  DiskEncryptionReport,
  RestoreCredKind,
  RestoreMode,
  StorageProvider,
  SyncStatus,
} from "../types";
import {
  autoSyncScheduleLabel,
  relativeTime,
  syncStateLabel,
  type Tone,
} from "../lib/format";
import { Icon } from "../components/Icon";
import {
  Badge,
  Callout,
  Card,
  PageHeader,
  RestoreForm,
  SectionHeading,
  btn,
  cx,
  eyebrowClass,
} from "../components/ui";

function syncTone(state: SyncStatus["state"]): Tone {
  if (state === "idle") return "primary";
  if (state === "pending") return "warning";
  return "neutral";
}

export function OverviewPage({
  status,
  filesCount,
  trashCount,
  deadLetterCount,
  localDir,
  diskEncryption,
  syncBusy,
  syncMessage,
  massDeletePrompt,
  backupMessage,
  authState,
  authBusy,
  authError,
  onSignIn,
  onOpenSettings,
  providerLabel,
  storageProvider,
  onChooseLocalFolder,
  onSyncNow,
  onCreateBackup,
  onVerifyVault,
  restoreOpen,
  onToggleRestore,
  restoreCredKind,
  onRestoreCredKind,
  restoreCredential,
  onRestoreCredential,
  restoreMode,
  onRestoreMode,
  restoreBusy,
  onRestoreSubmit,
  secondaryBackupDir,
  onChooseSecondaryFolder,
  onClearSecondary,
  onOpenActivity,
}: {
  status: SyncStatus | null;
  filesCount: number;
  trashCount: number;
  deadLetterCount: number;
  localDir: string;
  diskEncryption: DiskEncryptionReport | null;
  syncBusy: boolean;
  syncMessage: string | null;
  massDeletePrompt: string | null;
  backupMessage: string | null;
  authState: AuthState;
  authBusy: boolean;
  authError: string | null;
  onSignIn: () => void;
  onOpenSettings: () => void;
  providerLabel: string;
  storageProvider: StorageProvider;
  onChooseLocalFolder: () => void;
  onSyncNow: (allowMassDelete?: boolean) => void;
  onCreateBackup: () => void;
  onVerifyVault: () => void;
  restoreOpen: boolean;
  onToggleRestore: () => void;
  restoreCredKind: RestoreCredKind;
  onRestoreCredKind: (kind: RestoreCredKind) => void;
  restoreCredential: string;
  onRestoreCredential: (value: string) => void;
  restoreMode: RestoreMode;
  onRestoreMode: (mode: RestoreMode) => void;
  restoreBusy: boolean;
  onRestoreSubmit: (event: FormEvent) => void;
  secondaryBackupDir: string;
  onChooseSecondaryFolder: () => void;
  onClearSecondary: () => void;
  onOpenActivity: () => void;
}) {
  const authorized = authState === "authorized";
  const syncReady = authorized && !syncBusy && localDir.trim().length > 0;
  const pending = status?.pending_changes;
  const state = status?.state ?? "unknown";

  return (
    <>
      <PageHeader
        description="One quiet place to see what is sealed, what is moving, and what needs your attention."
        eyebrow="Command center"
        title="Sync at a glance."
      />

      {authState !== "authorized" && (
        <Callout
          icon="cloudOff"
          tone={authState === "auth_required" ? "warning" : "info"}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="font-medium">
                {authState === "auth_required"
                  ? `${providerLabel} needs to be reconnected.`
                  : `${providerLabel} is not connected yet.`}
              </p>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Connect your account to upload, download, verify, or restore encrypted
                objects. Local vault controls keep working offline.
              </p>
            </div>
            {storageProvider === "google_drive" ? (
              <button
                className={btn.primary}
                disabled={authBusy}
                onClick={onSignIn}
                type="button"
              >
                <Icon name="cloud" size={16} />
                {authBusy ? "Waiting for Google…" : "Connect Google Drive"}
              </button>
            ) : (
              <button
                className={btn.primary}
                disabled={authBusy}
                onClick={onOpenSettings}
                type="button"
              >
                <Icon name="cloud" size={16} />
                Open storage settings
              </button>
            )}
          </div>
          {authError && <p className="mt-2 text-xs text-destructive">{authError}</p>}
        </Callout>
      )}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.65fr)_minmax(240px,0.85fr)]">
        <Card className="relative overflow-hidden p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className={eyebrowClass}>Sync pulse</p>
            <Badge tone={syncTone(state)}>
              <span className="size-1.5 rounded-full bg-current" />
              {syncStateLabel(state)}
            </Badge>
          </div>

          <div className="mt-5 flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <div className="flex items-end gap-3">
                <span className="font-display text-6xl leading-none tracking-[-0.04em] text-foreground">
                  {pending ?? "—"}
                </span>
                <span className="pb-1.5 text-sm leading-tight text-muted-foreground">
                  {pending === 1 ? "change waiting" : "changes waiting"}
                  <br />
                  to leave this device
                </span>
              </div>
              <p className="mt-3 flex items-center gap-1.5 text-xs text-muted-foreground">
                <Icon name="clock" size={14} />
                Last sync {relativeTime(status?.last_sync_at)}
              </p>
              <p className="mt-1 flex items-center gap-1.5 text-xs text-muted-foreground">
                <Icon name="refresh" size={14} />
                {autoSyncScheduleLabel(status?.last_sync_at)}
              </p>
              <div className="mt-5 flex flex-wrap items-center gap-2">
                <button
                  className={btn.primary}
                  disabled={!syncReady}
                  onClick={() => onSyncNow(false)}
                  type="button"
                >
                  <Icon className={syncBusy ? "spin-slow" : undefined} name="refresh" size={16} />
                  {syncBusy ? "Syncing…" : "Sync now"}
                </button>
                {!authorized && (
                  <span className="text-xs text-muted-foreground">
                    Connect storage to sync.
                  </span>
                )}
              </div>
            </div>

            <div className="relative mx-auto flex size-36 shrink-0 items-center justify-center sm:mx-0">
              <svg
                aria-hidden="true"
                className="absolute inset-0 size-full"
                viewBox="0 0 160 160"
              >
                <circle cx="80" cy="80" fill="none" r="72" stroke="var(--border)" />
                <circle
                  className="orbit-dash"
                  cx="80"
                  cy="80"
                  fill="none"
                  r="72"
                  stroke="var(--primary)"
                  strokeDasharray="3 15"
                  strokeWidth="1.6"
                />
                <circle cx="80" cy="80" fill="none" r="50" stroke="var(--border)" />
                <circle
                  className="orbit-dash"
                  cx="80"
                  cy="80"
                  fill="none"
                  r="50"
                  stroke="var(--accent)"
                  strokeDasharray="2 11"
                  strokeWidth="1.2"
                  style={{ animationDirection: "reverse" }}
                />
              </svg>
              <div
                className={cx(
                  "flex size-16 items-center justify-center rounded-2xl border bg-card-raised shadow-[0_0_0_6px_var(--card)]",
                  syncBusy
                    ? "border-primary/60 text-primary"
                    : "border-border-strong text-foreground"
                )}
              >
                <Icon
                  className={syncBusy ? "spin-slow" : undefined}
                  name={authorized ? "refresh" : "cloudOff"}
                  size={24}
                />
              </div>
              <span className="absolute right-5 top-5 size-2 rounded-full bg-primary shadow-[0_0_0_4px_color-mix(in_srgb,var(--primary)_20%,transparent)]" />
            </div>
          </div>

          <div className="mt-5 space-y-2">
            {syncMessage && (
              <Callout icon="activity" tone="neutral">
                {syncMessage}
              </Callout>
            )}
            {massDeletePrompt && (
              <Callout icon="alert" tone="danger">
                <p className="font-medium">{massDeletePrompt}</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Confirm only if you intended to remove most of the tracked vault.
                </p>
                <button
                  className={cx(btn.danger, "mt-3")}
                  disabled={syncBusy}
                  onClick={() => onSyncNow(true)}
                  type="button"
                >
                  Confirm mass delete and resume sync
                </button>
              </Callout>
            )}
          </div>
        </Card>

        <Card className="divide-y divide-border">
          <div className="p-4 sm:p-5">
            <p className={eyebrowClass}>Vault footprint</p>
          </div>
          <div className="flex items-center justify-between px-4 py-4 sm:px-5">
            <div>
              <p className="text-sm font-medium">Tracked files</p>
              <p className="mt-0.5 text-xs text-muted-foreground">Active index entries</p>
            </div>
            <span className="font-display text-3xl text-foreground">{filesCount}</span>
          </div>
          <div className="flex items-center justify-between px-4 py-4 sm:px-5">
            <div>
              <p className="text-sm font-medium">In trash</p>
              <p className="mt-0.5 text-xs text-muted-foreground">Reversible for now</p>
            </div>
            <span className="font-display text-3xl text-foreground">{trashCount}</span>
          </div>
          <button
            className="flex w-full items-center justify-between px-4 py-4 text-left transition hover:bg-muted/50 sm:px-5"
            onClick={onOpenActivity}
            type="button"
          >
            <div>
              <p className="text-sm font-medium">Dead letters</p>
              <p className="mt-0.5 text-xs text-muted-foreground">
                {deadLetterCount === 0 ? "Queue is clear" : "Retries exhausted"}
              </p>
            </div>
            <span
              className={cx(
                "font-display text-3xl",
                deadLetterCount > 0 ? "text-destructive" : "text-foreground"
              )}
            >
              {deadLetterCount}
            </span>
          </button>
        </Card>
      </div>

      {deadLetterCount > 0 && (
        <Callout icon="alert" tone="danger">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p>
              {deadLetterCount} sync {deadLetterCount === 1 ? "operation has" : "operations have"}{" "}
              exhausted retries and need review.
            </p>
            <button className={btn.secondary} onClick={onOpenActivity} type="button">
              Review dead letters
              <Icon name="arrowRight" size={15} />
            </button>
          </div>
        </Callout>
      )}

      <Card className="space-y-4 p-5 sm:p-6">
        <SectionHeading
          description="Plaintext working copies are kept here. Choose an absolute folder under Documents, or a location on an encrypted volume."
          icon="folder"
          title="Local workspace"
        />
        <div className="flex flex-wrap items-center gap-2">
          <p className="min-w-56 flex-1 break-all rounded-xl border border-border bg-muted/55 px-3.5 py-2.5 font-mono text-xs text-foreground">
            {localDir || "No sync folder selected"}
          </p>
          <button className={btn.secondary} onClick={onChooseLocalFolder} type="button">
            <Icon name="folder" size={15} />
            Choose folder
          </button>
        </div>

        {diskEncryption && (
          <>
            {diskEncryption.status === "protected" && (
              <Callout icon="shield" tone="success">
                BitLocker protection is on for this volume. The plaintext working copies are
                encrypted at rest by the operating system.
              </Callout>
            )}
            {diskEncryption.status === "unprotected" && (
              <Callout icon="alert" tone="danger">
                <span className="font-medium">BitLocker protection appears to be off.</span>{" "}
                The local sync folder is plaintext on disk. Enable BitLocker or OS disk
                encryption to protect working copies at rest.
              </Callout>
            )}
            {(diskEncryption.status === "unknown" ||
              diskEncryption.status === "not_applicable") && (
              <Callout icon="info" tone="neutral">
                Disk encryption could not be confirmed for this volume. The local sync folder
                is plaintext on disk.{" "}
                {diskEncryption.detail ? <span>{diskEncryption.detail}</span> : null}
              </Callout>
            )}
          </>
        )}
      </Card>

      <Card className="space-y-4 p-5 sm:p-6">
        <SectionHeading
          description="Snapshots preserve the encrypted vault database, manifest, retention state, and audit trail. Restore works from passphrase or recovery key."
          icon="shield"
          title="Backup & recovery"
        />

        <div className="space-y-1.5">
          <span className="block text-xs font-medium text-muted-foreground">
            Optional second backup location
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <p className="min-w-56 flex-1 break-all rounded-xl border border-border bg-muted/55 px-3.5 py-2.5 font-mono text-xs text-foreground">
              {secondaryBackupDir ||
                `Not selected — backups stay in ${providerLabel} and local app data`}
            </p>
            <button
              className={btn.secondary}
              onClick={onChooseSecondaryFolder}
              type="button"
            >
              <Icon name="folder" size={15} />
              Choose location
            </button>
            {secondaryBackupDir && (
              <button className={btn.ghost} onClick={onClearSecondary} type="button">
                Clear
              </button>
            )}
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            className={btn.secondary}
            disabled={syncBusy || !authorized}
            onClick={onCreateBackup}
            type="button"
          >
            <Icon name="spark" size={15} />
            Create backup now
          </button>
          <button
            className={btn.secondary}
            disabled={syncBusy || !authorized}
            onClick={onVerifyVault}
            type="button"
          >
            <Icon name="shield" size={15} />
            Verify vault
          </button>
          <button
            className={btn.secondary}
            disabled={!authorized}
            onClick={onToggleRestore}
            type="button"
          >
            <Icon name="restore" size={15} />
            {restoreOpen ? "Hide restore" : "Restore from storage"}
          </button>
        </div>

        {backupMessage && (
          <Callout icon="checkCircle" tone="success">
            {backupMessage}
          </Callout>
        )}

        {restoreOpen && (
          <div className="animate-rise rounded-xl border border-border bg-muted/35 p-4">
            <div className="mb-3">
              <p className="text-sm font-semibold text-foreground">
                Restore vault from {providerLabel}
              </p>
              <p className="mt-0.5 text-xs text-muted-foreground">
                This replaces the local index with the newest valid snapshot or manifest
                backup available in your VaultSync folder.
              </p>
            </div>
            <RestoreForm
              busy={restoreBusy}
              credKind={restoreCredKind}
              credential={restoreCredential}
              mode={restoreMode}
              onCredKind={onRestoreCredKind}
              onCredential={onRestoreCredential}
              onMode={onRestoreMode}
              onSubmit={onRestoreSubmit}
            />
          </div>
        )}
      </Card>
    </>
  );
}
