import { FormEvent, useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type SyncStatus = {
  state: "idle" | "pending" | "unknown";
  pending_changes: number | null;
  last_sync_at: number | null;
};

type DbOpenStatus = {
  state:
    | "unopened"
    | "ready"
    | "fresh"
    | "key_missing"
    | "wrong_key"
    | "not_encrypted"
    | "corrupt"
    | "secure_storage_unavailable"
    | "open_failed";
  detail: string | null;
};

type FileRow = {
  rel_path: string;
  state: string;
  version: number;
};

type DeadLetterRow = {
  id: number;
  op: string;
  op_id: string;
  attempts: number;
  last_error: string | null;
};

type SyncSummaryEvent = {
  uploaded: number;
  downloaded: number;
  conflicts: string[];
  soft_deleted_remote: number;
  trashed_local: number;
  dropped: number;
  recovered_queue_items: number;
};

type CreateVaultResponse = {
  recovery_key_display: string;
};

type BackupReport = {
  snapshot_name: string;
  local_path: string;
  secondary_path: string | null;
  manifest_entries: number;
};

type VerificationReport = {
  db_integrity_ok: boolean;
  checked_objects: number;
  failed_objects: string[];
};

type RestoreReport = {
  strategy: string;
  restored_index_entries: number;
  downloaded_files: number;
};

type AuditEntry = {
  id: number;
  ts: number;
  actor: string;
  event: string;
  object_ref: string | null;
  result: string;
};

type AuditVerification = {
  valid: boolean;
  checked_entries: number;
  broken_at_id: number | null;
};

type RetentionPolicy = {
  scope: string;
  trash_days: number;
  keep_versions: number;
  keep_days: number;
};

type AuthState = "signed_out" | "authorized" | "refreshing" | "auth_required";

const buttonBase =
  "inline-flex items-center justify-center rounded-lg border border-input bg-card px-3 py-2 text-sm font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-wait disabled:opacity-65";
const buttonPrimary =
  "inline-flex items-center justify-center rounded-lg border border-primary bg-primary px-3 py-2 text-sm font-medium text-primary-foreground transition-colors hover:opacity-95 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-wait disabled:opacity-65";
const inputClass =
  "w-full rounded-lg border border-input bg-background px-3 py-2 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

function App() {
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [files, setFiles] = useState<FileRow[]>([]);
  const [deadLetters, setDeadLetters] = useState<DeadLetterRow[]>([]);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [dbOpenStatus, setDbOpenStatus] = useState<DbOpenStatus | null>(null);
  const [dbActionBusy, setDbActionBusy] = useState(false);
  const [confirmDbReset, setConfirmDbReset] = useState(false);

  const [vaultExists, setVaultExists] = useState<boolean | null>(null);
  const [vaultUnlocked, setVaultUnlocked] = useState<boolean>(false);
  const [passphrase, setPassphrase] = useState("");
  const [unlockPassphrase, setUnlockPassphrase] = useState("");
  const [recoveryKeyShown, setRecoveryKeyShown] = useState<string | null>(null);
  const [recoveryKeyConfirm, setRecoveryKeyConfirm] = useState("");
  const [vaultBusy, setVaultBusy] = useState(false);
  const [vaultMessage, setVaultMessage] = useState<string | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);

  const [localDir, setLocalDir] = useState("MyFiles");
  const [secondaryBackupDir, setSecondaryBackupDir] = useState("");
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);
  const [massDeletePrompt, setMassDeletePrompt] = useState<string | null>(null);

  const [backupMessage, setBackupMessage] = useState<string | null>(null);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreCredKind, setRestoreCredKind] = useState<"passphrase" | "recovery_key">(
    "passphrase"
  );
  const [restoreCredential, setRestoreCredential] = useState("");
  const [restoreMode, setRestoreMode] = useState<"download_all" | "on_demand">("download_all");
  const [restoreBusy, setRestoreBusy] = useState(false);

  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditVerification, setAuditVerification] = useState<AuditVerification | null>(null);
  const [exportPath, setExportPath] = useState("audit-export.csv");
  const [holdPrefix, setHoldPrefix] = useState("");
  const [currentPassphrase, setCurrentPassphrase] = useState("");
  const [newPassphrase, setNewPassphrase] = useState("");
  const [policy, setPolicy] = useState<RetentionPolicy>({
    scope: "default",
    trash_days: 30,
    keep_versions: 10,
    keep_days: 90,
  });
  const [settingsMessage, setSettingsMessage] = useState<string | null>(null);
  const [kioskMode, setKioskMode] = useState(false);

  const [authState, setAuthState] = useState<AuthState>("signed_out");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [driveMessage, setDriveMessage] = useState<string | null>(null);

  const loadInitialState = useCallback(async () => {
    const errors: string[] = [];
    await Promise.all([
      invoke<SyncStatus>("get_sync_status")
        .then(setStatus)
        .catch((error: unknown) => errors.push(`Sync status: ${String(error)}`)),
      invoke<FileRow[]>("list_files")
        .then(setFiles)
        .catch((error: unknown) => {
          setFiles([]);
          errors.push(`Files: ${String(error)}`);
        }),
      invoke<DeadLetterRow[]>("list_dead_letter_errors")
        .then(setDeadLetters)
        .catch((error: unknown) => {
          setDeadLetters([]);
          errors.push(`Dead letters: ${String(error)}`);
        }),
      invoke<boolean>("get_vault_status")
        .then(setVaultExists)
        .catch((error: unknown) => errors.push(`Vault status: ${String(error)}`)),
      invoke<boolean>("get_vault_lock_state")
        .then(setVaultUnlocked)
        .catch((error: unknown) => errors.push(`Lock state: ${String(error)}`)),
      invoke<AuditEntry[]>("list_audit_log", { limit: 25 })
        .then(setAuditEntries)
        .catch(() => {}),
      invoke<RetentionPolicy>("get_retention_policy")
        .then(setPolicy)
        .catch(() => {}),
      invoke<AuthState>("get_auth_state")
        .then(setAuthState)
        .catch((error: unknown) => setAuthError(String(error))),
    ]);
    const openStatus = await invoke<DbOpenStatus>("get_db_open_status").catch(
      () => null
    );
    setDbOpenStatus(openStatus);
    const dbUnavailable =
      openStatus !== null &&
      !["unopened", "ready", "fresh"].includes(openStatus.state);
    const dbQueryErrors = errors.filter((error) =>
      /^(Sync status|Files|Dead letters):/.test(error)
    );
    const unrelatedErrors = errors.filter(
      (error) => !/^(Sync status|Files|Dead letters):/.test(error)
    );
    if (dbUnavailable && openStatus) {
      setBackendError(
        unrelatedErrors.length > 0 ? unrelatedErrors.join(" | ") : null
      );
    } else {
      setBackendError(
        [...unrelatedErrors, ...new Set(dbQueryErrors)].join(" | ") || null
      );
    }
  }, []);

  useEffect(() => {
    void loadInitialState();
  }, [loadInitialState]);

  useEffect(() => {
    const unlisteners = [
      listen<string>("sync-progress", (e) => setSyncMessage(`Sync: ${e.payload}`)),
      listen<SyncSummaryEvent>("sync-finished", (e) => {
        const s = e.payload;
        setSyncMessage(
          `Synced: ${s.uploaded} uploaded, ${s.downloaded} downloaded, ${s.conflicts.length} conflicts.`
        );
        setMassDeletePrompt(null);
        void loadInitialState();
      }),
      listen<string>("conflict-detected", (e) =>
        setSyncMessage(`Conflict copy created: ${e.payload}`)
      ),
      listen<string>("mass-delete-guard", (e) => setMassDeletePrompt(e.payload)),
      listen<string>("auth-required", (e) => {
        setAuthState("auth_required");
        setAuthError(e.payload);
      }),
      listen<string>("error", (e) => setBackendError(e.payload)),
    ];
    return () => {
      for (const promise of unlisteners) {
        void promise.then((unlisten) => unlisten());
      }
    };
  }, [loadInitialState]);

  async function handleCreateVault(event: FormEvent) {
    event.preventDefault();
    setVaultBusy(true);
    setVaultError(null);
    setVaultMessage(null);
    try {
      const response = await invoke<CreateVaultResponse>("create_vault", {
        passphrase,
      });
      setRecoveryKeyShown(response.recovery_key_display);
      setPassphrase("");
    } catch (error) {
      setVaultError(String(error));
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleConfirmRecoveryKey(event: FormEvent) {
    event.preventDefault();
    setVaultBusy(true);
    setVaultError(null);
    setVaultMessage(null);
    try {
      await invoke("confirm_recovery_key", {
        recoveryKey: recoveryKeyConfirm,
      });
      setRecoveryKeyShown(null);
      setRecoveryKeyConfirm("");
      setVaultExists(true);
      setVaultMessage("Vault created and recovery key confirmed.");
    } catch (error) {
      setVaultError(String(error));
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleUnlockVault(event: FormEvent) {
    event.preventDefault();
    setVaultBusy(true);
    setVaultError(null);
    setVaultMessage(null);
    try {
      await invoke("unlock", { passphrase: unlockPassphrase });
      setVaultUnlocked(true);
      setUnlockPassphrase("");
      setVaultMessage("Vault unlocked.");
    } catch (error) {
      setVaultError(String(error));
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleLockVault() {
    setVaultBusy(true);
    setVaultError(null);
    try {
      await invoke("lock");
      setVaultUnlocked(false);
      setVaultMessage("Vault locked.");
    } catch (error) {
      setVaultError(String(error));
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleSyncNow(allowMassDelete = false) {
    setSyncBusy(true);
    setBackendError(null);
    setSyncMessage("Starting sync…");
    try {
      await invoke<SyncSummaryEvent>("sync_now", {
        localDir,
        allowMassDelete,
      });
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setSyncBusy(false);
    }
  }

  async function handleCreateBackup() {
    setSyncBusy(true);
    setBackendError(null);
    setBackupMessage(null);
    try {
      const report = await invoke<BackupReport>("create_backup_now", {
        secondaryDir: secondaryBackupDir.trim() || null,
      });
      setBackupMessage(
        `Backup ${report.snapshot_name} created (${report.manifest_entries} manifest entries).`
      );
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setSyncBusy(false);
    }
  }

  async function handleVerifyVault() {
    setSyncBusy(true);
    setBackendError(null);
    setBackupMessage(null);
    try {
      const report = await invoke<VerificationReport>("verify_vault");
      setBackupMessage(
        `Verify: DB ${report.db_integrity_ok ? "OK" : "FAILED"}, checked ${report.checked_objects} objects (${report.failed_objects.length} failed).`
      );
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setSyncBusy(false);
    }
  }

  async function handleRestoreVault(event: FormEvent) {
    event.preventDefault();
    setRestoreBusy(true);
    setBackendError(null);
    setBackupMessage(null);
    try {
      const report = await invoke<RestoreReport>("restore_vault", {
        localDir,
        credentialKind: restoreCredKind,
        credential: restoreCredential,
        mode: restoreMode,
      });
      setVaultExists(true);
      setVaultUnlocked(true);
      setRestoreCredential("");
      setRestoreOpen(false);
      setBackupMessage(
        `Restored via ${report.strategy}: ${report.restored_index_entries} entries, ${report.downloaded_files} files downloaded.`
      );
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setRestoreBusy(false);
    }
  }

  async function handleVerifyAudit() {
    setBackendError(null);
    try {
      const res = await invoke<AuditVerification>("verify_audit_chain");
      setAuditVerification(res);
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleExportAudit(format: "csv" | "pdf") {
    setBackendError(null);
    try {
      const saved = await invoke<string>("export_audit", {
        format,
        outputPath: exportPath,
      });
      setSettingsMessage(`Audit log exported to ${saved}`);
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleLegalHold(hold: boolean) {
    if (!holdPrefix.trim()) return;
    setBackendError(null);
    try {
      const count = await invoke<number>("set_legal_hold", {
        pathPrefix: holdPrefix.trim(),
        hold,
      });
      setSettingsMessage(
        `${hold ? "Legal hold set" : "Legal hold cleared"} on ${count} tracked item(s).`
      );
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleChangePassphrase(event: FormEvent) {
    event.preventDefault();
    setBackendError(null);
    setSettingsMessage(null);
    try {
      await invoke("change_passphrase", {
        currentPassphrase,
        newPassphrase,
      });
      setCurrentPassphrase("");
      setNewPassphrase("");
      setSettingsMessage("Passphrase updated (master key re-wrapped).");
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleSaveRetention(event: FormEvent) {
    event.preventDefault();
    setBackendError(null);
    setSettingsMessage(null);
    try {
      await invoke("set_retention_policy", {
        trashDays: Number(policy.trash_days),
        keepVersions: Number(policy.keep_versions),
        keepDays: Number(policy.keep_days),
      });
      setSettingsMessage("Retention policy saved.");
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleSoftDelete(relPath: string) {
    setBackendError(null);
    try {
      await invoke("soft_delete", { relPath });
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function signIn() {
    setAuthBusy(true);
    setAuthError(null);
    setDriveMessage(null);
    setAuthState("refreshing");
    try {
      await invoke("sign_in");
      setAuthState("authorized");
    } catch (error) {
      setAuthState("auth_required");
      setAuthError(String(error));
    } finally {
      setAuthBusy(false);
    }
  }

  async function retryDbOpen() {
    setDbActionBusy(true);
    setBackendError(null);
    try {
      await invoke("retry_db_open");
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setDbActionBusy(false);
      await loadInitialState();
    }
  }

  async function moveDamagedDbAside() {
    setDbActionBusy(true);
    setBackendError(null);
    try {
      const backupName = await invoke<string>("move_damaged_database_aside");
      setConfirmDbReset(false);
      setSyncMessage(
        `Database moved aside as ${backupName}; a fresh local database was created.`
      );
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setDbActionBusy(false);
      await loadInitialState();
    }
  }

  async function signOut() {
    setAuthBusy(true);
    setAuthError(null);
    setDriveMessage(null);
    try {
      await invoke("sign_out");
      setAuthState("signed_out");
    } catch (error) {
      setAuthError(String(error));
    } finally {
      setAuthBusy(false);
    }
  }

  async function createDriveFolder() {
    setAuthBusy(true);
    setAuthError(null);
    setDriveMessage(null);
    try {
      const folder = await invoke<{ name: string }>("create_drive_vault_folder");
      setDriveMessage(`${folder.name} folder ready in Google Drive.`);
    } catch (error) {
      setAuthError(String(error));
    } finally {
      setAuthBusy(false);
    }
  }

  return (
    <main className="mx-auto grid max-w-5xl gap-4 px-4 py-8">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">
          Vault Sync
        </h1>
        <p className="text-sm text-muted-foreground">
          Offline-first encrypted sync
        </p>
      </header>

      {backendError && (
        <section
          aria-live="polite"
          className="rounded-lg border border-destructive/40 bg-card p-4 text-sm text-destructive"
          role="alert"
        >
          {backendError}
        </section>
      )}

      {dbOpenStatus &&
        !["unopened", "ready", "fresh"].includes(dbOpenStatus.state) && (
          <section
            aria-live="polite"
            className="space-y-3 rounded-lg border border-destructive/40 bg-card p-4 text-sm"
            role="alert"
          >
            <p className="font-medium text-destructive">
              Local database status: {dbOpenStatus.state.replace(/_/g, " ")}.
            </p>
            {dbOpenStatus.detail && (
              <p className="text-foreground">{dbOpenStatus.detail}</p>
            )}
            <p className="text-muted-foreground">
              No database contents were deleted. You can retry, restore from Google Drive, or move this database aside and create a fresh local index.
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                className={buttonBase}
                disabled={dbActionBusy}
                onClick={() => void retryDbOpen()}
                type="button"
              >
                Retry database open
              </button>
              <button
                className={buttonBase}
                disabled={dbActionBusy}
                onClick={() => setRestoreOpen(true)}
                type="button"
              >
                Open Restore from Drive
              </button>
              {!confirmDbReset ? (
                <button
                  className={buttonBase}
                  disabled={dbActionBusy || dbOpenStatus.state === "secure_storage_unavailable"}
                  onClick={() => setConfirmDbReset(true)}
                  type="button"
                >
                  Move damaged database aside and start fresh
                </button>
              ) : (
                <>
                  <span className="self-center text-destructive">
                    The old database will be preserved under a timestamped backup name. Continue?
                  </span>
                  <button
                    className={buttonPrimary}
                    disabled={dbActionBusy}
                    onClick={() => void moveDamagedDbAside()}
                    type="button"
                  >
                    Confirm and move aside
                  </button>
                  <button
                    className={buttonBase}
                    disabled={dbActionBusy}
                    onClick={() => setConfirmDbReset(false)}
                    type="button"
                  >
                    Cancel
                  </button>
                </>
              )}
            </div>
          </section>
        )}

      <section className="space-y-3 rounded-lg border border-border bg-card p-4">
        <h2 className="text-lg font-medium text-card-foreground">Sync status</h2>
        <p className="text-sm text-foreground">
          State: <strong>{status?.state ?? "unavailable"}</strong>
        </p>
        <p className="text-sm text-muted-foreground">
          N changes not yet backed up:{" "}
          {status?.pending_changes ?? "unknown"}
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-56 flex-1 space-y-1">
            <label className="block text-sm font-medium" htmlFor="local-sync-dir">
              Local sync folder
            </label>
            <input
              className={inputClass}
              id="local-sync-dir"
              onChange={(e) => setLocalDir(e.target.value)}
              type="text"
              value={localDir}
            />
          </div>
          <button
            className={buttonPrimary}
            disabled={syncBusy || !vaultUnlocked || authState !== "authorized"}
            onClick={() => void handleSyncNow(false)}
            type="button"
          >
            {syncBusy ? "Syncing…" : "Sync now"}
          </button>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            className={buttonBase}
            disabled={syncBusy || !vaultUnlocked || authState !== "authorized"}
            onClick={handleCreateBackup}
            type="button"
          >
            Create backup now
          </button>
          <button
            className={buttonBase}
            disabled={syncBusy || !vaultUnlocked || authState !== "authorized"}
            onClick={handleVerifyVault}
            type="button"
          >
            Verify vault
          </button>
          <button
            className={buttonBase}
            disabled={authState !== "authorized"}
            onClick={() => setRestoreOpen((v) => !v)}
            type="button"
          >
            {restoreOpen ? "Hide restore wizard" : "Restore from Drive"}
          </button>
        </div>
        <div className="space-y-1">
          <label className="block text-sm font-medium" htmlFor="secondary-backup-dir">
            Optional second backup location (e.g., USB drive)
          </label>
          <input
            className={inputClass}
            id="secondary-backup-dir"
            onChange={(e) => setSecondaryBackupDir(e.target.value)}
            placeholder="/mnt/usb/VaultSyncBackups"
            type="text"
            value={secondaryBackupDir}
          />
        </div>
        {backupMessage && (
          <p className="text-sm text-foreground" role="status">
            {backupMessage}
          </p>
        )}
        {restoreOpen && (
          <form
            className="space-y-3 rounded-lg border border-border bg-muted p-3"
            onSubmit={handleRestoreVault}
          >
            <h3 className="text-sm font-medium text-foreground">
              Restore vault from Google Drive
            </h3>
            <div className="grid gap-2 sm:grid-cols-2">
              <label className="space-y-1 text-sm">
                <span className="block font-medium">Credential</span>
                <select
                  className={inputClass}
                  onChange={(e) =>
                    setRestoreCredKind(e.target.value as "passphrase" | "recovery_key")
                  }
                  value={restoreCredKind}
                >
                  <option value="passphrase">Passphrase</option>
                  <option value="recovery_key">Recovery key</option>
                </select>
              </label>
              <label className="space-y-1 text-sm">
                <span className="block font-medium">Restore mode</span>
                <select
                  className={inputClass}
                  onChange={(e) =>
                    setRestoreMode(e.target.value as "download_all" | "on_demand")
                  }
                  value={restoreMode}
                >
                  <option value="download_all">Download everything</option>
                  <option value="on_demand">On-demand</option>
                </select>
              </label>
            </div>
            <label className="block space-y-1 text-sm">
              <span className="block font-medium">
                {restoreCredKind === "passphrase" ? "Vault passphrase" : "Recovery key"}
              </span>
              <input
                className={inputClass}
                onChange={(e) => setRestoreCredential(e.target.value)}
                required
                type={restoreCredKind === "passphrase" ? "password" : "text"}
                value={restoreCredential}
              />
            </label>
            <button className={buttonPrimary} disabled={restoreBusy} type="submit">
              {restoreBusy ? "Restoring…" : "Restore vault"}
            </button>
          </form>
        )}
        {syncMessage && (
          <p className="text-sm text-foreground" role="status">
            {syncMessage}
          </p>
        )}
        {massDeletePrompt && (
          <div
            className="space-y-2 rounded-lg border border-destructive/40 bg-muted p-3 text-sm"
            role="alert"
          >
            <p className="text-destructive">{massDeletePrompt}</p>
            <button
              className={buttonBase}
              disabled={syncBusy}
              onClick={() => void handleSyncNow(true)}
              type="button"
            >
              Confirm mass delete and resume sync
            </button>
          </div>
        )}
      </section>

      <section
        aria-labelledby="vault-heading"
        className="space-y-3 rounded-lg border border-border bg-card p-4"
      >
        <h2 className="text-lg font-medium text-card-foreground" id="vault-heading">
          Encryption vault
        </h2>
        {vaultExists === null ? (
          <p className="text-sm text-muted-foreground">Checking vault status…</p>
        ) : vaultExists ? (
          <div className="space-y-3">
            <p className="text-sm text-foreground">
              Status: <strong>{vaultUnlocked ? "Unlocked" : "Locked"}</strong>
            </p>
            {vaultUnlocked ? (
              <button
                className={buttonBase}
                disabled={vaultBusy}
                onClick={handleLockVault}
                type="button"
              >
                Lock vault
              </button>
            ) : (
              <form className="flex flex-wrap items-end gap-2" onSubmit={handleUnlockVault}>
                <div className="min-w-56 flex-1 space-y-1">
                  <label className="block text-sm font-medium" htmlFor="unlock-passphrase">
                    Unlock passphrase
                  </label>
                  <input
                    className={inputClass}
                    id="unlock-passphrase"
                    onChange={(e) => setUnlockPassphrase(e.target.value)}
                    required
                    type="password"
                    value={unlockPassphrase}
                  />
                </div>
                <button className={buttonPrimary} disabled={vaultBusy} type="submit">
                  {vaultBusy ? "Unlocking…" : "Unlock vault"}
                </button>
              </form>
            )}
          </div>
        ) : recoveryKeyShown ? (
          <form className="space-y-3" onSubmit={handleConfirmRecoveryKey}>
            <p className="text-sm text-muted-foreground">
              Save this recovery key now. It will only be shown once. Type it
              back below to finalize vault creation.
            </p>
            <pre className="overflow-x-auto rounded-lg border border-border bg-muted p-3 font-mono text-sm text-foreground select-all">
              {recoveryKeyShown}
            </pre>
            <div className="space-y-1">
              <label className="block text-sm font-medium" htmlFor="recovery-confirm">
                Confirm recovery key
              </label>
              <input
                className={inputClass}
                id="recovery-confirm"
                onChange={(e) => setRecoveryKeyConfirm(e.target.value)}
                placeholder="ABCD-EFGH-..."
                required
                type="text"
                value={recoveryKeyConfirm}
              />
            </div>
            <button className={buttonPrimary} disabled={vaultBusy} type="submit">
              {vaultBusy ? "Confirming…" : "Confirm recovery key"}
            </button>
          </form>
        ) : (
          <form className="space-y-3" onSubmit={handleCreateVault}>
            <p className="text-sm text-muted-foreground">
              Create your encrypted vault with a strong passphrase.
            </p>
            <div className="space-y-1">
              <label className="block text-sm font-medium" htmlFor="vault-passphrase">
                Vault passphrase
              </label>
              <input
                className={inputClass}
                id="vault-passphrase"
                onChange={(e) => setPassphrase(e.target.value)}
                required
                type="password"
                value={passphrase}
              />
            </div>
            <button className={buttonPrimary} disabled={vaultBusy} type="submit">
              {vaultBusy ? "Creating vault…" : "Create vault"}
            </button>
          </form>
        )}
        {vaultError && (
          <p className="text-sm text-destructive" role="alert">
            {vaultError}
          </p>
        )}
        {vaultMessage && (
          <p className="text-sm text-foreground" role="status">
            {vaultMessage}
          </p>
        )}
      </section>

      <section
        aria-labelledby="drive-heading"
        className="space-y-3 rounded-lg border border-border bg-card p-4"
      >
        <h2 className="text-lg font-medium text-card-foreground" id="drive-heading">
          Google Drive
        </h2>
        <p className="text-sm text-foreground">
          Authorization: <strong>{authState.replace("_", " ")}</strong>
        </p>
        <div className="flex flex-wrap gap-2">
          {authState === "authorized" ? (
            <>
              <button
                className={buttonPrimary}
                disabled={authBusy}
                onClick={createDriveFolder}
                type="button"
              >
                Create VaultSync folder
              </button>
              <button
                className={buttonBase}
                disabled={authBusy}
                onClick={signOut}
                type="button"
              >
                Sign out
              </button>
            </>
          ) : (
            <button
              className={buttonPrimary}
              disabled={authBusy}
              onClick={signIn}
              type="button"
            >
              {authBusy ? "Waiting for sign-in…" : "Connect Google Drive"}
            </button>
          )}
        </div>
        {authError && (
          <p className="text-sm text-destructive" role="alert">
            {authError}
          </p>
        )}
        {driveMessage && (
          <p className="text-sm text-foreground" role="status">
            {driveMessage}
          </p>
        )}
        <p className="text-sm text-muted-foreground">
          Only the <code>drive.file</code> scope is requested. Google Docs,
          Sheets, and Slides are not supported.
        </p>
      </section>

      <section className="space-y-3 rounded-lg border border-border bg-card p-4">
        <h2 className="text-lg font-medium text-card-foreground">Files</h2>
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-3 font-medium">Path</th>
              <th className="p-3 font-medium">State</th>
              <th className="p-3 font-medium">Version</th>
            </tr>
          </thead>
          <tbody>
            {files.length === 0 ? (
              <tr>
                <td className="p-3 text-muted-foreground" colSpan={3}>
                  No files indexed yet.
                </td>
              </tr>
            ) : (
              files.map((file) => (
                <tr className="border-b border-border last:border-b-0" key={file.rel_path}>
                  <td className="p-3">{file.rel_path}</td>
                  <td className="p-3">{file.state}</td>
                  <td className="p-3">
                    <span>{file.version}</span>
                    <button
                      className="ml-3 text-xs text-destructive underline"
                      onClick={() => void handleSoftDelete(file.rel_path)}
                      type="button"
                    >
                      Trash
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </section>

      {deadLetters.length > 0 && (
        <section className="space-y-2 rounded-lg border border-destructive/40 bg-card p-4">
          <h2 className="text-lg font-medium text-destructive">Sync errors (dead-letter)</h2>
          <ul className="space-y-1 text-sm text-foreground">
            {deadLetters.map((item) => (
              <li key={item.id}>
                <code>{item.op}</code> ({item.attempts} attempts):{" "}
                {item.last_error ?? "Unknown error"}
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="space-y-3 rounded-lg border border-border bg-card p-4">
        <h2 className="text-lg font-medium text-card-foreground">Audit log &amp; verification</h2>
        <div className="flex flex-wrap items-end gap-2">
          <button className={buttonBase} onClick={handleVerifyAudit} type="button">
            Verify chain
          </button>
          <div className="min-w-48 flex-1 space-y-1">
            <label className="block text-sm font-medium" htmlFor="audit-export-path">
              Export file path
            </label>
            <input
              className={inputClass}
              id="audit-export-path"
              onChange={(e) => setExportPath(e.target.value)}
              type="text"
              value={exportPath}
            />
          </div>
          <button
            className={buttonBase}
            onClick={() => void handleExportAudit("csv")}
            type="button"
          >
            Export CSV
          </button>
          <button
            className={buttonBase}
            onClick={() => void handleExportAudit("pdf")}
            type="button"
          >
            Export PDF
          </button>
        </div>
        {auditVerification && (
          <p className="text-sm text-foreground" role="status">
            Audit chain: <strong>{auditVerification.valid ? "VALID" : "TAMPERED"}</strong> (
            {auditVerification.checked_entries} entries checked
            {auditVerification.broken_at_id ? `, broken at #${auditVerification.broken_at_id}` : ""})
          </p>
        )}
        <ul className="max-h-40 space-y-1 overflow-y-auto text-xs text-muted-foreground">
          {auditEntries.length === 0 ? (
            <li>No audit entries yet.</li>
          ) : (
            auditEntries.map((entry) => (
              <li key={entry.id}>
                #{entry.id} [{entry.ts}] <strong>{entry.event}</strong> ({entry.result}){" "}
                {entry.object_ref ?? ""}
              </li>
            ))
          )}
        </ul>
      </section>

      <section className="space-y-4 rounded-lg border border-border bg-card p-4">
        <h2 className="text-lg font-medium text-card-foreground">
          Retention, legal hold &amp; settings
        </h2>

        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-56 flex-1 space-y-1">
            <label className="block text-sm font-medium" htmlFor="legal-hold-prefix">
              Matter / folder path for legal hold
            </label>
            <input
              className={inputClass}
              id="legal-hold-prefix"
              onChange={(e) => setHoldPrefix(e.target.value)}
              placeholder="clients/acme"
              type="text"
              value={holdPrefix}
            />
          </div>
          <button
            className={buttonBase}
            onClick={() => void handleLegalHold(true)}
            type="button"
          >
            Set legal hold
          </button>
          <button
            className={buttonBase}
            onClick={() => void handleLegalHold(false)}
            type="button"
          >
            Clear hold
          </button>
        </div>

        <form className="grid gap-2 sm:grid-cols-4" onSubmit={handleSaveRetention}>
          <label className="space-y-1 text-sm">
            <span className="block font-medium">Trash days</span>
            <input
              className={inputClass}
              min={1}
              onChange={(e) =>
                setPolicy((p) => ({ ...p, trash_days: Number(e.target.value) }))
              }
              type="number"
              value={policy.trash_days}
            />
          </label>
          <label className="space-y-1 text-sm">
            <span className="block font-medium">Keep versions</span>
            <input
              className={inputClass}
              min={1}
              onChange={(e) =>
                setPolicy((p) => ({ ...p, keep_versions: Number(e.target.value) }))
              }
              type="number"
              value={policy.keep_versions}
            />
          </label>
          <label className="space-y-1 text-sm">
            <span className="block font-medium">Keep days</span>
            <input
              className={inputClass}
              min={1}
              onChange={(e) =>
                setPolicy((p) => ({ ...p, keep_days: Number(e.target.value) }))
              }
              type="number"
              value={policy.keep_days}
            />
          </label>
          <div className="flex items-end">
            <button className={buttonBase} type="submit">
              Save policy
            </button>
          </div>
        </form>

        {vaultExists && (
          <form className="grid gap-2 sm:grid-cols-3" onSubmit={handleChangePassphrase}>
            <input
              className={inputClass}
              onChange={(e) => setCurrentPassphrase(e.target.value)}
              placeholder="Current passphrase"
              required
              type="password"
              value={currentPassphrase}
            />
            <input
              className={inputClass}
              onChange={(e) => setNewPassphrase(e.target.value)}
              placeholder="New passphrase"
              required
              type="password"
              value={newPassphrase}
            />
            <button className={buttonBase} type="submit">
              Change passphrase
            </button>
          </form>
        )}

        <label className="flex items-center gap-2 text-sm text-foreground">
          <input
            checked={kioskMode}
            onChange={(e) => setKioskMode(e.target.checked)}
            type="checkbox"
          />
          <span>Kiosk / shared-PC mode (sign out and lock after use)</span>
        </label>

        {settingsMessage && (
          <p className="text-sm text-foreground" role="status">
            {settingsMessage}
          </p>
        )}
        <p className="text-xs text-muted-foreground">
          Cross-border notice: Encrypted ciphertext is stored in your own Google Drive
          account, which Google may host outside Kenya. The vendor cannot read your files,
          file names, or keys.
        </p>
      </section>
    </main>
  );
}

export default App;
