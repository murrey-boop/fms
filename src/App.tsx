import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";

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
  chain_version?: number;
};

type AuditVerification = {
  valid: boolean;
  checked_entries: number;
  broken_at_id: number | null;
  chain_head: string;
};

type DiskEncryptionReport = {
  status: "protected" | "unprotected" | "unknown" | "not_applicable";
  detail: string | null;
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
  const [passphraseConfirm, setPassphraseConfirm] = useState("");
  const [unlockPassphrase, setUnlockPassphrase] = useState("");
  const [recoveryKeyShown, setRecoveryKeyShown] = useState<string | null>(null);
  const [recoveryKeyConfirm, setRecoveryKeyConfirm] = useState("");
  const [vaultBusy, setVaultBusy] = useState(false);
  const [vaultMessage, setVaultMessage] = useState<string | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);

  const [localDir, setLocalDir] = useState("");
  const [secondaryBackupDir, setSecondaryBackupDir] = useState("");
  const [diskEncryption, setDiskEncryption] = useState<DiskEncryptionReport | null>(null);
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
  const [auditMessage, setAuditMessage] = useState<string | null>(null);
  const [holdPrefix, setHoldPrefix] = useState("");
  const [currentPassphrase, setCurrentPassphrase] = useState("");
  const [newPassphrase, setNewPassphrase] = useState("");
  const [newPassphraseConfirm, setNewPassphraseConfirm] = useState("");
  const [policy, setPolicy] = useState<RetentionPolicy>({
    scope: "default",
    trash_days: 30,
    keep_versions: 10,
    keep_days: 90,
  });
  const [settingsMessage, setSettingsMessage] = useState<string | null>(null);
  const [kioskMode, setKioskMode] = useState(false);
  const [kioskRemoveCache, setKioskRemoveCache] = useState(false);
  const [startWithWindows, setStartWithWindows] = useState(false);
  const lastActivityRef = useRef(Date.now());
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

  useEffect(() => {
    let cancelled = false;
    void invoke<string>("default_sync_folder")
      .then((path) => {
        if (!cancelled) {
          setLocalDir((current) => current || path);
        }
      })
      .catch(() => {});
    void invoke<boolean>("get_autostart_enabled")
      .then((enabled) => {
        if (!cancelled) setStartWithWindows(enabled);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const folder = localDir.trim();
    if (!folder) {
      setDiskEncryption(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void invoke<DiskEncryptionReport>("check_disk_encryption", {
        syncDir: folder,
      })
        .then((report) => {
          if (!cancelled) setDiskEncryption(report);
        })
        .catch(() => {
          if (!cancelled) {
            setDiskEncryption({ status: "unknown", detail: null });
          }
        });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [localDir]);

  useEffect(() => {
    const touch = () => {
      lastActivityRef.current = Date.now();
    };
    window.addEventListener("pointerdown", touch);
    window.addEventListener("keydown", touch);
    return () => {
      window.removeEventListener("pointerdown", touch);
      window.removeEventListener("keydown", touch);
    };
  }, []);

  useEffect(() => {
    if (!kioskMode || !vaultUnlocked) return;
    const timer = window.setInterval(() => {
      if (Date.now() - lastActivityRef.current > 10 * 60 * 1000 && !vaultBusy) {
        lastActivityRef.current = Date.now();
        void handleKioskLock(kioskRemoveCache);
      }
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [kioskMode, vaultUnlocked, kioskRemoveCache, vaultBusy, localDir, authState]);

  async function handleCreateVault(event: FormEvent) {
    event.preventDefault();
    if (passphrase !== passphraseConfirm) {
      setVaultError("Passphrases do not match.");
      return;
    }
    setVaultBusy(true);
    setVaultError(null);
    setVaultMessage(null);
    try {
      const response = await invoke<CreateVaultResponse>("create_vault", {
        passphrase,
      });
      setRecoveryKeyShown(response.recovery_key_display);
      setPassphrase("");
      setPassphraseConfirm("");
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
    if (kioskMode) {
      await handleKioskLock(kioskRemoveCache);
      return;
    }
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
    setAuditMessage(null);
    try {
      const res = await invoke<AuditVerification>("verify_audit_chain");
      setAuditVerification(res);
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleExportAudit(format: "csv" | "pdf") {
    setBackendError(null);
    setAuditMessage(null);
    try {
      const outputPath = await save({
        defaultPath: `vault-sync-audit.${format}`,
        filters: [
          {
            name: format.toUpperCase(),
            extensions: [format],
          },
        ],
      });
      if (!outputPath) return;
      const saved = await invoke<string>("export_audit", {
        format,
        outputPath,
      });
      setAuditMessage(`Audit log exported to ${saved}`);
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function chooseLocalFolder() {
    try {
      const selected = await open({
        directory: true,
        multiple: false,
        defaultPath: localDir || undefined,
        title: "Choose local sync folder",
      });
      if (typeof selected === "string") {
        setLocalDir(selected);
      }
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function chooseSecondaryFolder() {
    try {
      const selected = await open({
        directory: true,
        multiple: false,
        defaultPath: secondaryBackupDir || undefined,
        title: "Choose second backup location",
      });
      if (typeof selected === "string") {
        setSecondaryBackupDir(selected);
      }
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleKioskLock(removeCache: boolean) {
    setVaultBusy(true);
    setBackendError(null);
    try {
      if (vaultUnlocked && authState === "authorized" && localDir.trim()) {
        try {
          await invoke("sync_now", { localDir, allowMassDelete: false });
        } catch {
          // Best-effort flush before locking; continue clearing credentials.
        }
      }
      await invoke("kiosk_lock", {
        removeCachePath: removeCache && localDir.trim() ? localDir.trim() : null,
      });
      setVaultUnlocked(false);
      setAuthState("signed_out");
      setVaultMessage(
        "Kiosk lock complete: vault locked, cached keys and tokens removed."
      );
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setVaultBusy(false);
    }
  }

  async function toggleAutostart(enabled: boolean) {
    setBackendError(null);
    setSettingsMessage(null);
    try {
      await invoke("set_autostart_enabled", { enabled });
      setStartWithWindows(enabled);
      setSettingsMessage(
        enabled
          ? "Vault Sync will start automatically at sign-in."
          : "Vault Sync will no longer start automatically."
      );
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
    if (newPassphrase !== newPassphraseConfirm) {
      setBackendError("New passphrases do not match.");
      return;
    }
    try {
      await invoke("change_passphrase", {
        currentPassphrase,
        newPassphrase,
      });
      setCurrentPassphrase("");
      setNewPassphrase("");
      setNewPassphraseConfirm("");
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
    if (kioskMode) {
      await handleKioskLock(kioskRemoveCache);
      return;
    }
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

  const holdFolders = Array.from(
    new Set(
      files.flatMap((file) => {
        const parts = file.rel_path.split("/");
        const folders: string[] = [];
        for (let index = 1; index < parts.length; index += 1) {
          folders.push(parts.slice(0, index).join("/"));
        }
        return folders;
      })
    )
  ).sort();

  return (
    <main className="dashboard-shell mx-auto grid max-w-6xl gap-6 px-5 py-7 sm:px-8 sm:py-10">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-primary">Your private file workspace</p>
        <h1 className="text-3xl font-semibold tracking-tight text-foreground">
          Vault Sync
        </h1>
        <p className="text-sm text-muted-foreground">
          Encrypted file sync and recovery
        </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs font-medium">
          <span className={`status-pill ${vaultUnlocked ? "status-good" : "status-neutral"}`}>
            <span className="status-dot" />{vaultUnlocked ? "Vault unlocked" : "Vault locked"}
          </span>
          <span className={`status-pill ${authState === "authorized" ? "status-good" : "status-neutral"}`}>
            <span className="status-dot" />{authState === "authorized" ? "Drive connected" : "Drive not connected"}
          </span>
        </div>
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
            <span className="block text-sm font-medium">Local sync folder</span>
            <p className="break-all rounded-lg border border-border bg-muted px-3 py-2 text-sm text-foreground">
              {localDir || "Choose a folder…"}
            </p>
            <p className="text-xs text-muted-foreground">
              Defaults to an absolute folder under Documents (VaultSync). The
              local sync folder stores plaintext working copies.
            </p>
          </div>
          <button
            className={buttonBase}
            onClick={() => void chooseLocalFolder()}
            type="button"
          >
            Choose folder
          </button>
          <button
            className={buttonPrimary}
            disabled={
              syncBusy ||
              !vaultUnlocked ||
              authState !== "authorized" ||
              !localDir.trim()
            }
            onClick={() => void handleSyncNow(false)}
            type="button"
          >
            {syncBusy ? "Syncing…" : "Sync now"}
          </button>
        </div>
        {diskEncryption && (
          <p
            className={
              diskEncryption.status === "unprotected"
                ? "text-sm text-destructive"
                : "text-sm text-muted-foreground"
            }
            role={diskEncryption.status === "unprotected" ? "alert" : "status"}
          >
            {diskEncryption.status === "protected" &&
              "Disk encryption: BitLocker protection is on for the sync folder volume."}
            {diskEncryption.status === "unprotected" &&
              "Warning: BitLocker protection appears to be off for the sync folder volume. The local sync folder is plaintext on disk; enable BitLocker or OS disk encryption to protect it at rest."}
            {diskEncryption.status === "unknown" &&
              "Disk encryption: could not determine whether the sync folder volume is protected. The local sync folder is plaintext on disk."}
            {diskEncryption.status === "not_applicable" &&
              "Disk encryption: not applicable on this system. The local sync folder is plaintext on disk."}
            {diskEncryption.detail ? ` ${diskEncryption.detail}` : ""}
          </p>
        )}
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
          <span className="block text-sm font-medium">
            Optional second backup location (e.g., removable drive)
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <p className="min-w-56 flex-1 break-all rounded-lg border border-border bg-muted px-3 py-2 text-sm text-foreground">
              {secondaryBackupDir || "Not selected (backups stay in Google Drive and local app data)"}
            </p>
            <button
              className={buttonBase}
              onClick={() => void chooseSecondaryFolder()}
              type="button"
            >
              Choose location
            </button>
            {secondaryBackupDir && (
              <button
                className={buttonBase}
                onClick={() => setSecondaryBackupDir("")}
                type="button"
              >
                Clear
              </button>
            )}
          </div>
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
              Create your encrypted vault with a strong passphrase (at least 12
              characters, zxcvbn strength score 3 or higher). The encrypted key
              file is stored in Google Drive, so a weak passphrase can be
              attacked offline.
            </p>
            <div className="space-y-1">
              <label className="block text-sm font-medium" htmlFor="vault-passphrase">
                Vault passphrase
              </label>
              <input
                className={inputClass}
                id="vault-passphrase"
                minLength={12}
                onChange={(e) => setPassphrase(e.target.value)}
                required
                type="password"
                value={passphrase}
              />
            </div>
            <div className="space-y-1">
              <label
                className="block text-sm font-medium"
                htmlFor="vault-passphrase-confirm"
              >
                Confirm passphrase
              </label>
              <input
                className={inputClass}
                id="vault-passphrase-confirm"
                minLength={12}
                onChange={(e) => setPassphraseConfirm(e.target.value)}
                required
                type="password"
                value={passphraseConfirm}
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
        <p className="text-xs text-muted-foreground">
          The audit log is tamper-evident, not tamper-proof. It records only what
          Vault Sync observes and cannot see files opened or changed outside the app.
          The hash chain is keyed with the vault audit key.
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <button className={buttonBase} onClick={handleVerifyAudit} type="button">
            Verify chain
          </button>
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
          <div className="space-y-1" role="status">
            <p className="text-sm text-foreground">
              Audit chain: <strong>{auditVerification.valid ? "VALID" : "TAMPERED"}</strong> (
              {auditVerification.checked_entries} entries checked
              {auditVerification.broken_at_id ? `, broken at #${auditVerification.broken_at_id}` : ""})
            </p>
            <p className="break-all text-xs text-muted-foreground">
              Chain head: <code>{auditVerification.chain_head}</code>
            </p>
          </div>
        )}
        {auditMessage && (
          <p className="text-sm text-foreground" role="status">
            {auditMessage}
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
              Matter / folder path for legal hold (from vault tree)
            </label>
            <select
              className={inputClass}
              id="legal-hold-prefix"
              onChange={(e) => setHoldPrefix(e.target.value)}
              value={holdPrefix}
            >
              <option value="">Select a folder…</option>
              {holdFolders.map((folder) => (
                <option key={folder} value={folder}>
                  {folder}
                </option>
              ))}
            </select>
          </div>
          <button
            className={buttonBase}
            disabled={!holdPrefix}
            onClick={() => void handleLegalHold(true)}
            type="button"
          >
            Set legal hold
          </button>
          <button
            className={buttonBase}
            disabled={!holdPrefix}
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
          <form className="grid gap-2 sm:grid-cols-2" onSubmit={handleChangePassphrase}>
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
              minLength={12}
              onChange={(e) => setNewPassphrase(e.target.value)}
              placeholder="New strong passphrase (12+ chars)"
              required
              type="password"
              value={newPassphrase}
            />
            <input
              className={inputClass}
              minLength={12}
              onChange={(e) => setNewPassphraseConfirm(e.target.value)}
              placeholder="Confirm new passphrase"
              required
              type="password"
              value={newPassphraseConfirm}
            />
            <button className={buttonBase} type="submit">
              Change passphrase
            </button>
            <p className="text-xs text-muted-foreground sm:col-span-2">
              The new passphrase must be at least 12 characters and score 3 or
              higher in zxcvbn. The encrypted key file is stored in Google Drive,
              so a weak passphrase can be attacked offline.
            </p>
          </form>
        )}

        <div className="space-y-2 rounded-lg border border-border p-3">
          <label className="flex items-center gap-2 text-sm text-foreground">
            <input
              checked={startWithWindows}
              onChange={(e) => void toggleAutostart(e.target.checked)}
              type="checkbox"
            />
            <span>Start automatically at sign-in (Windows)</span>
          </label>
          <label className="flex items-center gap-2 text-sm text-foreground">
            <input
              checked={kioskMode}
              onChange={(e) => setKioskMode(e.target.checked)}
              type="checkbox"
            />
            <span>Kiosk / shared-PC mode (flush sync, sign out and lock after use)</span>
          </label>
          {kioskMode && (
            <div className="space-y-2 pl-6">
              <label className="flex items-center gap-2 text-sm text-foreground">
                <input
                  checked={kioskRemoveCache}
                  onChange={(e) => setKioskRemoveCache(e.target.checked)}
                  type="checkbox"
                />
                <span>Also overwrite and remove the local plaintext sync cache when locking</span>
              </label>
              <p className="text-xs text-muted-foreground">
                Kiosk lock clears the in-memory master key and removes OAuth
                tokens and the cached database key from the OS credential store.
                Sign in and restore from Drive again afterward. Plaintext cache
                removal is best-effort on SSDs.
              </p>
              <button
                className={buttonBase}
                disabled={vaultBusy}
                onClick={() => void handleKioskLock(kioskRemoveCache)}
                type="button"
              >
                Lock for kiosk use now
              </button>
            </div>
          )}
        </div>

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
