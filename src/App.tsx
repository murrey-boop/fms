import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AuditEntry,
  AuditVerification,
  AuthState,
  BackupReport,
  CreateVaultResponse,
  DbOpenStatus,
  DeadLetterRow,
  DiskEncryptionReport,
  FileRow,
  ImportProgress,
  ImportReport,
  Page,
  RestoreCredKind,
  RestoreMode,
  RestoreReport,
  RetentionPolicy,
  S3Config,
  StorageProvider,
  StorageSettings,
  SyncStatus,
  SyncSummaryEvent,
  VerificationReport,
} from "./types";
import {
  LoadingScreen,
  LockScreen,
  OnboardingScreen,
  RecoveryScreen,
} from "./components/AccessScreens";
import { Icon } from "./components/Icon";
import { SetupWizard } from "./components/SetupWizard";
import { Shell } from "./components/Shell";
import { ActivityPage } from "./pages/ActivityPage";
import { FilesPage } from "./pages/FilesPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SettingsPage } from "./pages/SettingsPage";
import { TrashPage } from "./pages/TrashPage";
import { nextAutoSyncAt, relativeFolderPrefix } from "./lib/format";

const SETUP_COMPLETE_KEY = "vault-sync:setup-complete:v1";

function readSetupComplete(): boolean {
  try {
    return window.localStorage.getItem(SETUP_COMPLETE_KEY) === "1";
  } catch {
    return false;
  }
}

function writeSetupComplete(value: boolean) {
  try {
    if (value) {
      window.localStorage.setItem(SETUP_COMPLETE_KEY, "1");
    } else {
      window.localStorage.removeItem(SETUP_COMPLETE_KEY);
    }
  } catch {
    // localStorage can be unavailable in hardened webviews; the wizard still
    // runs for the current session.
  }
}

type ImportPolicy = "skip" | "rename";

function App() {
  const [page, setPage] = useState<Page>("overview");
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [files, setFiles] = useState<FileRow[]>([]);
  const [trash, setTrash] = useState<FileRow[]>([]);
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
  const [trashMessage, setTrashMessage] = useState<string | null>(null);

  const [backupMessage, setBackupMessage] = useState<string | null>(null);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreCredKind, setRestoreCredKind] = useState<RestoreCredKind>("passphrase");
  const [restoreCredential, setRestoreCredential] = useState("");
  const [restoreMode, setRestoreMode] = useState<RestoreMode>("download_all");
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
  const [storageSettings, setStorageSettings] = useState<StorageSettings | null>(null);
  const [storageBusy, setStorageBusy] = useState(false);
  const [storageMessage, setStorageMessage] = useState<string | null>(null);

  const [setupComplete, setSetupComplete] = useState(readSetupComplete);
  const [setupBackupDone, setSetupBackupDone] = useState(false);
  const [setupRetentionSaved, setSetupRetentionSaved] = useState(false);
  const [syncAfterUnlock, setSyncAfterUnlock] = useState(false);
  const wasUnlockedRef = useRef(false);
  const lastSyncAttemptRef = useRef(0);

  const [importBusy, setImportBusy] = useState(false);
  const [importProgress, setImportProgress] = useState<ImportProgress | null>(null);
  const [importMessage, setImportMessage] = useState<string | null>(null);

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
      invoke<FileRow[]>("list_trash")
        .then(setTrash)
        .catch((error: unknown) => {
          setTrash([]);
          errors.push(`Trash: ${String(error)}`);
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
      invoke<AuditEntry[]>("list_audit_log", { limit: 100 })
        .then(setAuditEntries)
        .catch(() => {}),
      invoke<RetentionPolicy>("get_retention_policy")
        .then(setPolicy)
        .catch(() => {}),
      invoke<StorageSettings>("get_storage_settings")
        .then(setStorageSettings)
        .catch((error: unknown) => errors.push(`Storage settings: ${String(error)}`)),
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
      /^(Sync status|Files|Trash|Dead letters):/.test(error)
    );
    const unrelatedErrors = errors.filter(
      (error) => !/^(Sync status|Files|Trash|Dead letters):/.test(error)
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
      listen<string>("sync-progress", (event) =>
        setSyncMessage(`Sync: ${event.payload}`)
      ),
      listen<SyncSummaryEvent>("sync-finished", (event) => {
        const summary = event.payload;
        setSyncMessage(
          `Synced: ${summary.uploaded} uploaded, ${summary.downloaded} downloaded, ${summary.conflicts.length} conflicts.`
        );
        setMassDeletePrompt(null);
        void loadInitialState();
      }),
      listen<string>("conflict-detected", (event) =>
        setSyncMessage(`Conflict copy created: ${event.payload}`)
      ),
      listen<string>("mass-delete-guard", (event) => setMassDeletePrompt(event.payload)),
      listen<string>("auth-required", (event) => {
        setAuthState("auth_required");
        setAuthError(event.payload);
      }),
      listen<ImportProgress>("import-progress", (event) =>
        setImportProgress(event.payload)
      ),
      listen<string>("error", (event) => setBackendError(event.payload)),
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

  useEffect(() => {
    if (vaultUnlocked && !wasUnlockedRef.current) {
      setSyncAfterUnlock(true);
    } else if (!vaultUnlocked) {
      setSyncAfterUnlock(false);
    }
    wasUnlockedRef.current = vaultUnlocked;
  }, [vaultUnlocked]);

  // In-app 8-hour auto-sync. Runs only while the app is open, the vault is
  // unlocked, the active storage provider is authorized, and a local folder is configured. Also
  // fires once after unlock so returning to the app catches up immediately.
  useEffect(() => {
    if (
      !vaultUnlocked ||
      !setupComplete ||
      authState !== "authorized" ||
      !localDir.trim() ||
      !status ||
      syncBusy
    ) {
      return;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const attemptSec = Math.floor(lastSyncAttemptRef.current / 1000);
    const lastSyncAt = Math.max(status.last_sync_at ?? 0, attemptSec) || null;
    const dueSec = syncAfterUnlock ? nowSec : nextAutoSyncAt(lastSyncAt, nowSec);
    const delayMs = Math.max(0, dueSec * 1000 - Date.now());
    const timer = window.setTimeout(() => {
      lastSyncAttemptRef.current = Date.now();
      setSyncAfterUnlock(false);
      void handleSyncNow(false);
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [
    vaultUnlocked,
    setupComplete,
    authState,
    localDir,
    status?.last_sync_at,
    status?.state,
    syncBusy,
    syncAfterUnlock,
  ]);

  async function handleCreateVault(event: React.FormEvent) {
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
      setPassphraseConfirm("");
    } catch (error) {
      setVaultError(String(error));
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleConfirmRecoveryKey(event: React.FormEvent) {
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
      try {
        await invoke("unlock", { passphrase });
        setVaultUnlocked(true);
        setPassphrase("");
        setPassphraseConfirm("");
        setVaultMessage("Vault created and unlocked.");
        await loadInitialState();
      } catch (unlockError) {
        setPassphrase("");
        setVaultError(String(unlockError));
      }
    } catch (error) {
      setVaultError(String(error));
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleUnlockVault(event: React.FormEvent) {
    event.preventDefault();
    setVaultBusy(true);
    setVaultError(null);
    setVaultMessage(null);
    try {
      await invoke("unlock", { passphrase: unlockPassphrase });
      setVaultUnlocked(true);
      setUnlockPassphrase("");
      setVaultMessage("Vault unlocked.");
      await loadInitialState();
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
      const message = String(error);
      if (message.startsWith("Mass-delete guard paused sync")) {
        setMassDeletePrompt(message);
      } else {
        setBackendError(message);
      }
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
      setSetupBackupDone(true);
      await loadInitialState();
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

  async function handleRestoreVault(event: React.FormEvent) {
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
      setVaultMessage("Vault restored and unlocked.");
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
      const result = await invoke<AuditVerification>("verify_audit_chain");
      setAuditVerification(result);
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
      setPage("overview");
      setVaultMessage(
        "Kiosk lock complete: vault locked, cached keys and storage credentials removed."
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
    setSettingsMessage(null);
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

  async function handleChangePassphrase(event: React.FormEvent) {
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

  async function handleSaveRetention(event?: React.FormEvent) {
    event?.preventDefault();
    setBackendError(null);
    setSettingsMessage(null);
    try {
      await invoke("set_retention_policy", {
        trashDays: Number(policy.trash_days),
        keepVersions: Number(policy.keep_versions),
        keepDays: Number(policy.keep_days),
      });
      setSettingsMessage("Retention policy saved.");
      setSetupRetentionSaved(true);
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleImportFiles(policy: ImportPolicy) {
    if (!localDir.trim()) {
      setBackendError("Choose a local sync folder before importing.");
      return;
    }
    try {
      const selected = await open({
        multiple: true,
        directory: false,
        title: "Choose files to import into Vault Sync",
      });
      if (!selected) return;
      const sources = Array.isArray(selected) ? selected : [selected];
      if (sources.length === 0) return;
      await runImport(sources, policy);
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleImportFolder(policy: ImportPolicy) {
    if (!localDir.trim()) {
      setBackendError("Choose a local sync folder before importing.");
      return;
    }
    try {
      const selected = await open({
        multiple: false,
        directory: true,
        defaultPath: localDir.trim() || undefined,
        title: "Choose a folder to import into Vault Sync",
      });
      if (!selected || typeof selected !== "string") return;
      await runImport([selected], policy);
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function runImport(sources: string[], policy: ImportPolicy) {
    setImportBusy(true);
    setImportProgress(null);
    setImportMessage(null);
    setBackendError(null);
    try {
      const report = await invoke<ImportReport>("import_into_vault", {
        localDir,
        sources,
        conflictPolicy: policy,
      });
      const details = [
        `${report.copied} copied`,
        report.renamed > 0 ? `${report.renamed} renamed` : null,
        report.skipped > 0 ? `${report.skipped} skipped` : null,
      ].filter(Boolean);
      if (report.cancelled) {
        setImportMessage(`Import cancelled · ${details.join(" · ")}.`);
      } else {
        setImportMessage(
          `Import complete · ${details.join(" · ")}.` +
            (report.copied > 0
              ? authState === "authorized"
                ? " Sync started to encrypt and upload the imported files."
                : " Connect your storage provider, then run Sync now to upload the imported files."
              : "")
        );
      }
      await loadInitialState();
      if (report.copied > 0 && authState === "authorized") {
        void handleSyncNow(false);
      }
    } catch (error) {
      setBackendError(String(error));
    } finally {
      setImportBusy(false);
      setImportProgress(null);
    }
  }

  async function handleCancelImport() {
    try {
      await invoke("cancel_import");
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function chooseHoldFolder() {
    if (!localDir.trim()) {
      setBackendError("Choose a local sync folder first, or type a relative path.");
      return;
    }
    try {
      const selected = await open({
        directory: true,
        multiple: false,
        defaultPath: localDir.trim(),
        title: "Choose a folder for legal hold",
      });
      if (typeof selected !== "string") return;
      const prefix = relativeFolderPrefix(localDir, selected);
      if (prefix === null) {
        setBackendError(
          "Choose a folder inside your local sync folder, or type a relative matter path."
        );
        return;
      }
      setHoldPrefix(prefix);
    } catch (error) {
      setBackendError(String(error));
    }
  }

  function handleCompleteSetup() {
    writeSetupComplete(true);
    setSetupComplete(true);
    setPage("overview");
  }

  async function handleSoftDelete(relPath: string) {
    setBackendError(null);
    try {
      await invoke("soft_delete", { relPath });
      setTrashMessage(
        `Moved ${relPath} to Trash. It stays recoverable until the retention window closes.`
      );
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handleRestoreFromTrash(relPath: string) {
    setBackendError(null);
    try {
      await invoke("restore_from_trash", { relPath });
      setTrashMessage(`Restored ${relPath} to the active file list. Run Sync now to upload it.`);
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function handlePurge(relPath: string | null) {
    setBackendError(null);
    try {
      const count = await invoke<number>("purge", { relPath });
      setTrashMessage(
        relPath
          ? `Permanently deleted ${relPath}.`
          : `Purged ${count} expired ${count === 1 ? "item" : "items"}.`
      );
      await loadInitialState();
    } catch (error) {
      setBackendError(String(error));
    }
  }

  async function signIn() {
    setAuthBusy(true);
    setAuthError(null);
    setStorageMessage(null);
    setAuthState("refreshing");
    try {
      await invoke("sign_in");
      setAuthState("authorized");
      await loadInitialState();
    } catch (error) {
      setAuthState("auth_required");
      setAuthError(String(error));
    } finally {
      setAuthBusy(false);
    }
  }

  async function selectStorageProvider(provider: StorageProvider): Promise<boolean> {
    setStorageBusy(true);
    setAuthError(null);
    setStorageMessage(null);
    try {
      const next = await invoke<StorageSettings>("set_storage_provider", { provider });
      setStorageSettings(next);
      setStorageMessage(
        `${next.provider_label} is now the active storage provider. Local sync state was reset so files re-upload to it.`
      );
      await loadInitialState();
      return true;
    } catch (error) {
      setAuthError(String(error));
      return false;
    } finally {
      setStorageBusy(false);
    }
  }

  async function saveS3Config(
    config: S3Config,
    accessKeyId: string | null,
    secretAccessKey: string | null
  ): Promise<boolean> {
    setStorageBusy(true);
    setAuthError(null);
    setStorageMessage(null);
    try {
      const next = await invoke<StorageSettings>("save_s3_config", {
        config,
        accessKeyId,
        secretAccessKey,
      });
      setStorageSettings(next);
      setStorageMessage(
        `${next.provider_label} connection verified and saved. It is now the active storage provider.`
      );
      await loadInitialState();
      return true;
    } catch (error) {
      setAuthError(String(error));
      return false;
    } finally {
      setStorageBusy(false);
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
      setBackendError(null);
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
    setStorageMessage(null);
    try {
      await invoke("sign_out");
      setAuthState("signed_out");
      const settings = await invoke<StorageSettings>("get_storage_settings").catch(
        () => null
      );
      if (settings) setStorageSettings(settings);
    } catch (error) {
      setAuthError(String(error));
    } finally {
      setAuthBusy(false);
    }
  }

  async function createDriveFolder() {
    setAuthBusy(true);
    setAuthError(null);
    setStorageMessage(null);
    try {
      const folder = await invoke<{ name: string }>("create_drive_vault_folder");
      const label = storageSettings?.provider_label ?? "your storage provider";
      setStorageMessage(`${folder.name} folder ready in ${label}.`);
    } catch (error) {
      setAuthError(String(error));
    } finally {
      setAuthBusy(false);
    }
  }

  const dbUnavailable =
    dbOpenStatus !== null &&
    !["unopened", "ready", "fresh"].includes(dbOpenStatus.state);

  let content: React.ReactNode;

  if (dbUnavailable && dbOpenStatus) {
    content = (
      <RecoveryScreen
        authBusy={authBusy}
        authError={authError}
        authState={authState}
        confirmDbReset={confirmDbReset}
        dbActionBusy={dbActionBusy}
        dbOpenStatus={dbOpenStatus}
        onConfirmDbReset={setConfirmDbReset}
        onMoveDamagedDbAside={() => void moveDamagedDbAside()}
        onRestoreCredKind={setRestoreCredKind}
        onRestoreCredential={setRestoreCredential}
        onRestoreMode={setRestoreMode}
        onRestoreSubmit={(event) => void handleRestoreVault(event)}
        onRetryDbOpen={() => void retryDbOpen()}
        onSaveS3Config={saveS3Config}
        onSignIn={() => void signIn()}
        onToggleRestore={() => setRestoreOpen((value) => !value)}
        provider={storageSettings?.provider ?? "google_drive"}
        restoreBusy={restoreBusy}
        restoreCredKind={restoreCredKind}
        restoreCredential={restoreCredential}
        restoreMode={restoreMode}
        restoreOpen={restoreOpen}
        storageBusy={storageBusy}
        storageSettings={storageSettings}
      />
    );
  } else if (vaultExists === null) {
    content = <LoadingScreen />;
  } else if (!vaultExists) {
    content = (
      <OnboardingScreen
        onConfirmRecoveryKey={(event) => void handleConfirmRecoveryKey(event)}
        onCreateVault={(event) => void handleCreateVault(event)}
        onPassphrase={setPassphrase}
        onPassphraseConfirm={setPassphraseConfirm}
        onRecoveryKeyConfirm={setRecoveryKeyConfirm}
        passphrase={passphrase}
        passphraseConfirm={passphraseConfirm}
        recoveryKeyConfirm={recoveryKeyConfirm}
        recoveryKeyShown={recoveryKeyShown}
        vaultBusy={vaultBusy}
        vaultError={vaultError}
      />
    );
  } else if (!vaultUnlocked) {
    content = (
      <LockScreen
        authBusy={authBusy}
        authError={authError}
        authState={authState}
        onRestoreCredKind={setRestoreCredKind}
        onRestoreCredential={setRestoreCredential}
        onRestoreMode={setRestoreMode}
        onRestoreSubmit={(event) => void handleRestoreVault(event)}
        onSaveS3Config={saveS3Config}
        onSignIn={() => void signIn()}
        onToggleRestore={() => setRestoreOpen((value) => !value)}
        onUnlock={(event) => void handleUnlockVault(event)}
        provider={storageSettings?.provider ?? "google_drive"}
        storageBusy={storageBusy}
        storageSettings={storageSettings}
        onUnlockPassphrase={setUnlockPassphrase}
        restoreBusy={restoreBusy}
        restoreCredKind={restoreCredKind}
        restoreCredential={restoreCredential}
        restoreMode={restoreMode}
        restoreOpen={restoreOpen}
        unlockPassphrase={unlockPassphrase}
        vaultBusy={vaultBusy}
        vaultError={vaultError}
        vaultMessage={vaultMessage}
      />
    );
  } else if (!setupComplete) {
    content = (
      <SetupWizard
        auditMessage={auditMessage}
        auditVerification={auditVerification}
        authBusy={authBusy}
        authError={authError}
        authState={authState}
        backupDone={setupBackupDone}
        backupMessage={backupMessage}
        busy={vaultBusy || syncBusy}
        diskEncryption={diskEncryption}
        localDir={localDir}
        onChooseLocalFolder={() => void chooseLocalFolder()}
        onComplete={handleCompleteSetup}
        onCreateBackup={() => void handleCreateBackup()}
        onSaveRetention={() => void handleSaveRetention()}
        onSaveS3Config={saveS3Config}
        onSelectProvider={selectStorageProvider}
        onSignIn={() => void signIn()}
        onVerifyAudit={() => void handleVerifyAudit()}
        policy={policy}
        retentionMessage={settingsMessage}
        retentionSaved={setupRetentionSaved}
        storageBusy={storageBusy}
        storageMessage={storageMessage}
        storageSettings={storageSettings}
      />
    );
  } else {
    content = (
      <Shell
        authState={authState}
        fileCount={files.length}
        onLock={() => void handleLockVault()}
        onNavigate={setPage}
        page={page}
        pendingChanges={status?.pending_changes ?? null}
        providerLabel={storageSettings?.provider_label ?? "Storage"}
        trashCount={trash.length}
      >
        {page === "overview" && (
          <OverviewPage
            authBusy={authBusy}
            authError={authError}
            authState={authState}
            backupMessage={backupMessage}
            deadLetterCount={deadLetters.length}
            diskEncryption={diskEncryption}
            filesCount={files.length}
            localDir={localDir}
            massDeletePrompt={massDeletePrompt}
            onChooseLocalFolder={() => void chooseLocalFolder()}
            onChooseSecondaryFolder={() => void chooseSecondaryFolder()}
            onClearSecondary={() => setSecondaryBackupDir("")}
            onCreateBackup={() => void handleCreateBackup()}
            onOpenActivity={() => setPage("activity")}
            onOpenSettings={() => setPage("settings")}
            onRestoreCredKind={setRestoreCredKind}
            onRestoreCredential={setRestoreCredential}
            onRestoreMode={setRestoreMode}
            onRestoreSubmit={(event) => void handleRestoreVault(event)}
            onSignIn={() => void signIn()}
            onSyncNow={(allowMassDelete) => void handleSyncNow(allowMassDelete ?? false)}
            providerLabel={storageSettings?.provider_label ?? "Storage"}
            storageProvider={storageSettings?.provider ?? "google_drive"}
            onToggleRestore={() => setRestoreOpen((value) => !value)}
            onVerifyVault={() => void handleVerifyVault()}
            restoreBusy={restoreBusy}
            restoreCredKind={restoreCredKind}
            restoreCredential={restoreCredential}
            restoreMode={restoreMode}
            restoreOpen={restoreOpen}
            secondaryBackupDir={secondaryBackupDir}
            status={status}
            syncBusy={syncBusy}
            syncMessage={syncMessage}
            trashCount={trash.length}
          />
        )}
        {page === "files" && (
          <FilesPage
            files={files}
            importBusy={importBusy}
            importMessage={importMessage}
            importProgress={importProgress}
            onCancelImport={() => void handleCancelImport()}
            onImportFiles={(policy) => void handleImportFiles(policy)}
            onImportFolder={(policy) => void handleImportFolder(policy)}
            onSoftDelete={handleSoftDelete}
          />
        )}
        {page === "trash" && (
          <TrashPage
            authState={authState}
            onOpenSettings={() => setPage("settings")}
            onPurge={handlePurge}
            onRestore={handleRestoreFromTrash}
            policy={policy}
            trash={trash}
            trashMessage={trashMessage}
            vaultUnlocked={vaultUnlocked}
          />
        )}
        {page === "activity" && (
          <ActivityPage
            auditEntries={auditEntries}
            auditMessage={auditMessage}
            auditVerification={auditVerification}
            deadLetters={deadLetters}
            onExportAudit={(format) => void handleExportAudit(format)}
            onVerifyAudit={() => void handleVerifyAudit()}
          />
        )}
        {page === "settings" && (
          <SettingsPage
            authBusy={authBusy}
            authError={authError}
            authState={authState}
            currentPassphrase={currentPassphrase}
            files={files}
            holdPrefix={holdPrefix}
            kioskMode={kioskMode}
            kioskRemoveCache={kioskRemoveCache}
            trash={trash}
            newPassphrase={newPassphrase}
            newPassphraseConfirm={newPassphraseConfirm}
            onChangePassphrase={(event) => void handleChangePassphrase(event)}
            onCurrentPassphrase={setCurrentPassphrase}
            onCreateDriveFolder={() => void createDriveFolder()}
            onHoldPrefix={setHoldPrefix}
            onKioskLock={() => void handleKioskLock(kioskRemoveCache)}
            onKioskMode={setKioskMode}
            onKioskRemoveCache={setKioskRemoveCache}
            onLegalHold={(hold) => void handleLegalHold(hold)}
            onPickHoldFolder={() => void chooseHoldFolder()}
            onNewPassphrase={setNewPassphrase}
            onNewPassphraseConfirm={setNewPassphraseConfirm}
            onPolicyChange={setPolicy}
            onSaveRetention={(event) => void handleSaveRetention(event)}
            onSaveS3Config={saveS3Config}
            onSelectProvider={selectStorageProvider}
            onSignIn={() => void signIn()}
            onSignOut={() => void signOut()}
            onToggleAutostart={(enabled) => void toggleAutostart(enabled)}
            policy={policy}
            settingsMessage={settingsMessage}
            startWithWindows={startWithWindows}
            storageBusy={storageBusy}
            storageMessage={storageMessage}
            storageSettings={storageSettings}
            vaultBusy={vaultBusy}
            vaultUnlocked={vaultUnlocked}
          />
        )}
      </Shell>
    );
  }

  return (
    <>
      {content}
      {backendError && (
        <div className="fixed left-1/2 top-4 z-[60] w-[min(94vw,760px)] -translate-x-1/2">
          <div
            className="animate-rise flex items-start gap-3 rounded-2xl border border-destructive/40 bg-card/95 p-4 text-sm text-foreground shadow-[0_20px_60px_rgba(0,0,0,0.4)] backdrop-blur"
            role="alert"
          >
            <Icon className="mt-0.5 shrink-0 text-destructive" name="alert" size={18} />
            <p className="min-w-0 flex-1 break-words leading-relaxed">{backendError}</p>
            <button
              aria-label="Dismiss error"
              className="shrink-0 rounded-lg p-1 text-muted-foreground transition hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              onClick={() => setBackendError(null)}
              type="button"
            >
              <Icon name="x" size={16} />
            </button>
          </div>
        </div>
      )}
    </>
  );
}

export default App;
