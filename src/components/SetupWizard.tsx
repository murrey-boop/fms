import { useEffect, useState, type ReactNode } from "react";
import type {
  AuditVerification,
  AuthState,
  DiskEncryptionReport,
  RetentionPolicy,
  S3Config,
  StorageProvider,
  StorageSettings,
} from "../types";
import { providerLabel } from "../lib/format";
import { S3ConfigForm } from "./S3ConfigForm";
import { BrandMark, Icon } from "./Icon";
import {
  Badge,
  Callout,
  Card,
  btn,
  cx,
  eyebrowClass,
} from "./ui";

const DISK_RISK_KEY = "vault-sync:disk-risk-ack:v1";

function readDiskRiskAck(): boolean {
  try {
    return window.localStorage.getItem(DISK_RISK_KEY) === "1";
  } catch {
    return false;
  }
}

function writeDiskRiskAck(value: boolean) {
  try {
    if (value) {
      window.localStorage.setItem(DISK_RISK_KEY, "1");
    } else {
      window.localStorage.removeItem(DISK_RISK_KEY);
    }
  } catch {
    // Storage can be unavailable in hardened webviews; setup still works for
    // the current session.
  }
}

type WizardStepProps = {
  index: number;
  title: string;
  description: string;
  complete: boolean;
  children?: ReactNode;
};

function WizardStep({ index, title, description, complete, children }: WizardStepProps) {
  return (
    <div
      className={cx(
        "rounded-2xl border p-4 transition sm:p-5",
        complete
          ? "border-primary/25 bg-primary/[0.04]"
          : "border-border bg-card-raised/60"
      )}
    >
      <div className="flex items-start gap-3.5">
        <span
          className={cx(
            "mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-full border font-mono text-[11px] font-semibold",
            complete
              ? "border-primary bg-primary text-primary-foreground"
              : "border-border-strong bg-muted text-muted-foreground"
          )}
        >
          {complete ? <Icon name="check" size={14} /> : String(index).padStart(2, "0")}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-foreground">{title}</h3>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                {description}
              </p>
            </div>
            <Badge tone={complete ? "primary" : "neutral"}>
              {complete ? "Done" : "Required"}
            </Badge>
          </div>
          {children && <div className="mt-3 space-y-3">{children}</div>}
        </div>
      </div>
    </div>
  );
}

export function SetupWizard({
  authState,
  authBusy,
  authError,
  storageSettings,
  storageBusy,
  storageMessage,
  onSelectProvider,
  onSaveS3Config,
  localDir,
  diskEncryption,
  backupDone,
  backupMessage,
  auditVerification,
  auditMessage,
  retentionSaved,
  retentionMessage,
  policy,
  busy,
  onSignIn,
  onChooseLocalFolder,
  onCreateBackup,
  onVerifyAudit,
  onSaveRetention,
  onComplete,
}: {
  authState: AuthState;
  authBusy: boolean;
  authError: string | null;
  storageSettings: StorageSettings | null;
  storageBusy: boolean;
  storageMessage: string | null;
  onSelectProvider: (provider: StorageProvider) => Promise<boolean>;
  onSaveS3Config: (
    config: S3Config,
    accessKeyId: string | null,
    secretAccessKey: string | null
  ) => Promise<boolean>;
  localDir: string;
  diskEncryption: DiskEncryptionReport | null;
  backupDone: boolean;
  backupMessage: string | null;
  auditVerification: AuditVerification | null;
  auditMessage: string | null;
  retentionSaved: boolean;
  retentionMessage: string | null;
  policy: RetentionPolicy;
  busy: boolean;
  onSignIn: () => void;
  onChooseLocalFolder: () => void;
  onCreateBackup: () => void;
  onVerifyAudit: () => void;
  onSaveRetention: () => void;
  onComplete: () => void;
}) {
  const [diskRiskAck, setDiskRiskAck] = useState(readDiskRiskAck);
  const activeProvider = storageSettings?.provider ?? "google_drive";
  const activeProviderLabel =
    storageSettings?.provider_label ?? providerLabel(activeProvider);
  const [providerChoice, setProviderChoice] =
    useState<StorageProvider>(activeProvider);
  const authorized = authState === "authorized";
  const providerBusy = authBusy || storageBusy;
  const choiceGoogle = providerChoice === "google_drive";

  useEffect(() => {
    if (storageSettings?.provider) {
      setProviderChoice(storageSettings.provider);
    }
  }, [storageSettings?.provider]);
  const folderChosen = localDir.trim().length > 0;
  const diskProtected = diskEncryption?.status === "protected";
  const diskReviewed = diskProtected || diskRiskAck;
  const auditVerified = auditVerification?.valid === true;
  const auditChecked = auditVerification !== null;

  const steps = [
    { key: "drive", done: authorized },
    { key: "folder", done: folderChosen },
    { key: "disk", done: diskReviewed },
    { key: "backup", done: backupDone },
    { key: "retention", done: retentionSaved },
    { key: "audit", done: auditVerified },
    { key: "schedule", done: true },
  ];
  const completed = steps.filter((step) => step.done).length;
  const ready = steps.every((step) => step.done);

  function toggleDiskAck(checked: boolean) {
    setDiskRiskAck(checked);
    writeDiskRiskAck(checked);
  }

  return (
    <div className="app-canvas min-h-screen">
      <div className="mx-auto flex min-h-screen w-full max-w-4xl flex-col px-4 py-6 sm:px-6 lg:py-10">
        <header className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <BrandMark />
            <div>
              <p className="text-[13px] font-semibold tracking-[0.17em] text-foreground">
                VAULT SYNC
              </p>
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                Production setup checklist
              </p>
            </div>
          </div>
          <Badge tone={ready ? "primary" : "warning"}>
            <Icon name={ready ? "shield" : "lock"} size={12} />
            {completed} of {steps.length} complete
          </Badge>
        </header>

        <main className="mx-auto w-full max-w-3xl py-8 sm:py-10">
          <p className={cx(eyebrowClass, "flex items-center gap-2")}>
            <span className="h-px w-5 bg-primary" />
            Mandatory first-run setup
          </p>
          <h1 className="mt-2 font-display text-4xl font-medium leading-[1.05] tracking-[-0.03em] text-foreground sm:text-5xl">
            Harden the whole vault
            <br />
            <span className="text-primary">before it goes to work.</span>
          </h1>
          <p className="mt-4 max-w-2xl text-sm leading-relaxed text-muted-foreground">
            This device needs a connected storage provider, a local workspace, reviewed disk
            protection, a first backup snapshot, saved retention rules, and a verified audit
            chain. You cannot skip setup; each step below runs the real operation.
          </p>

          <div className="mt-6 h-1.5 overflow-hidden rounded-full bg-border">
            <div
              className="h-full rounded-full bg-primary transition-[width] duration-300"
              style={{ width: `${(completed / steps.length) * 100}%` }}
            />
          </div>

          <div className="mt-6 space-y-3">
            <WizardStep
              complete={authorized}
              description="Connect Google Drive or an S3-compatible bucket. Vault Sync encrypts locally and syncs only opaque ciphertext."
              index={1}
              title="Connect storage provider"
            >
              <div className="flex flex-wrap gap-2">
                <button
                  className={cx(
                    btn.secondaryCompact,
                    choiceGoogle && "border-primary/60 text-primary"
                  )}
                  disabled={providerBusy}
                  onClick={() => setProviderChoice("google_drive")}
                  type="button"
                >
                  <Icon name="cloud" size={14} />
                  Google Drive
                </button>
                <button
                  className={cx(
                    !choiceGoogle && "border-primary/60 text-primary",
                    btn.secondaryCompact
                  )}
                  disabled={providerBusy}
                  onClick={() =>
                    setProviderChoice(
                      activeProvider !== "google_drive"
                        ? activeProvider
                        : "cloudflare_r2"
                    )
                  }
                  type="button"
                >
                  <Icon name="cloud" size={14} />
                  S3-compatible storage
                </button>
              </div>

              {choiceGoogle ? (
                activeProvider === "google_drive" ? (
                  authorized ? (
                    <p className="text-xs text-muted-foreground">
                      Connected. Google Drive is the active storage provider.
                    </p>
                  ) : (
                    <button
                      className={btn.primary}
                      disabled={providerBusy}
                      onClick={onSignIn}
                      type="button"
                    >
                      <Icon name="cloud" size={16} />
                      {authBusy ? "Waiting for Google…" : "Connect Google Drive"}
                    </button>
                  )
                ) : (
                  <div className="space-y-2.5 rounded-xl border border-border bg-background/50 p-3">
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {activeProviderLabel} is currently active. Switching to Google Drive
                      clears local sync state and resets remote mappings so files re-upload to
                      Google Drive.
                    </p>
                    <button
                      className={btn.secondary}
                      disabled={providerBusy}
                      onClick={() => void onSelectProvider("google_drive")}
                      type="button"
                    >
                      <Icon name="cloud" size={15} />
                      Use Google Drive
                    </button>
                  </div>
                )
              ) : (
                <div className="space-y-3">
                  {activeProvider !== "google_drive" &&
                    authorized && (
                      <p className="text-xs text-muted-foreground">
                        Connected. {activeProviderLabel} is the active storage provider.
                      </p>
                    )}
                  <S3ConfigForm
                    busy={providerBusy}
                    hasStoredCredentials={storageSettings?.s3_has_credentials ?? false}
                    initialConfig={storageSettings?.s3 ?? null}
                    onSave={onSaveS3Config}
                  />
                </div>
              )}

              {storageMessage && (
                <Callout icon="checkCircle" tone="success">
                  {storageMessage}
                </Callout>
              )}
              {authError && (
                <Callout icon="alert" tone="danger">
                  {authError}
                </Callout>
              )}
            </WizardStep>

            <WizardStep
              complete={folderChosen}
              description="Plaintext working copies live in this local folder. Choose an absolute folder you are comfortable syncing from."
              index={2}
              title="Choose the local sync folder"
            >
              <div className="flex flex-wrap items-center gap-2">
                <p className="min-w-56 flex-1 break-all rounded-xl border border-border bg-background/60 px-3.5 py-2.5 font-mono text-xs text-foreground">
                  {localDir.trim() || "No folder selected"}
                </p>
                <button
                  className={btn.secondary}
                  onClick={onChooseLocalFolder}
                  type="button"
                >
                  <Icon name="folder" size={15} />
                  {folderChosen ? "Change folder" : "Choose folder"}
                </button>
              </div>
            </WizardStep>

            <WizardStep
              complete={diskReviewed}
              description="Working copies are plaintext until synced. Confirm this volume is encrypted by BitLocker or explicitly accept the risk."
              index={3}
              title="Review disk encryption"
            >
              {diskProtected ? (
                <Callout icon="shield" tone="success">
                  BitLocker protection is on for this volume.
                </Callout>
              ) : (
                <>
                  <Callout
                    icon="alert"
                    tone={diskEncryption?.status === "unprotected" ? "danger" : "warning"}
                  >
                    <p className="font-medium">
                      {diskEncryption?.status === "unprotected"
                        ? "BitLocker protection appears to be off."
                        : "Disk encryption could not be confirmed for this volume."}
                    </p>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Enable BitLocker or OS disk encryption for stronger at-rest protection.
                      {diskEncryption?.detail ? ` ${diskEncryption.detail}` : ""}
                    </p>
                  </Callout>
                  <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-border bg-background/50 p-3 text-xs leading-relaxed text-muted-foreground">
                    <input
                      checked={diskRiskAck}
                      className="mt-0.5 size-4 shrink-0 accent-[var(--primary)]"
                      onChange={(event) => toggleDiskAck(event.target.checked)}
                      type="checkbox"
                    />
                    <span>
                      I understand this folder holds plaintext working copies on an
                      unconfirmed/unencrypted volume and I accept the risk for this device.
                    </span>
                  </label>
                </>
              )}
            </WizardStep>

            <WizardStep
              complete={backupDone}
              description="Create the first encrypted snapshot in your active storage provider so the database, manifest, retention policy, and audit trail can be restored."
              index={4}
              title="Create the first backup snapshot"
            >
              {!backupDone && (
                <button
                  className={btn.secondary}
                  disabled={!authorized || busy}
                  onClick={onCreateBackup}
                  type="button"
                >
                  <Icon name="spark" size={15} />
                  {busy ? "Working…" : "Create backup now"}
                </button>
              )}
              {backupMessage && (
                <Callout icon="checkCircle" tone="success">
                  {backupMessage}
                </Callout>
              )}
            </WizardStep>

            <WizardStep
              complete={retentionSaved}
              description="Save the active retention policy that controls trash expiry and how many old versions are kept."
              index={5}
              title="Confirm retention policy"
            >
              <p className="text-xs leading-relaxed text-muted-foreground">
                Trash is kept {policy.trash_days} days · {policy.keep_versions} versions per
                file · history kept {policy.keep_days} days.
              </p>
              {!retentionSaved && (
                <button
                  className={btn.secondary}
                  disabled={!authorized}
                  onClick={onSaveRetention}
                  type="button"
                >
                  <Icon name="check" size={15} />
                  Save retention policy
                </button>
              )}
              {!authorized && (
                <p className="text-[11px] text-muted-foreground">
                  Connect a storage provider first; retention changes are recorded in the synced
                  audit trail.
                </p>
              )}
              {retentionMessage && (
                <Callout icon="checkCircle" tone="success">
                  {retentionMessage}
                </Callout>
              )}
            </WizardStep>

            <WizardStep
              complete={auditVerified}
              description="Verify the keyed audit hash chain on this device to confirm the local log has not been altered."
              index={6}
              title="Verify the audit chain"
            >
              {!auditVerified && (
                <button
                  className={btn.secondary}
                  disabled={busy}
                  onClick={onVerifyAudit}
                  type="button"
                >
                  <Icon name="shield" size={15} />
                  Verify audit chain
                </button>
              )}
              {auditChecked && !auditVerified && (
                <Callout icon="alert" tone="danger">
                  Audit chain verification failed. Exported evidence and recovery actions are
                  available in Activity.
                </Callout>
              )}
              {auditVerified && auditVerification && (
                <Callout icon="checkCircle" tone="success">
                  Audit chain valid ({auditVerification.checked_entries} entries checked).
                </Callout>
              )}
              {auditMessage && (
                <Callout icon="info" tone="neutral">
                  {auditMessage}
                </Callout>
              )}
            </WizardStep>

            <WizardStep
              complete
              description="Vault Sync automatically syncs every 8 hours (three times daily) while the app is open and the vault is unlocked, plus after unlock, imports, and manual sync."
              index={7}
              title="Automatic sync schedule"
            >
              <p className="text-xs text-muted-foreground">
                Enabled by default on this device. Locking pauses sync until the next unlock.
              </p>
            </WizardStep>
          </div>

          <Card className="mt-6 flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <p className="text-sm font-medium text-foreground">
                {ready
                  ? "Everything is ready. Finish setup to open the ledger."
                  : "Complete every required step to enter Vault Sync."}
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                {completed} of {steps.length} steps complete. Setup is mandatory on this device.
              </p>
            </div>
            <button
              className={btn.primary}
              disabled={!ready}
              onClick={onComplete}
              type="button"
            >
              <Icon name="lock" size={16} />
              Complete setup & enter vault
            </button>
          </Card>
        </main>
      </div>
    </div>
  );
}
