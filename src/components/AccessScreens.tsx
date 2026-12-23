import type { FormEvent } from "react";
import type {
  AuthState,
  S3Config,
  StorageProvider,
  StorageSettings,
  DbOpenStatus,
  RestoreCredKind,
  RestoreMode,
} from "../types";
import { BrandMark, Icon } from "./Icon";
import {
  Badge,
  Callout,
  Card,
  RestoreForm,
  btn,
  cx,
  eyebrowClass,
  inputClass,
} from "./ui";

function AccessHeader({ note }: { note?: string }) {
  return (
    <header className="flex items-center justify-between gap-4">
      <div className="flex items-center gap-3">
        <BrandMark />
        <div>
          <p className="text-[13px] font-semibold tracking-[0.17em] text-foreground">
            VAULT SYNC
          </p>
          <p className="mt-0.5 text-[11px] text-muted-foreground">Encrypted field ledger</p>
        </div>
      </div>
      {note && (
        <Badge className="hidden sm:inline-flex" tone="neutral">
          <Icon name="lock" size={12} />
          {note}
        </Badge>
      )}
    </header>
  );
}
import { S3ConfigForm } from "./S3ConfigForm";

export function LoadingScreen() {
  return (
    <div
      aria-live="polite"
      className="app-canvas flex min-h-screen items-center justify-center px-6"
      role="status"
    >
      <div className="flex flex-col items-center text-center">
        <BrandMark className="size-12 rounded-2xl" />
        <p className="mt-4 font-display text-2xl text-foreground">Opening vault…</p>
        <p className="mt-1 text-sm text-muted-foreground">
          Checking local state and secure storage.
        </p>
      </div>
    </div>
  );
}

export function OnboardingScreen({
  passphrase,
  onPassphrase,
  passphraseConfirm,
  onPassphraseConfirm,
  vaultBusy,
  vaultError,
  recoveryKeyShown,
  recoveryKeyConfirm,
  onRecoveryKeyConfirm,
  onCreateVault,
  onConfirmRecoveryKey,
}: {
  passphrase: string;
  onPassphrase: (value: string) => void;
  passphraseConfirm: string;
  onPassphraseConfirm: (value: string) => void;
  vaultBusy: boolean;
  vaultError: string | null;
  recoveryKeyShown: string | null;
  recoveryKeyConfirm: string;
  onRecoveryKeyConfirm: (value: string) => void;
  onCreateVault: (event: FormEvent) => void;
  onConfirmRecoveryKey: (event: FormEvent) => void;
}) {
  const confirming = recoveryKeyShown !== null;

  return (
    <div className="app-canvas min-h-screen">
      <div className="mx-auto flex min-h-screen w-full max-w-6xl flex-col px-5 py-6 sm:px-8">
        <AccessHeader note="Local-first · zero-knowledge remote storage" />

        <main className="grid flex-1 items-center gap-10 py-10 lg:grid-cols-[minmax(0,1.08fr)_minmax(0,430px)] lg:gap-16">
          <section className="max-w-2xl">
            <p className={cx(eyebrowClass, "flex items-center gap-2")}>
              <span className="h-px w-6 bg-primary" />
              Your vault starts here
            </p>
            <h1 className="mt-4 font-display text-5xl font-medium leading-[0.98] tracking-[-0.035em] text-foreground sm:text-6xl">
              Your files, sealed
              <br />
              <span className="text-primary">before they leave.</span>
            </h1>
            <p className="mt-5 max-w-xl text-[15px] leading-relaxed text-muted-foreground">
              Vault Sync encrypts files on this machine, then syncs only opaque ciphertext to
              your own Google Drive or S3-compatible bucket. File names, contents, and keys stay
              unreadable to everyone else.
            </p>

            <div className="mt-8 grid gap-5 sm:grid-cols-3">
              {[
                {
                  index: "01",
                  title: "Encrypted at the source",
                  body: "Streaming chunked XChaCha20-Poly1305 encryption before upload.",
                },
                {
                  index: "02",
                  title: "Recovery key, shown once",
                  body: "A printable key restores the vault if the passphrase is lost.",
                },
                {
                  index: "03",
                  title: "Tamper-evident history",
                  body: "Versioning, retention, legal hold, and a keyed audit chain.",
                },
              ].map((item) => (
                <div key={item.index} className="border-l border-border-strong pl-4">
                  <p className="font-mono text-[10px] tracking-[0.14em] text-primary">
                    {item.index}
                  </p>
                  <p className="mt-1.5 text-sm font-medium text-foreground">{item.title}</p>
                  <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                    {item.body}
                  </p>
                </div>
              ))}
            </div>

            <div className="mt-8 flex items-start gap-3 rounded-xl border border-border bg-card/55 p-4 text-xs leading-relaxed text-muted-foreground">
              <Icon className="mt-0.5 shrink-0 text-accent" name="info" size={16} />
              <p>
                Lost passphrase <strong className="text-foreground">and</strong> lost recovery
                key means the vault cannot be recovered. There is no server-side escrow or
                backdoor.
              </p>
            </div>
          </section>

          <Card className="p-6 shadow-[0_28px_90px_rgba(0,0,0,0.32)] sm:p-7">
            <div className="flex items-center gap-2">
              <span
                className={cx(
                  "flex size-7 items-center justify-center rounded-full font-mono text-[11px] font-semibold",
                  !confirming
                    ? "bg-primary text-primary-foreground"
                    : "border border-primary/30 bg-primary/10 text-primary"
                )}
              >
                {confirming ? <Icon name="check" size={14} /> : "1"}
              </span>
              <span
                className={cx(
                  "h-px flex-1",
                  confirming ? "bg-primary/45" : "bg-border"
                )}
              />
              <span
                className={cx(
                  "flex size-7 items-center justify-center rounded-full font-mono text-[11px] font-semibold",
                  confirming
                    ? "bg-primary text-primary-foreground"
                    : "border border-border bg-muted text-muted-foreground"
                )}
              >
                2
              </span>
            </div>

            {confirming ? (
              <>
                <p className="mt-5 text-[11px] font-semibold uppercase tracking-[0.18em] text-primary">
                  Step 2 of 2
                </p>
                <h2 className="mt-1.5 font-display text-3xl leading-tight text-card-foreground">
                  Save your recovery key.
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                  This key is shown once and never stored remotely. Keep it somewhere
                  safe, offline. Type it back below to finalize vault creation.
                </p>
                <pre className="mt-4 overflow-x-auto rounded-xl border border-primary/30 bg-primary/[0.08] p-3.5 font-mono text-sm leading-relaxed tracking-wide text-foreground select-all">
                  {recoveryKeyShown}
                </pre>
                <form className="mt-4 space-y-4" onSubmit={onConfirmRecoveryKey}>
                  <label className="block space-y-1.5">
                    <span className="block text-xs font-medium text-muted-foreground">
                      Confirm recovery key
                    </span>
                    <input
                      autoComplete="off"
                      className={inputClass}
                      onChange={(event) => onRecoveryKeyConfirm(event.target.value)}
                      placeholder="ABCD-EFGH-…"
                      required
                      type="text"
                      value={recoveryKeyConfirm}
                    />
                  </label>
                  <button
                    className={cx(btn.primary, "w-full")}
                    disabled={vaultBusy}
                    type="submit"
                  >
                    <Icon name="unlock" size={16} />
                    {vaultBusy ? "Confirming…" : "Confirm recovery key"}
                  </button>
                </form>
              </>
            ) : (
              <>
                <p className="mt-5 text-[11px] font-semibold uppercase tracking-[0.18em] text-primary">
                  Step 1 of 2
                </p>
                <h2 className="mt-1.5 font-display text-3xl leading-tight text-card-foreground">
                  Create your vault.
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                  Choose a strong passphrase. The encrypted key file lives in your storage provider, so
                  a weak passphrase can be attacked offline.
                </p>
                <form className="mt-5 space-y-4" onSubmit={onCreateVault}>
                  <label className="block space-y-1.5">
                    <span className="block text-xs font-medium text-muted-foreground">
                      Vault passphrase
                    </span>
                    <input
                      autoComplete="new-password"
                      className={inputClass}
                      minLength={12}
                      onChange={(event) => onPassphrase(event.target.value)}
                      placeholder="At least 12 characters"
                      required
                      type="password"
                      value={passphrase}
                    />
                  </label>
                  <label className="block space-y-1.5">
                    <span className="block text-xs font-medium text-muted-foreground">
                      Confirm passphrase
                    </span>
                    <input
                      autoComplete="new-password"
                      className={inputClass}
                      minLength={12}
                      onChange={(event) => onPassphraseConfirm(event.target.value)}
                      required
                      type="password"
                      value={passphraseConfirm}
                    />
                  </label>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    Minimum 12 characters and a zxcvbn strength score of 3 or higher.
                  </p>
                  <button
                    className={cx(btn.primary, "w-full")}
                    disabled={vaultBusy}
                    type="submit"
                  >
                    <Icon name="key" size={16} />
                    {vaultBusy ? "Creating vault…" : "Create vault"}
                  </button>
                </form>
              </>
            )}

            {vaultError && (
              <Callout className="mt-4" icon="alert" tone="danger">
                {vaultError}
              </Callout>
            )}
          </Card>
        </main>

        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-border py-4 text-[11px] text-muted-foreground">
          <span>v0.1.0 · offline-first encrypted sync</span>
          <span>No custom cryptography · OS credential store</span>
        </footer>
      </div>
    </div>
  );
}

function LockedOrbit() {
  return (
    <div className="relative mx-auto mb-5 flex size-24 items-center justify-center">
      <svg aria-hidden="true" className="absolute inset-0 size-full" viewBox="0 0 96 96">
        <circle cx="48" cy="48" fill="none" r="44" stroke="var(--border)" />
        <circle
          className="orbit-dash"
          cx="48"
          cy="48"
          fill="none"
          r="44"
          stroke="var(--primary)"
          strokeDasharray="2 10"
          strokeWidth="1.3"
        />
        <circle cx="48" cy="48" fill="none" r="30" stroke="var(--border)" />
      </svg>
      <span className="flex size-14 items-center justify-center rounded-2xl border border-border-strong bg-card-raised text-primary shadow-[0_0_0_6px_var(--background)]">
        <Icon name="lock" size={22} />
      </span>
    </div>
  );
}

export function LockScreen({
  vaultBusy,
  vaultError,
  vaultMessage,
  unlockPassphrase,
  onUnlockPassphrase,
  onUnlock,
  authState,
  authBusy,
  authError,
  provider,
  storageSettings,
  storageBusy,
  onSaveS3Config,
  onSignIn,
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
}: {
  vaultBusy: boolean;
  vaultError: string | null;
  vaultMessage: string | null;
  unlockPassphrase: string;
  onUnlockPassphrase: (value: string) => void;
  onUnlock: (event: FormEvent) => void;
  authState: AuthState;
  authBusy: boolean;
  authError: string | null;
  provider: StorageProvider;
  storageSettings: StorageSettings | null;
  storageBusy: boolean;
  onSaveS3Config: (
    config: S3Config,
    accessKeyId: string | null,
    secretAccessKey: string | null
  ) => Promise<boolean>;
  onSignIn: () => void;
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
}) {
  const authorized = authState === "authorized";
  const isGoogle = provider === "google_drive";
  return (
    <div className="app-canvas min-h-screen">
      <div className="mx-auto flex min-h-screen w-full max-w-6xl flex-col px-5 py-6 sm:px-8">
        <AccessHeader note="Vault locked on this device" />
        <main className="flex flex-1 items-center justify-center py-10">
          <div className="w-full max-w-md">
            <div className="text-center">
              <LockedOrbit />
              <p className={eyebrowClass}>Vault sealed</p>
              <h1 className="mt-2 font-display text-5xl leading-none tracking-[-0.03em] text-foreground">
                Welcome back.
              </h1>
              <p className="mx-auto mt-3 max-w-sm text-sm leading-relaxed text-muted-foreground">
                Unlock with your passphrase to resume encrypted sync. Your master key is never
                written to disk in plaintext.
              </p>
            </div>

            <Card className="mt-6 p-6 shadow-[0_28px_90px_rgba(0,0,0,0.32)]">
              <form className="space-y-4" onSubmit={onUnlock}>
                <label className="block space-y-1.5">
                  <span className="block text-xs font-medium text-muted-foreground">
                    Vault passphrase
                  </span>
                  <input
                    autoComplete="current-password"
                    autoFocus
                    className={inputClass}
                    onChange={(event) => onUnlockPassphrase(event.target.value)}
                    placeholder="Enter your passphrase"
                    required
                    type="password"
                    value={unlockPassphrase}
                  />
                </label>
                <button
                  className={cx(btn.primary, "w-full")}
                  disabled={vaultBusy}
                  type="submit"
                >
                  <Icon name="unlock" size={16} />
                  {vaultBusy ? "Unlocking…" : "Unlock vault"}
                </button>
              </form>

              {vaultError && (
                <Callout className="mt-4" icon="alert" tone="danger">
                  {vaultError}
                </Callout>
              )}
              {vaultMessage && (
                <Callout className="mt-4" icon="checkCircle" tone="success">
                  {vaultMessage}
                </Callout>
              )}

              <div className="mt-5 border-t border-border pt-4">
                <button
                  className="inline-flex w-full items-center justify-start gap-2 rounded-lg py-1 text-left text-xs font-medium text-muted-foreground transition hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onClick={onToggleRestore}
                  type="button"
                >
                  <Icon name="restore" size={15} />
                  {restoreOpen
                    ? "Hide recovery options"
                    : "Trouble unlocking? Restore from storage"}
                </button>

                {restoreOpen && (
                  <div className="animate-rise mt-3 space-y-3 rounded-xl border border-border bg-muted/35 p-4">
                    {authorized ? (
                      <RestoreForm
                        busy={restoreBusy}
                        credKind={restoreCredKind}
                        credential={restoreCredential}
                        mode={restoreMode}
                        onCredKind={onRestoreCredKind}
                        onCredential={onRestoreCredential}
                        onMode={onRestoreMode}
                        onSubmit={onRestoreSubmit}
                        submitLabel="Restore vault"
                      />
                    ) : (
                      <>
                        <p className="text-xs leading-relaxed text-muted-foreground">
                          Recovery reads your encrypted backups from your active storage
                          provider. Connect it first.
                        </p>
                        {isGoogle ? (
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
                          <S3ConfigForm
                            busy={authBusy || storageBusy}
                            hasStoredCredentials={
                              storageSettings?.s3_has_credentials ?? false
                            }
                            initialConfig={storageSettings?.s3 ?? null}
                            onSave={onSaveS3Config}
                          />
                        )}
                        {authError && (
                          <p className="text-xs text-destructive">{authError}</p>
                        )}
                      </>
                    )}
                  </div>
                )}
              </div>
            </Card>

            <p className="mt-5 text-center text-[11px] text-muted-foreground">
              Lost passphrase? Use your recovery key from the restore option above.
            </p>
          </div>
        </main>
      </div>
    </div>
  );
}

export function RecoveryScreen({
  dbOpenStatus,
  dbActionBusy,
  confirmDbReset,
  onConfirmDbReset,
  onRetryDbOpen,
  onMoveDamagedDbAside,
  authState,
  authBusy,
  authError,
  provider,
  storageSettings,
  storageBusy,
  onSaveS3Config,
  onSignIn,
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
}: {
  dbOpenStatus: DbOpenStatus;
  dbActionBusy: boolean;
  confirmDbReset: boolean;
  onConfirmDbReset: (confirm: boolean) => void;
  onRetryDbOpen: () => void;
  onMoveDamagedDbAside: () => void;
  authState: AuthState;
  authBusy: boolean;
  authError: string | null;
  provider: StorageProvider;
  storageSettings: StorageSettings | null;
  storageBusy: boolean;
  onSaveS3Config: (
    config: S3Config,
    accessKeyId: string | null,
    secretAccessKey: string | null
  ) => Promise<boolean>;
  onSignIn: () => void;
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
}) {
  const authorized = authState === "authorized";
  const isGoogle = provider === "google_drive";
  const stateLabel = dbOpenStatus.state.replace(/_/g, " ");
  const storageUnavailable = dbOpenStatus.state === "secure_storage_unavailable";

  return (
    <div className="app-canvas min-h-screen">
      <div className="mx-auto flex min-h-screen w-full max-w-5xl flex-col px-5 py-6 sm:px-8">
        <AccessHeader note="Local database recovery" />
        <main className="flex flex-1 items-center justify-center py-10">
          <div className="w-full max-w-2xl">
            <div className="text-center">
              <span className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-destructive/30 bg-destructive/10 text-destructive">
                <Icon name="alert" size={24} />
              </span>
              <p className={cx(eyebrowClass, "mt-4")}>Database status</p>
              <h1 className="mt-2 font-display text-4xl leading-none tracking-[-0.03em] text-foreground sm:text-5xl">
                Local vault needs attention.
              </h1>
              <p className="mx-auto mt-3 max-w-lg text-sm leading-relaxed text-muted-foreground">
                Vault Sync stopped before touching your data. No database contents were
                deleted.
              </p>
            </div>

            <Card className="mt-6 space-y-4 p-5 sm:p-6">
              <Callout icon="alert" tone="danger">
                <p className="font-medium capitalize">Local database status: {stateLabel}.</p>
                {dbOpenStatus.detail && (
                  <p className="mt-1 break-words text-xs text-muted-foreground">
                    {dbOpenStatus.detail}
                  </p>
                )}
              </Callout>

              <p className="text-sm leading-relaxed text-muted-foreground">
                You can retry the database open, restore your vault from your storage provider, or
                explicitly move the damaged database aside and create a fresh local index. The
                old database is preserved under a timestamped backup name.
              </p>

              {storageUnavailable && (
                <Callout icon="info" tone="warning">
                  The operating system credential store is unavailable, so a fresh database
                  cannot be keyed safely yet. Start or unlock your system keyring or
                  Credential Manager, then retry.
                </Callout>
              )}

              <div className="flex flex-wrap gap-2">
                <button
                  className={btn.primary}
                  disabled={dbActionBusy}
                  onClick={onRetryDbOpen}
                  type="button"
                >
                  <Icon name="refresh" size={15} />
                  Retry database open
                </button>
                <button
                  className={btn.secondary}
                  disabled={dbActionBusy}
                  onClick={onToggleRestore}
                  type="button"
                >
                  <Icon name="restore" size={15} />
                  {restoreOpen ? "Hide restore" : "Restore from storage"}
                </button>
                {!confirmDbReset && (
                  <button
                    className={btn.danger}
                    disabled={dbActionBusy || storageUnavailable}
                    onClick={() => onConfirmDbReset(true)}
                    type="button"
                  >
                    <Icon name="trash" size={15} />
                    Start fresh
                  </button>
                )}
              </div>

              {confirmDbReset && (
                <div className="animate-rise space-y-3 rounded-xl border border-destructive/30 bg-destructive/[0.07] p-4">
                  <p className="text-sm leading-relaxed text-foreground">
                    The existing database will be preserved under a timestamped backup name,
                    and a new empty encrypted database will be created. Continue?
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <button
                      className={btn.danger}
                      disabled={dbActionBusy}
                      onClick={onMoveDamagedDbAside}
                      type="button"
                    >
                      Confirm and start fresh
                    </button>
                    <button
                      className={btn.secondary}
                      disabled={dbActionBusy}
                      onClick={() => onConfirmDbReset(false)}
                      type="button"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}

              {restoreOpen && (
                <div className="animate-rise space-y-3 rounded-xl border border-border bg-muted/35 p-4">
                  <div>
                    <p className="text-sm font-semibold text-foreground">
                      Restore vault from storage
                    </p>
                    <p className="mt-0.5 text-xs text-muted-foreground">
                      Reads the newest valid encrypted snapshot or manifest backup.
                    </p>
                  </div>
                  {authorized ? (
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
                  ) : (
                    <>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        Connect the storage provider that holds your VaultSync folder to read
                        the encrypted backup.
                      </p>
                      {isGoogle ? (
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
                        <S3ConfigForm
                          busy={authBusy || storageBusy}
                          hasStoredCredentials={storageSettings?.s3_has_credentials ?? false}
                          initialConfig={storageSettings?.s3 ?? null}
                          onSave={onSaveS3Config}
                        />
                      )}
                      {authError && <p className="text-xs text-destructive">{authError}</p>}
                    </>
                  )}
                </div>
              )}
            </Card>
          </div>
        </main>
      </div>
    </div>
  );
}
