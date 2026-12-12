import { FormEvent, useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type SyncStatus = {
  state: string;
  pending_changes: number;
  last_sync_at: number | null;
};

type FileRow = {
  rel_path: string;
  state: string;
  version: number;
};

type CreateVaultResponse = {
  recovery_key_display: string;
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
  const [backendError, setBackendError] = useState<string | null>(null);

  const [vaultExists, setVaultExists] = useState<boolean | null>(null);
  const [passphrase, setPassphrase] = useState("");
  const [recoveryKeyShown, setRecoveryKeyShown] = useState<string | null>(null);
  const [recoveryKeyConfirm, setRecoveryKeyConfirm] = useState("");
  const [vaultBusy, setVaultBusy] = useState(false);
  const [vaultMessage, setVaultMessage] = useState<string | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);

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
        .catch((error: unknown) => errors.push(`Files: ${String(error)}`)),
      invoke<boolean>("get_vault_status")
        .then(setVaultExists)
        .catch((error: unknown) => errors.push(`Vault status: ${String(error)}`)),
      invoke<AuthState>("get_auth_state")
        .then(setAuthState)
        .catch((error: unknown) => setAuthError(String(error))),
    ]);
    setBackendError(errors.length > 0 ? errors.join(" | ") : null);
  }, []);

  useEffect(() => {
    void loadInitialState();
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

      <section className="space-y-2 rounded-lg border border-border bg-card p-4">
        <h2 className="text-lg font-medium text-card-foreground">Sync status</h2>
        <p className="text-sm text-foreground">
          State: <strong>{status?.state ?? "unavailable"}</strong>
        </p>
        <p className="text-sm text-muted-foreground">
          N changes not yet backed up: {status?.pending_changes ?? 0}
        </p>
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
          <p className="text-sm text-foreground">
            Status: <strong>Configured locally</strong>
          </p>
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
                  <td className="p-3">{file.version}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </section>
    </main>
  );
}

export default App;
