import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import "./App.css";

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

type AuthState = "signed_out" | "authorized" | "refreshing" | "auth_required";

function App() {
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [files, setFiles] = useState<FileRow[]>([]);
  const [authState, setAuthState] = useState<AuthState>("signed_out");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [driveMessage, setDriveMessage] = useState<string | null>(null);

  useEffect(() => {
    invoke<SyncStatus>("get_sync_status").then(setStatus);
    invoke<FileRow[]>("list_files").then(setFiles);
    invoke<AuthState>("get_auth_state")
      .then(setAuthState)
      .catch((error: unknown) => setAuthError(String(error)));
  }, []);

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
      setDriveMessage(`${folder.name} folder created in Google Drive.`);
    } catch (error) {
      setAuthError(String(error));
    } finally {
      setAuthBusy(false);
    }
  }

  return (
    <main className="app">
      <header className="header">
        <h1>Vault Sync</h1>
        <p>Offline-first encrypted sync</p>
      </header>

      <section className="status-card">
        <h2>Sync status</h2>
        <p>
          State: <strong>{status?.state ?? "loading"}</strong>
        </p>
        <p>N changes not yet backed up: {status?.pending_changes ?? 0}</p>
      </section>

      <section className="status-card" aria-labelledby="drive-heading">
        <h2 id="drive-heading">Google Drive</h2>
        <p>
          Authorization: <strong>{authState.replace("_", " ")}</strong>
        </p>
        <div className="auth-actions">
          {authState === "authorized" ? (
            <>
              <button
                className="auth-button auth-button-primary"
                disabled={authBusy}
                onClick={createDriveFolder}
                type="button"
              >
                Create VaultSync folder
              </button>
              <button
                className="auth-button"
                disabled={authBusy}
                onClick={signOut}
                type="button"
              >
                Sign out
              </button>
            </>
          ) : (
            <button
              className="auth-button auth-button-primary"
              disabled={authBusy}
              onClick={signIn}
              type="button"
            >
              {authBusy ? "Waiting for sign-in…" : "Connect Google Drive"}
            </button>
          )}
        </div>
        {authError && <p className="auth-error" role="alert">{authError}</p>}
        {driveMessage && <p role="status">{driveMessage}</p>}
        <p className="auth-note">
          Only the <code>drive.file</code> scope is requested. Google Docs,
          Sheets, and Slides are not supported.
        </p>
      </section>

      <section className="files-card">
        <h2>Files</h2>
        <table>
          <thead>
            <tr>
              <th>Path</th>
              <th>State</th>
              <th>Version</th>
            </tr>
          </thead>
          <tbody>
            {files.length === 0 ? (
              <tr>
                <td colSpan={3} className="placeholder">
                  No files indexed yet.
                </td>
              </tr>
            ) : (
              files.map((file) => (
                <tr key={file.rel_path}>
                  <td>{file.rel_path}</td>
                  <td>{file.state}</td>
                  <td>{file.version}</td>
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
