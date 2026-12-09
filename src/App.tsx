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

function App() {
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [files, setFiles] = useState<FileRow[]>([]);

  useEffect(() => {
    invoke<SyncStatus>("get_sync_status").then(setStatus);
    invoke<FileRow[]>("list_files").then(setFiles);
  }, []);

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
