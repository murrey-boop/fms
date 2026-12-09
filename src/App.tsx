import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import "./App.css";

type SyncStatus = {
  state: string;
  pending_changes: number;
  last_sync_at: number | null;
};

function App() {
  const [status, setStatus] = useState<SyncStatus | null>(null);

  useEffect(() => {
    invoke<SyncStatus>("get_sync_status").then(setStatus);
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
            <tr>
              <td colSpan={3} className="placeholder">
                File index will appear here after Phase 1 backend wiring.
              </td>
            </tr>
          </tbody>
        </table>
      </section>
    </main>
  );
}

export default App;
