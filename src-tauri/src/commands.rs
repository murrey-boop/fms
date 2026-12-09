use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SyncStatus {
    pub state: String,
    pub pending_changes: u64,
    pub last_sync_at: Option<i64>,
}

#[tauri::command]
pub fn get_sync_status() -> SyncStatus {
    SyncStatus {
        state: "idle".to_string(),
        pending_changes: 0,
        last_sync_at: None,
    }
}
