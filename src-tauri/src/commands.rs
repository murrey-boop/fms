use crate::{crypto, vault};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SyncStatus {
    pub state: String,
    pub pending_changes: u64,
    pub last_sync_at: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct FileRow {
    pub rel_path: String,
    pub state: String,
    pub version: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct CreateVaultResponse {
    pub recovery_key_display: String,
    pub key_file_path: String,
}

#[tauri::command]
pub fn get_sync_status() -> SyncStatus {
    SyncStatus {
        state: "idle".to_string(),
        pending_changes: 0,
        last_sync_at: None,
    }
}

#[tauri::command]
pub fn list_files() -> Vec<FileRow> {
    Vec::new()
}

#[tauri::command]
pub fn create_vault(
    passphrase: String,
    local_vault_dir: String,
) -> Result<CreateVaultResponse, String> {
    let creation = crypto::create_vault(&passphrase).map_err(|e| e.to_string())?;
    let key_path = PathBuf::from(local_vault_dir).join("vault.keys.json");
    vault::write_vault_keys(&key_path, &creation.keys).map_err(|e| e.to_string())?;

    Ok(CreateVaultResponse {
        recovery_key_display: creation.recovery_key_display,
        key_file_path: key_path.to_string_lossy().to_string(),
    })
}
