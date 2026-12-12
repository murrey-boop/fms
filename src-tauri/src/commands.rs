use crate::{auth, crypto, db, drive, sync, vault};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

const VAULT_KEYS_FILE: &str = "vault.keys.json";
const VAULT_DB_FILE: &str = "vault.db";

#[derive(Default)]
pub struct PendingVault(Mutex<Option<crypto::VaultKeys>>);

#[derive(Default)]
pub struct VaultSession(Mutex<Option<Zeroizing<[u8; 32]>>>);

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct DeadLetterRow {
    pub id: i64,
    pub op: String,
    pub op_id: String,
    pub attempts: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SyncSummaryEvent {
    pub uploaded: usize,
    pub downloaded: usize,
    pub conflicts: Vec<String>,
    pub soft_deleted_remote: usize,
    pub trashed_local: usize,
    pub dropped: usize,
    pub recovered_queue_items: usize,
}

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
}

#[tauri::command]
pub fn get_sync_status(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<SyncStatus, String> {
    ensure_db_open(&app, &db_runtime)?;
    let status = db_runtime
        .sync_status()
        .map_err(|error| error.to_string())?;
    Ok(SyncStatus {
        state: status.state,
        pending_changes: status.pending_changes,
        last_sync_at: status.last_sync_at,
    })
}

#[tauri::command]
pub fn list_files(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<Vec<FileRow>, String> {
    ensure_db_open(&app, &db_runtime)?;
    let files = db_runtime.list_files().map_err(|error| error.to_string())?;
    Ok(files
        .into_iter()
        .map(|file| FileRow {
            rel_path: file.rel_path,
            state: file.state,
            version: file.version,
        })
        .collect())
}

#[tauri::command]
pub fn get_vault_status(app: AppHandle) -> Result<bool, String> {
    vault_keys_path(&app)?
        .try_exists()
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn create_vault(
    app: AppHandle,
    pending: State<'_, PendingVault>,
    passphrase: String,
) -> Result<CreateVaultResponse, String> {
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.is_empty() {
        return Err("Passphrase cannot be empty.".to_string());
    }

    let key_path = vault_keys_path(&app)?;
    let recovery_key_display = begin_vault_creation(&pending, &key_path, passphrase.as_str())?;

    Ok(CreateVaultResponse {
        recovery_key_display,
    })
}

#[tauri::command]
pub fn confirm_recovery_key(
    app: AppHandle,
    pending: State<'_, PendingVault>,
    recovery_key: String,
) -> Result<(), String> {
    let recovery_key = Zeroizing::new(recovery_key);
    let key_path = vault_keys_path(&app)?;
    finish_vault_creation(&pending, &key_path, recovery_key.as_str())
}

#[tauri::command]
pub fn unlock(
    app: AppHandle,
    session: State<'_, VaultSession>,
    passphrase: String,
) -> Result<(), String> {
    let passphrase = Zeroizing::new(passphrase);
    let key_path = vault_keys_path(&app)?;
    let keys = vault::read_vault_keys(&key_path).map_err(|error| error.to_string())?;
    let mk = crypto::unwrap_master_key_with_passphrase(&keys, passphrase.as_str())
        .map_err(|_| "Invalid vault passphrase.".to_string())?;
    let mut guard = session
        .0
        .lock()
        .map_err(|_| "Vault session lock is unavailable.".to_string())?;
    *guard = Some(mk);
    Ok(())
}

#[tauri::command]
pub fn lock(session: State<'_, VaultSession>) -> Result<(), String> {
    let mut guard = session
        .0
        .lock()
        .map_err(|_| "Vault session lock is unavailable.".to_string())?;
    *guard = None;
    Ok(())
}

#[tauri::command]
pub fn get_vault_lock_state(session: State<'_, VaultSession>) -> Result<bool, String> {
    let guard = session
        .0
        .lock()
        .map_err(|_| "Vault session lock is unavailable.".to_string())?;
    Ok(guard.is_some())
}

#[tauri::command]
pub async fn sync_now(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    auth_runtime: State<'_, auth::AuthRuntime>,
    session: State<'_, VaultSession>,
    sync_ctrl: State<'_, sync::engine::SyncController>,
    local_dir: String,
    allow_mass_delete: Option<bool>,
) -> Result<SyncSummaryEvent, String> {
    if sync_ctrl.is_shutting_down() {
        return Err("Application is shutting down.".to_string());
    }
    ensure_db_open(&app, &db_runtime)?;

    let file_wrap_key = {
        let guard = session
            .0
            .lock()
            .map_err(|_| "Vault session lock is unavailable.".to_string())?;
        let mk = guard
            .as_ref()
            .ok_or_else(|| "Vault is locked. Unlock it before syncing.".to_string())?;
        crypto::derive_subkey(mk, b"file-wrap").map_err(|error| error.to_string())?
    };

    let oauth = auth::GoogleOAuthClient::from_environment().map_err(|error| error.to_string())?;
    let access_token = match oauth.access_token(&auth::CredentialManagerTokenStore).await {
        Ok(token) => token,
        Err(error) => {
            if auth_runtime.state().ok() == Some(auth::AuthState::Authorized) {
                let _ = auth_runtime.transition(auth::AuthState::AuthRequired);
            }
            let _ = app.emit("auth-required", error.to_string());
            return Err(error.to_string());
        }
    };

    let drive_client = drive::GoogleDriveClient::new(access_token);
    let layout = vault::ensure_drive_layout(&drive_client)
        .await
        .map_err(|error| error.to_string())?;
    let key_path = vault_keys_path(&app)?;
    if key_path.exists() {
        if let Ok(keys) = vault::read_vault_keys(&key_path) {
            let _ = vault::upload_vault_keys(&drive_client, &layout.root_id, &keys).await;
        }
    }
    let local_root = PathBuf::from(local_dir.trim());
    if local_root.as_os_str().is_empty() {
        return Err("Local sync folder path cannot be empty.".to_string());
    }
    let trash_root = app
        .path()
        .app_local_data_dir()
        .map(|d| d.join("trash"))
        .map_err(|error| error.to_string())?;
    let trash = sync::LocalVaultTrash::new(trash_root);
    let clock = sync::SystemClock;
    let pc_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "PC".to_string());

    let _ = app.emit("sync-progress", "running");
    let sync_ctx = sync::engine::SyncContext {
        file_wrap_key: &file_wrap_key,
        vault_folder_id: &layout.data_id,
        local_root: &local_root,
        pc_name: &pc_name,
        clock: &clock,
        trash: &trash,
        options: sync::engine::SyncOptions {
            allow_mass_delete: allow_mass_delete.unwrap_or(false),
        },
    };
    let result = sync_ctrl
        .run_exclusive(|| sync::engine::run_sync_once(&db_runtime, &drive_client, &sync_ctx))
        .await;

    match result {
        Ok(report) => {
            for conflict_path in &report.conflicts {
                let _ = app.emit("conflict-detected", conflict_path.clone());
            }
            let summary = SyncSummaryEvent {
                uploaded: report.uploaded,
                downloaded: report.downloaded,
                conflicts: report.conflicts,
                soft_deleted_remote: report.soft_deleted_remote,
                trashed_local: report.trashed_local,
                dropped: report.dropped,
                recovered_queue_items: report.recovered_queue_items,
            };
            let _ = app.emit("sync-finished", summary.clone());
            Ok(summary)
        }
        Err(sync::SyncError::MassDeleteGuard {
            delete_count,
            total_count,
        }) => {
            let msg = format!(
                "Mass-delete guard paused sync ({delete_count} of {total_count} files)."
            );
            let _ = app.emit("mass-delete-guard", msg.clone());
            Err(msg)
        }
        Err(error) => {
            let msg = error.to_string();
            let _ = app.emit("error", msg.clone());
            Err(msg)
        }
    }
}

#[tauri::command]
pub fn resolve_conflict(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    rel_path: String,
    resolution: String,
) -> Result<(), String> {
    ensure_db_open(&app, &db_runtime)?;
    if !matches!(
        resolution.as_str(),
        "keep_both" | "use_local" | "use_remote"
    ) {
        return Err("Invalid conflict resolution choice.".to_string());
    }
    db_runtime
        .with_conn(|conn| {
            conn.execute(
                "UPDATE files SET state = 'synced' WHERE rel_path = ?1 AND state = 'conflict'",
                [&rel_path],
            )?;
            Ok(())
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn list_dead_letter_errors(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<Vec<DeadLetterRow>, String> {
    ensure_db_open(&app, &db_runtime)?;
    let items = db_runtime
        .with_conn(db::list_dead_letter_queue)
        .map_err(|error| error.to_string())?;
    Ok(items
        .into_iter()
        .map(|item| DeadLetterRow {
            id: item.id,
            op: item.op,
            op_id: item.op_id,
            attempts: item.attempts,
            last_error: item.last_error,
        })
        .collect())
}

#[tauri::command]
pub async fn create_backup_now(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    auth_runtime: State<'_, auth::AuthRuntime>,
    session: State<'_, VaultSession>,
    secondary_dir: Option<String>,
) -> Result<vault::BackupReport, String> {
    ensure_db_open(&app, &db_runtime)?;
    let mk = {
        let guard = session
            .0
            .lock()
            .map_err(|_| "Vault session lock is unavailable.".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Vault is locked. Unlock it before backing up.".to_string())?
    };

    let access_token = get_drive_access_token(&app, &auth_runtime).await?;
    let drive_client = drive::GoogleDriveClient::new(access_token);
    let backups_dir = app
        .path()
        .app_local_data_dir()
        .map(|d| d.join("backups"))
        .map_err(|error| error.to_string())?;
    let secondary_path = secondary_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let now = sync::Clock::now_unix(&sync::SystemClock);

    let report = vault::create_backup_snapshot(
        &db_runtime,
        &drive_client,
        &mk,
        &backups_dir,
        secondary_path.as_deref(),
        now,
    )
    .await
    .map_err(|error| error.to_string())?;
    let _ = app.emit("backup-created", report.clone());
    Ok(report)
}

#[tauri::command]
pub async fn verify_vault(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    auth_runtime: State<'_, auth::AuthRuntime>,
    session: State<'_, VaultSession>,
) -> Result<vault::VerificationReport, String> {
    ensure_db_open(&app, &db_runtime)?;
    let mk = {
        let guard = session
            .0
            .lock()
            .map_err(|_| "Vault session lock is unavailable.".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Vault is locked. Unlock it before verifying.".to_string())?
    };
    let access_token = get_drive_access_token(&app, &auth_runtime).await?;
    let drive_client = drive::GoogleDriveClient::new(access_token);
    vault::verify_vault(&db_runtime, &drive_client, &mk, 10)
        .await
        .map_err(|error| error.to_string())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn restore_vault(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    auth_runtime: State<'_, auth::AuthRuntime>,
    session: State<'_, VaultSession>,
    local_dir: String,
    credential_kind: String,
    credential: String,
    mode: vault::RestoreMode,
) -> Result<vault::RestoreReport, String> {
    let credential = Zeroizing::new(credential);
    let parsed_cred = match credential_kind.as_str() {
        "passphrase" => vault::RestoreCredential::Passphrase(credential),
        "recovery_key" => vault::RestoreCredential::RecoveryKey(credential),
        _ => return Err("Credential kind must be 'passphrase' or 'recovery_key'.".to_string()),
    };
    let local_root = PathBuf::from(local_dir.trim());
    if local_root.as_os_str().is_empty() {
        return Err("Local restore folder path cannot be empty.".to_string());
    }

    let access_token = get_drive_access_token(&app, &auth_runtime).await?;
    let drive_client = drive::GoogleDriveClient::new(access_token);
    let data_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|error| error.to_string())?;
    let db_path = data_dir.join(VAULT_DB_FILE);
    let keys_path = data_dir.join(VAULT_KEYS_FILE);

    let (report, mk) = vault::restore_vault_from_drive(
        &drive_client,
        &db_path,
        &db::CredentialManagerDbKeyStore,
        &keys_path,
        &local_root,
        parsed_cred,
        mode,
    )
    .await
    .map_err(|error| error.to_string())?;

    db_runtime
        .open_if_needed(&db_path, &db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())?;
    let mut guard = session
        .0
        .lock()
        .map_err(|_| "Vault session lock is unavailable.".to_string())?;
    *guard = Some(mk);
    Ok(report)
}

async fn get_drive_access_token(
    app: &AppHandle,
    auth_runtime: &auth::AuthRuntime,
) -> Result<String, String> {
    let oauth = auth::GoogleOAuthClient::from_environment().map_err(|error| error.to_string())?;
    match oauth.access_token(&auth::CredentialManagerTokenStore).await {
        Ok(token) => Ok(token),
        Err(error) => {
            if auth_runtime.state().ok() == Some(auth::AuthState::Authorized) {
                let _ = auth_runtime.transition(auth::AuthState::AuthRequired);
            }
            let _ = app.emit("auth-required", error.to_string());
            Err(error.to_string())
        }
    }
}

#[tauri::command]
pub fn get_auth_state(runtime: State<'_, auth::AuthRuntime>) -> Result<auth::AuthState, String> {
    let tokens = auth::TokenStore::load(&auth::CredentialManagerTokenStore)
        .map_err(|error| error.to_string())?;
    runtime
        .restore_from_credentials(tokens.is_some())
        .map_err(|error| error.to_string())?;
    runtime.state().map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn sign_in(runtime: State<'_, auth::AuthRuntime>, app: AppHandle) -> Result<(), String> {
    runtime
        .transition(auth::AuthState::Refreshing)
        .map_err(|error| error.to_string())?;
    let oauth = match auth::GoogleOAuthClient::from_environment() {
        Ok(oauth) => oauth,
        Err(error) => {
            runtime
                .transition(auth::AuthState::AuthRequired)
                .map_err(|state_error| state_error.to_string())?;
            return Err(error.to_string());
        }
    };
    let result = oauth
        .authorize(&auth::CredentialManagerTokenStore, |url| {
            app.opener()
                .open_url(url, None::<&str>)
                .map_err(|error| error.to_string())
        })
        .await;

    match result {
        Ok(()) => runtime
            .transition(auth::AuthState::Authorized)
            .map_err(|error| error.to_string()),
        Err(error) => {
            runtime
                .transition(auth::AuthState::AuthRequired)
                .map_err(|state_error| state_error.to_string())?;
            Err(error.to_string())
        }
    }
}

#[tauri::command]
pub fn sign_out(runtime: State<'_, auth::AuthRuntime>) -> Result<(), String> {
    auth::TokenStore::delete(&auth::CredentialManagerTokenStore)
        .map_err(|error| error.to_string())?;
    let current = runtime.state().map_err(|error| error.to_string())?;
    if current != auth::AuthState::SignedOut {
        runtime
            .transition(auth::AuthState::SignedOut)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn create_drive_vault_folder(
    runtime: State<'_, auth::AuthRuntime>,
) -> Result<drive::DriveObject, String> {
    let oauth = auth::GoogleOAuthClient::from_environment().map_err(|error| error.to_string())?;
    let access_token = match oauth.access_token(&auth::CredentialManagerTokenStore).await {
        Ok(token) => token,
        Err(error) => {
            if runtime
                .state()
                .map_err(|state_error| state_error.to_string())?
                == auth::AuthState::Authorized
            {
                runtime
                    .transition(auth::AuthState::AuthRequired)
                    .map_err(|state_error| state_error.to_string())?;
            }
            return Err(error.to_string());
        }
    };
    drive::create_vault_folder(&drive::GoogleDriveClient::new(access_token))
        .await
        .map_err(|error| error.to_string())
}

fn vault_keys_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map(|path| path.join(VAULT_KEYS_FILE))
        .map_err(|error| error.to_string())
}

fn ensure_db_open(app: &AppHandle, db_runtime: &db::DbRuntime) -> Result<(), String> {
    let db_path = app
        .path()
        .app_local_data_dir()
        .map(|path| path.join(VAULT_DB_FILE))
        .map_err(|error| error.to_string())?;
    db_runtime
        .open_if_needed(&db_path, &db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())
}

fn begin_vault_creation(
    pending: &PendingVault,
    key_path: &Path,
    passphrase: &str,
) -> Result<String, String> {
    let mut pending = pending
        .0
        .lock()
        .map_err(|_| "Vault creation state is unavailable.".to_string())?;
    if key_path.try_exists().map_err(|error| error.to_string())? {
        return Err("A local vault already exists; refusing to overwrite it.".to_string());
    }

    let creation = crypto::create_vault(passphrase).map_err(|error| error.to_string())?;
    *pending = Some(creation.keys);
    Ok(creation.recovery_key_display)
}

fn finish_vault_creation(
    pending: &PendingVault,
    key_path: &Path,
    recovery_key: &str,
) -> Result<(), String> {
    let mut pending = pending
        .0
        .lock()
        .map_err(|_| "Vault creation state is unavailable.".to_string())?;
    let keys = pending
        .as_ref()
        .ok_or_else(|| "No vault creation is awaiting recovery-key confirmation.".to_string())?;
    let _master_key = crypto::unwrap_master_key_with_recovery_key(keys, recovery_key)
        .map_err(|_| "Recovery key does not match this vault.".to_string())?;

    vault::write_vault_keys(key_path, keys).map_err(|error| error.to_string())?;
    pending.take();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{begin_vault_creation, finish_vault_creation, PendingVault, VAULT_KEYS_FILE};
    use crate::vault;
    use std::path::Path;

    #[test]
    fn recovery_confirmation_persists_vault_only_after_valid_key() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key_path = directory.path().join(VAULT_KEYS_FILE);
        let pending = PendingVault::default();
        let recovery_key =
            begin_vault_creation(&pending, &key_path, "phase3-passphrase").expect("begin");

        assert!(!key_path.exists());
        assert!(finish_vault_creation(&pending, &key_path, "invalid-key").is_err());
        assert!(!key_path.exists());

        finish_vault_creation(&pending, &key_path, &recovery_key).expect("confirm");
        assert!(key_path.exists());
        assert!(vault::read_vault_keys(&key_path).is_ok());
        assert!(pending.0.lock().expect("pending state").is_none());
    }

    #[test]
    fn vault_creation_refuses_to_replace_existing_keys() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key_path = directory.path().join(VAULT_KEYS_FILE);
        let pending = PendingVault::default();
        let recovery_key =
            begin_vault_creation(&pending, &key_path, "phase3-passphrase").expect("begin");
        finish_vault_creation(&pending, &key_path, &recovery_key).expect("confirm");

        assert!(begin_vault_creation(&pending, &key_path, "another-passphrase").is_err());
        assert!(Path::new(&key_path).exists());
    }
}
