use crate::storage::{
    self, S3Config, S3CredentialStore, S3Credentials, StorageClient, StorageProvider,
    StorageSettings,
};
use crate::{audit, auth, crypto, db, disk, drive, import, retention, sync, vault};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

const VAULT_KEYS_FILE: &str = "vault.keys.json";
const VAULT_DB_FILE: &str = "vault.db";

#[derive(Default)]
pub struct PendingVault(Mutex<Option<crypto::VaultKeys>>);

#[derive(Clone, Default)]
pub struct ImportControl {
    busy: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
}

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
    pub state: SyncState,
    pub pending_changes: Option<u64>,
    pub last_sync_at: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    Idle,
    Pending,
    Unknown,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct FileRow {
    pub rel_path: String,
    pub state: String,
    pub version: u64,
    pub size: Option<i64>,
    pub legal_hold: bool,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct CreateVaultResponse {
    pub recovery_key_display: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct StorageSettingsView {
    pub provider: StorageProvider,
    pub provider_label: String,
    pub s3: Option<S3Config>,
    pub s3_has_credentials: bool,
}

#[tauri::command]
pub fn get_sync_status(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<SyncStatus, String> {
    if ensure_db_open(&app, &db_runtime).is_err() {
        return Ok(SyncStatus {
            state: SyncState::Unknown,
            pending_changes: None,
            last_sync_at: None,
        });
    }
    let status = db_runtime
        .sync_status()
        .map_err(|error| error.to_string())?;
    Ok(SyncStatus {
        state: if status.pending_changes > 0 {
            SyncState::Pending
        } else {
            SyncState::Idle
        },
        pending_changes: Some(status.pending_changes),
        last_sync_at: status.last_sync_at,
    })
}

#[tauri::command]
pub async fn import_into_vault(
    app: AppHandle,
    control: State<'_, ImportControl>,
    local_dir: String,
    sources: Vec<String>,
    conflict_policy: Option<String>,
) -> Result<import::ImportReport, String> {
    let trimmed_dir = local_dir.trim();
    if trimmed_dir.is_empty() {
        return Err("Choose a local sync folder before importing.".to_string());
    }
    let policy = import::ConflictPolicy::parse(conflict_policy.as_deref())?;
    let source_paths: Vec<PathBuf> = sources
        .into_iter()
        .map(|source| source.trim().to_string())
        .filter(|source| !source.is_empty())
        .map(PathBuf::from)
        .collect();
    if source_paths.is_empty() {
        return Err("Choose at least one file or folder to import.".to_string());
    }
    if control
        .busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("An import is already running.".to_string());
    }
    control.cancel.store(false, Ordering::SeqCst);
    let root = PathBuf::from(trimmed_dir);
    let cancel = Arc::clone(&control.cancel);
    let app_for_task = app.clone();
    let join_result = tauri::async_runtime::spawn_blocking(move || {
        let mut last_emitted = 0usize;
        let mut on_progress = |progress: &import::ImportProgress| {
            let should_emit = progress.processed == 0
                || progress.processed == progress.total
                || progress.processed.saturating_sub(last_emitted) >= 25;
            if should_emit {
                last_emitted = progress.processed;
                let _ = app_for_task.emit("import-progress", progress.clone());
            }
        };
        import::import_paths(&root, &source_paths, policy, &cancel, &mut on_progress)
    })
    .await;
    control.busy.store(false, Ordering::SeqCst);
    control.cancel.store(false, Ordering::SeqCst);
    match join_result {
        Ok(result) => result.map_err(|error| error.to_string()),
        Err(error) => Err(format!("Import task failed: {error}")),
    }
}

#[tauri::command]
pub fn cancel_import(control: State<'_, ImportControl>) -> Result<(), String> {
    control.cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn get_db_open_status(
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<db::DbOpenStatus, String> {
    db_runtime.status().map_err(|error| error.to_string())
}

#[tauri::command]
pub fn retry_db_open(app: AppHandle, db_runtime: State<'_, db::DbRuntime>) -> Result<(), String> {
    let path = db_path(&app)?;
    db_runtime
        .retry_open(&path, &db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn move_damaged_database_aside(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
) -> Result<String, String> {
    let path = db_path(&app)?;
    let moved_to = db_runtime
        .move_aside_and_start_fresh(&path, &db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())?;
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();
    // The vault may still be locked during recovery; audit the recreation when
    // a master key is available to key the chain.
    let optional_audit_key = session
        .0
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .and_then(|master_key| audit::audit_key_from_master(&master_key).ok());
    if let Some(audit_key) = optional_audit_key {
        db_runtime
            .with_conn(|conn| {
                audit::append_audit_entry(
                    conn,
                    &audit_key,
                    now,
                    &actor,
                    "database_recreated",
                    None,
                    "ok",
                    Some("Existing local database moved aside after user confirmation."),
                )
                .map_err(|error| db::DbError::Integrity(error.to_string()))?;
                Ok(())
            })
            .map_err(|error| error.to_string())?;
    }
    moved_to
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .ok_or_else(|| "Moved database filename is unavailable.".to_string())
}

fn map_file_rows(files: Vec<db::FileRecord>) -> Vec<FileRow> {
    files
        .into_iter()
        .map(|file| FileRow {
            rel_path: file.rel_path,
            state: file.state,
            version: file.version,
            size: file.size,
            legal_hold: file.legal_hold,
            deleted_at: file.deleted_at,
            updated_at: file.updated_at,
        })
        .collect()
}

#[tauri::command]
pub fn list_files(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<Vec<FileRow>, String> {
    ensure_db_open(&app, &db_runtime)?;
    let files = db_runtime.list_files().map_err(|error| error.to_string())?;
    Ok(map_file_rows(files))
}

#[tauri::command]
pub fn list_trash(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<Vec<FileRow>, String> {
    ensure_db_open(&app, &db_runtime)?;
    let files = db_runtime
        .list_trash_files()
        .map_err(|error| error.to_string())?;
    Ok(map_file_rows(files))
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
    drop(guard);
    let maintenance_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = run_scheduled_maintenance(&maintenance_app).await;
    });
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

    let drive_client = get_storage_client(&app, &auth_runtime).await?;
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
    let trash = sync::RecycleBinTrash::new(trash_root);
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
            let msg =
                format!("Mass-delete guard paused sync ({delete_count} of {total_count} files).");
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

    let drive_client = get_storage_client(&app, &auth_runtime).await?;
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
    let drive_client = get_storage_client(&app, &auth_runtime).await?;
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

    let drive_client = get_storage_client(&app, &auth_runtime).await?;
    let db_path = db_path(&app)?;
    let keys_path = vault_keys_path(&app)?;
    db::DbKeyStore::self_test(&db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())?;
    let _previous_db = db_runtime
        .archive_database_for_restore(&db_path)
        .map_err(|error| error.to_string())?;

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
        .retry_open(&db_path, &db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())?;
    let mut guard = session
        .0
        .lock()
        .map_err(|_| "Vault session lock is unavailable.".to_string())?;
    *guard = Some(mk);
    drop(guard);
    tauri::async_runtime::spawn(async move {
        let _ = run_scheduled_maintenance(&app).await;
    });
    Ok(report)
}

#[tauri::command]
pub fn change_passphrase(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
    current_passphrase: String,
    new_passphrase: String,
) -> Result<(), String> {
    let current = Zeroizing::new(current_passphrase);
    let next = Zeroizing::new(new_passphrase);
    crypto::validate_passphrase_strength(next.as_str()).map_err(|error| error.to_string())?;
    let key_path = vault_keys_path(&app)?;
    let keys = vault::read_vault_keys(&key_path).map_err(|error| error.to_string())?;
    let updated =
        crypto::rewrap_master_key_with_new_passphrase(&keys, current.as_str(), next.as_str())
            .map_err(|_| "Current passphrase is incorrect.".to_string())?;
    let payload = serde_json::to_vec_pretty(&updated).map_err(|error| error.to_string())?;
    let parent = key_path
        .parent()
        .ok_or_else(|| "Invalid vault key path.".to_string())?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
    std::io::Write::write_all(&mut tmp, &payload).map_err(|error| error.to_string())?;
    tmp.as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    tmp.persist(&key_path)
        .map_err(|error| error.error.to_string())?;

    if ensure_db_open(&app, &db_runtime).is_ok() {
        let now = sync::Clock::now_unix(&sync::SystemClock);
        let actor = audit::default_actor();
        if let Ok(audit_key) = optional_audit_key(&session) {
            let _ = db_runtime.with_conn(|conn| {
                let _ = audit::append_audit_entry(
                    conn,
                    &audit_key,
                    now,
                    &actor,
                    "passphrase_changed",
                    None,
                    "ok",
                    None,
                );
                Ok(())
            });
        }
    }
    Ok(())
}

#[tauri::command]
pub fn soft_delete(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
    rel_path: String,
) -> Result<(), String> {
    ensure_db_open(&app, &db_runtime)?;
    let audit_key = require_audit_key(&session)?;
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();
    db_runtime
        .with_conn(|conn| {
            retention::soft_delete_file(conn, &rel_path, now, &actor, &audit_key)
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn restore_from_trash(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
    rel_path: String,
) -> Result<(), String> {
    ensure_db_open(&app, &db_runtime)?;
    let audit_key = require_audit_key(&session)?;
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();
    db_runtime
        .with_conn(|conn| {
            retention::restore_from_trash(conn, &rel_path, now, &actor, &audit_key)
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn purge(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    auth_runtime: State<'_, auth::AuthRuntime>,
    session: State<'_, VaultSession>,
    rel_path: Option<String>,
) -> Result<usize, String> {
    ensure_db_open(&app, &db_runtime)?;
    let audit_key = require_audit_key(&session)?;
    let drive_client = get_storage_client(&app, &auth_runtime).await?;
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();

    match rel_path {
        Some(path) => {
            let remote_ids = db_runtime
                .with_conn(|conn| {
                    let (file_id, remote_id, legal_hold): (i64, Option<String>, i64) = conn
                        .query_row(
                            "SELECT id, remote_id, legal_hold FROM files WHERE rel_path = ?1",
                            [&path],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        )?;
                    if legal_hold != 0 {
                        return Err(db::DbError::Integrity(
                            retention::RetentionError::LegalHoldActive.to_string(),
                        ));
                    }
                    let mut ids = Vec::new();
                    if let Some(rid) = remote_id {
                        ids.push(rid);
                    }
                    let mut stmt = conn.prepare(
                        "SELECT remote_id FROM file_versions WHERE file_id = ?1 AND pruned_at IS NULL",
                    )?;
                    let v_ids: Vec<Option<String>> = stmt
                        .query_map([file_id], |row| row.get(0))?
                        .collect::<Result<Vec<_>, _>>()?;
                    ids.extend(v_ids.into_iter().flatten());
                    Ok((file_id, ids))
                })
                .map_err(|error| error.to_string())?;

            for rid in remote_ids.1 {
                drive::DriveApi::trash(&drive_client, &rid)
                    .await
                    .map_err(|error| error.to_string())?;
            }
            db_runtime
                .with_conn(|conn| {
                    conn.execute("DELETE FROM sync_queue WHERE file_id = ?1", [remote_ids.0])?;
                    conn.execute(
                        "DELETE FROM file_versions WHERE file_id = ?1",
                        [remote_ids.0],
                    )?;
                    conn.execute("DELETE FROM files WHERE id = ?1", [remote_ids.0])?;
                    let _ = audit::append_audit_entry(
                        conn,
                        &audit_key,
                        now,
                        &actor,
                        "delete_purged",
                        Some(&path),
                        "ok",
                        None,
                    );
                    Ok(1usize)
                })
                .map_err(|error| error.to_string())
        }
        None => {
            let policy = db_runtime
                .with_conn(|conn| {
                    retention::get_retention_policy(conn, "default")
                        .map_err(|error| db::DbError::Integrity(error.to_string()))
                })
                .map_err(|error| error.to_string())?;
            let cutoff = now - policy.trash_days * 86_400;
            let candidates = db_runtime
                .with_conn(|conn| {
                    let mut stmt = conn.prepare(
                        "SELECT id, rel_path, remote_id FROM files WHERE deleted_at IS NOT NULL AND deleted_at <= ?1 AND legal_hold = 0",
                    )?;
                    let rows = stmt.query_map([cutoff], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    })?;
                    rows.collect::<Result<Vec<_>, _>>().map_err(db::DbError::from)
                })
                .map_err(|error| error.to_string())?;

            let mut purged = 0usize;
            for (fid, path, rid) in candidates {
                if let Some(remote_id) = rid {
                    drive::DriveApi::trash(&drive_client, &remote_id)
                        .await
                        .map_err(|error| error.to_string())?;
                }
                db_runtime
                    .with_conn(|conn| {
                        conn.execute("DELETE FROM sync_queue WHERE file_id = ?1", [fid])?;
                        conn.execute("DELETE FROM file_versions WHERE file_id = ?1", [fid])?;
                        conn.execute("DELETE FROM files WHERE id = ?1", [fid])?;
                        let _ = audit::append_audit_entry(
                            conn,
                            &audit_key,
                            now,
                            &actor,
                            "delete_purged",
                            Some(&path),
                            "ok",
                            None,
                        );
                        Ok(())
                    })
                    .map_err(|error| error.to_string())?;
                purged += 1;
            }
            Ok(purged)
        }
    }
}

#[tauri::command]
pub fn set_legal_hold(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
    path_prefix: String,
    hold: bool,
) -> Result<usize, String> {
    ensure_db_open(&app, &db_runtime)?;
    let audit_key = require_audit_key(&session)?;
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();
    let normalized = path_prefix.trim().replace('\\', "/");
    let normalized = normalized.trim_matches('/');
    db_runtime
        .with_conn(|conn| {
            retention::set_legal_hold(conn, normalized, hold, now, &actor, &audit_key)
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn list_versions(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    rel_path: String,
) -> Result<Vec<retention::FileVersionRow>, String> {
    ensure_db_open(&app, &db_runtime)?;
    db_runtime
        .with_conn(|conn| {
            retention::list_versions(conn, &rel_path)
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn verify_audit_chain(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
) -> Result<audit::AuditVerification, String> {
    ensure_db_open(&app, &db_runtime)?;
    let audit_key = require_audit_key(&session)?;
    db_runtime
        .with_conn(|conn| {
            audit::verify_audit_chain(conn, Some(&audit_key))
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn list_audit_log(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    limit: Option<usize>,
) -> Result<Vec<audit::AuditEntry>, String> {
    ensure_db_open(&app, &db_runtime)?;
    db_runtime
        .with_conn(|conn| {
            audit::list_audit_entries(conn, limit.unwrap_or(100))
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn export_audit(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
    format: String,
    output_path: String,
) -> Result<String, String> {
    ensure_db_open(&app, &db_runtime)?;
    let audit_key = require_audit_key(&session)?;
    let target = PathBuf::from(output_path.trim());
    if target.as_os_str().is_empty() {
        return Err("Export path cannot be empty.".to_string());
    }
    let bytes = db_runtime
        .with_conn(|conn| match format.as_str() {
            "csv" => audit::export_audit_csv(conn, Some(&audit_key))
                .map(String::into_bytes)
                .map_err(|error| db::DbError::Integrity(error.to_string())),
            "pdf" => audit::export_audit_pdf(conn, Some(&audit_key))
                .map_err(|error| db::DbError::Integrity(error.to_string())),
            _ => Err(db::DbError::Integrity(
                "Format must be 'csv' or 'pdf'.".to_string(),
            )),
        })
        .map_err(|error| error.to_string())?;
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
    }
    std::fs::write(&target, &bytes).map_err(|error| error.to_string())?;
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();
    let _ = db_runtime.with_conn(|conn| {
        let _ = audit::append_audit_entry(
            conn,
            &audit_key,
            now,
            &actor,
            "export",
            Some(&target.to_string_lossy()),
            "ok",
            Some(&format),
        );
        Ok(())
    });
    Ok(target.to_string_lossy().into_owned())
}

#[tauri::command]
pub fn get_retention_policy(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
) -> Result<retention::RetentionPolicy, String> {
    ensure_db_open(&app, &db_runtime)?;
    db_runtime
        .with_conn(|conn| {
            retention::get_retention_policy(conn, "default")
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn set_retention_policy(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    session: State<'_, VaultSession>,
    trash_days: i64,
    keep_versions: i64,
    keep_days: i64,
) -> Result<(), String> {
    ensure_db_open(&app, &db_runtime)?;
    let audit_key = require_audit_key(&session)?;
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();
    let policy = retention::RetentionPolicy {
        scope: "default".to_string(),
        trash_days: trash_days.max(1),
        keep_versions: keep_versions.max(1),
        keep_days: keep_days.max(1),
    };
    db_runtime
        .with_conn(|conn| {
            retention::set_retention_policy(conn, &policy, now, &actor, &audit_key)
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn check_disk_encryption(sync_dir: String) -> disk::DiskEncryptionReport {
    disk::check_disk_encryption(Path::new(sync_dir.trim()))
}

#[tauri::command]
pub fn default_sync_folder(app: AppHandle) -> Result<String, String> {
    let base = app
        .path()
        .document_dir()
        .or_else(|_| app.path().home_dir())
        .map_err(|error| error.to_string())?;
    Ok(base.join("VaultSync").to_string_lossy().into_owned())
}

#[tauri::command]
pub fn get_autostart_enabled(app: AppHandle) -> Result<bool, String> {
    app.autolaunch()
        .is_enabled()
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn set_autostart_enabled(app: AppHandle, enabled: bool) -> Result<(), String> {
    if enabled {
        app.autolaunch().enable().map_err(|error| error.to_string())
    } else {
        app.autolaunch()
            .disable()
            .map_err(|error| error.to_string())
    }
}

/// Locks the vault for kiosk/shared-PC use: clears the in-memory master key,
/// deletes OAuth tokens and the cached database key from the OS credential
/// store, and optionally best-effort overwrites and removes the local plaintext
/// sync folder.
#[tauri::command]
pub fn kiosk_lock(
    db_runtime: State<'_, db::DbRuntime>,
    auth_runtime: State<'_, auth::AuthRuntime>,
    session: State<'_, VaultSession>,
    remove_cache_path: Option<String>,
) -> Result<(), String> {
    {
        let mut guard = session
            .0
            .lock()
            .map_err(|_| "Vault session lock is unavailable.".to_string())?;
        *guard = None;
    }
    auth::TokenStore::delete(&auth::CredentialManagerTokenStore)
        .map_err(|error| error.to_string())?;
    S3CredentialStore::delete().map_err(|error| error.to_string())?;
    let current = auth_runtime.state().map_err(|error| error.to_string())?;
    if current != auth::AuthState::SignedOut {
        auth_runtime
            .transition(auth::AuthState::SignedOut)
            .map_err(|error| error.to_string())?;
    }
    db_runtime
        .forget_key_and_close(&db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())?;
    if let Some(path) = remove_cache_path.filter(|value| !value.trim().is_empty()) {
        sync::securely_remove_plaintext_folder(Path::new(path.trim()))
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Runs one retention maintenance tick (expired trash purge + version pruning)
/// for the background scheduler if the vault is unlocked and Drive is
/// authorized. Returns quickly without error when prerequisites are not met.
pub async fn run_scheduled_maintenance(app: &AppHandle) -> Result<(), String> {
    let audit_key = {
        let session = app.state::<VaultSession>();
        let guard = session
            .0
            .lock()
            .map_err(|_| "Vault session lock is unavailable.".to_string())?;
        let Some(master_key) = guard.as_ref() else {
            return Ok(());
        };
        audit::audit_key_from_master(master_key).map_err(|error| error.to_string())?
    };
    let db_runtime = app.state::<db::DbRuntime>();
    let path = db_path(app)?;
    if db_runtime
        .status()
        .map(|status| status.state != db::DbOpenState::Ready)
        .unwrap_or(true)
        && db_runtime
            .open_if_needed(&path, &db::CredentialManagerDbKeyStore)
            .is_err()
    {
        return Ok(());
    }
    let auth_runtime = app.state::<auth::AuthRuntime>();
    let drive_client = match get_storage_client(app, &auth_runtime).await {
        Ok(client) => client,
        Err(_) => return Ok(()),
    };
    let now = sync::Clock::now_unix(&sync::SystemClock);
    let actor = audit::default_actor();
    let _ =
        retention::run_maintenance_once(&db_runtime, &drive_client, now, &actor, &audit_key).await;
    Ok(())
}

async fn get_storage_client(
    app: &AppHandle,
    auth_runtime: &auth::AuthRuntime,
) -> Result<StorageClient, String> {
    let settings = load_storage_settings(app)?;
    match settings.provider {
        StorageProvider::GoogleDrive => {
            let oauth =
                auth::GoogleOAuthClient::from_environment().map_err(|error| error.to_string())?;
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
            Ok(StorageClient::Google(drive::GoogleDriveClient::new(
                access_token,
            )))
        }
        provider => {
            let config = settings
                .active_s3()
                .cloned()
                .ok_or_else(|| format!("{} is not configured yet.", provider.label()))?;
            let credentials = S3CredentialStore::load()
                .map_err(|error| error.to_string())?
                .ok_or_else(|| {
                    "S3 credentials are missing. Save the storage connection again.".to_string()
                })?;
            let client = storage::S3DriveClient::new(&config, &credentials)
                .map_err(|error| error.to_string())?;
            Ok(StorageClient::S3(client))
        }
    }
}

fn local_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map_err(|error| error.to_string())
}

fn load_storage_settings(app: &AppHandle) -> Result<StorageSettings, String> {
    let path = storage::settings_path(&local_data_dir(app)?);
    storage::load_settings(&path).map_err(|error| error.to_string())
}

fn save_storage_settings(app: &AppHandle, settings: &StorageSettings) -> Result<(), String> {
    let path = storage::settings_path(&local_data_dir(app)?);
    storage::save_settings(&path, settings).map_err(|error| error.to_string())
}

fn storage_settings_view(
    settings: &StorageSettings,
    s3_has_credentials: bool,
) -> StorageSettingsView {
    StorageSettingsView {
        provider: settings.provider,
        provider_label: settings.provider.label().to_string(),
        s3: settings.s3.clone(),
        s3_has_credentials,
    }
}

fn storage_has_s3_credentials(settings: &StorageSettings) -> Result<bool, String> {
    if settings.s3.is_none() {
        return Ok(false);
    }
    S3CredentialStore::load()
        .map(|credentials| credentials.is_some())
        .map_err(|error| error.to_string())
}

/// Clears local remote mappings when the active provider or remote location
/// changes and a database already exists. Refuses the switch if the database
/// cannot be opened so stale provider object IDs are never mixed with a new
/// provider.
fn reset_remote_mappings_for_switch(
    app: &AppHandle,
    db_runtime: &db::DbRuntime,
    current: &StorageSettings,
    next_provider: StorageProvider,
    next_s3: Option<&S3Config>,
) -> Result<(), String> {
    if !storage::location_changed(current, next_provider, next_s3) {
        return Ok(());
    }
    let path = db_path(app)?;
    if !path.try_exists().map_err(|error| error.to_string())? {
        return Ok(());
    }
    ensure_db_open(app, db_runtime)?;
    db_runtime
        .with_conn(db::reset_remote_mappings)
        .map_err(|error| error.to_string())
}

fn describe_storage_test_error(error: drive::DriveError) -> String {
    match error {
        drive::DriveError::NotFound | drive::DriveError::StorageStatus(404) => {
            "Bucket not found. Check the bucket name and provider.".to_string()
        }
        drive::DriveError::StorageStatus(401) | drive::DriveError::StorageStatus(403) => {
            "Access denied. Check the access key permissions for this bucket.".to_string()
        }
        drive::DriveError::StorageUnavailable => {
            "Could not reach the storage endpoint. Check the endpoint, network, and credentials."
                .to_string()
        }
        other => other.to_string(),
    }
}

#[tauri::command]
pub fn get_storage_settings(app: AppHandle) -> Result<StorageSettingsView, String> {
    let settings = load_storage_settings(&app)?;
    let has_credentials = storage_has_s3_credentials(&settings)?;
    Ok(storage_settings_view(&settings, has_credentials))
}

#[tauri::command]
pub fn set_storage_provider(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    provider: StorageProvider,
) -> Result<StorageSettingsView, String> {
    let mut settings = load_storage_settings(&app)?;
    if settings.provider != provider {
        let discard_s3_config = provider.is_s3()
            && settings
                .s3
                .as_ref()
                .is_some_and(|config| config.provider != provider);
        let next_s3 = if discard_s3_config {
            None
        } else {
            settings.s3.as_ref()
        };
        reset_remote_mappings_for_switch(&app, &db_runtime, &settings, provider, next_s3)?;
        if discard_s3_config {
            S3CredentialStore::delete().map_err(|error| error.to_string())?;
            settings.s3 = None;
        }
        settings.provider = provider;
        save_storage_settings(&app, &settings)?;
    }
    let has_credentials = storage_has_s3_credentials(&settings)?;
    Ok(storage_settings_view(&settings, has_credentials))
}

#[tauri::command]
pub async fn save_s3_config(
    app: AppHandle,
    db_runtime: State<'_, db::DbRuntime>,
    config: S3Config,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
) -> Result<StorageSettingsView, String> {
    let config = config.normalized().map_err(|error| error.to_string())?;
    let current = load_storage_settings(&app)?;
    let access_key_id = access_key_id.map(Zeroizing::new);
    let secret_access_key = secret_access_key.map(Zeroizing::new);
    let provided_access = access_key_id
        .as_deref()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let provided_secret = secret_access_key
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    let can_reuse_credentials = current
        .s3
        .as_ref()
        .is_some_and(|stored| stored.provider == config.provider);
    let credentials = match (provided_access, provided_secret) {
        (Some(access), Some(secret)) => {
            S3Credentials::new(access, secret.as_str()).map_err(|error| error.to_string())?
        }
        (None, None) if can_reuse_credentials => S3CredentialStore::load()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "Enter the S3 access key ID and secret access key.".to_string())?,
        (None, None) => {
            return Err("Enter the S3 access key ID and secret access key.".to_string());
        }
        _ => {
            return Err("Enter both the S3 access key ID and secret access key.".to_string());
        }
    };
    let client =
        storage::S3DriveClient::new(&config, &credentials).map_err(|error| error.to_string())?;
    client
        .test_connection()
        .await
        .map_err(describe_storage_test_error)?;

    reset_remote_mappings_for_switch(&app, &db_runtime, &current, config.provider, Some(&config))?;
    S3CredentialStore::save(&credentials).map_err(|error| error.to_string())?;
    let mut next = current;
    next.provider = config.provider;
    next.s3 = Some(config);
    save_storage_settings(&app, &next)?;
    let has_credentials = storage_has_s3_credentials(&next)?;
    Ok(storage_settings_view(&next, has_credentials))
}

#[tauri::command]
pub fn get_auth_state(
    app: AppHandle,
    runtime: State<'_, auth::AuthRuntime>,
) -> Result<auth::AuthState, String> {
    let settings = load_storage_settings(&app)?;
    let has_credentials = match settings.provider {
        StorageProvider::GoogleDrive => auth::TokenStore::load(&auth::CredentialManagerTokenStore)
            .map_err(|error| error.to_string())?
            .is_some(),
        _ => {
            settings.active_s3().is_some()
                && S3CredentialStore::load()
                    .map_err(|error| error.to_string())?
                    .is_some()
        }
    };
    runtime
        .restore_from_credentials(has_credentials)
        .map_err(|error| error.to_string())?;
    runtime.state().map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn sign_in(runtime: State<'_, auth::AuthRuntime>, app: AppHandle) -> Result<(), String> {
    let settings = load_storage_settings(&app)?;
    if settings.provider.is_s3() {
        return Err(
            "Google Drive sign-in is not used while an S3-compatible provider is active."
                .to_string(),
        );
    }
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
pub fn sign_out(app: AppHandle, runtime: State<'_, auth::AuthRuntime>) -> Result<(), String> {
    let settings = load_storage_settings(&app)?;
    match settings.provider {
        StorageProvider::GoogleDrive => {
            auth::TokenStore::delete(&auth::CredentialManagerTokenStore)
                .map_err(|error| error.to_string())?;
        }
        _ => {
            S3CredentialStore::delete().map_err(|error| error.to_string())?;
        }
    }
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
    app: AppHandle,
    runtime: State<'_, auth::AuthRuntime>,
) -> Result<drive::DriveObject, String> {
    let drive_client = get_storage_client(&app, &runtime).await?;
    drive::create_vault_folder(&drive_client)
        .await
        .map_err(|error| error.to_string())
}

fn require_audit_key(session: &VaultSession) -> Result<Zeroizing<[u8; 32]>, String> {
    let guard = session
        .0
        .lock()
        .map_err(|_| "Vault session lock is unavailable.".to_string())?;
    let master_key = guard
        .as_ref()
        .ok_or_else(|| "Vault is locked. Unlock it first.".to_string())?;
    audit::audit_key_from_master(master_key).map_err(|error| error.to_string())
}

fn optional_audit_key(session: &VaultSession) -> Result<Zeroizing<[u8; 32]>, String> {
    require_audit_key(session)
}

fn vault_keys_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map(|path| path.join(VAULT_KEYS_FILE))
        .map_err(|error| error.to_string())
}

fn ensure_db_open(app: &AppHandle, db_runtime: &db::DbRuntime) -> Result<(), String> {
    let db_path = db_path(app)?;
    db_runtime
        .open_if_needed(&db_path, &db::CredentialManagerDbKeyStore)
        .map_err(|error| error.to_string())
}

fn db_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|path| path.join(VAULT_DB_FILE))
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
