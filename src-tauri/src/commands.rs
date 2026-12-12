use crate::{auth, crypto, db, drive, vault};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

const VAULT_KEYS_FILE: &str = "vault.keys.json";
const VAULT_DB_FILE: &str = "vault.db";

#[derive(Default)]
pub struct PendingVault(Mutex<Option<crypto::VaultKeys>>);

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
