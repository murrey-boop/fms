pub mod audit;
pub mod auth;
mod commands;
pub mod crypto;
pub mod db;
pub mod drive;
pub mod paths;
pub mod publish;
pub mod retention;
pub mod sync;
pub mod vault;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() -> Result<(), tauri::Error> {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(commands::PendingVault::default())
        .manage(auth::AuthRuntime::default())
        .manage(db::DbRuntime::default())
        .invoke_handler(tauri::generate_handler![
            commands::get_sync_status,
            commands::list_files,
            commands::get_vault_status,
            commands::create_vault,
            commands::confirm_recovery_key,
            commands::get_auth_state,
            commands::sign_in,
            commands::sign_out,
            commands::create_drive_vault_folder
        ])
        .run(tauri::generate_context!())
}
