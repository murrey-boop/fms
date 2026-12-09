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
        .invoke_handler(tauri::generate_handler![
            commands::get_sync_status,
            commands::list_files,
            commands::create_vault
        ])
        .run(tauri::generate_context!())
}
