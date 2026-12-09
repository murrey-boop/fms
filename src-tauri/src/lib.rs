mod audit;
mod auth;
mod commands;
mod crypto;
mod db;
mod drive;
mod paths;
mod publish;
mod retention;
mod sync;
mod vault;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() -> Result<(), tauri::Error> {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![commands::get_sync_status])
        .run(tauri::generate_context!())
}
