pub mod audit;
pub mod auth;
mod commands;
pub mod crypto;
pub mod db;
pub mod disk;
pub mod drive;
pub mod import;
pub mod paths;
pub mod publish;
pub mod retention;
pub mod storage;
pub mod sync;
pub mod vault;

use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() -> Result<(), tauri::Error> {
    tauri::Builder::default()
        // Single-instance must be registered first so a second launch focuses the
        // existing window instead of racing on the SQLCipher database.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_autostart::Builder::new().build())
        .manage(commands::PendingVault::default())
        .manage(commands::VaultSession::default())
        .manage(auth::AuthRuntime::default())
        .manage(db::DbRuntime::default())
        .manage(sync::engine::SyncController::default())
        .manage(commands::ImportControl::default())
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Show Vault Sync", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => {
                        let handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let sync_ctrl = handle.state::<sync::engine::SyncController>();
                            sync_ctrl
                                .request_shutdown_and_wait(Duration::from_secs(10))
                                .await;
                            handle.exit(0);
                        });
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        ..
                    } = event
                    {
                        if let Some(window) = tray.app_handle().get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray = tray.icon(icon);
            }
            tray.build(app)?;
            let scheduler_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60 * 60);
                loop {
                    let _ = commands::run_scheduled_maintenance(&scheduler_app).await;
                    tokio::time::sleep(MAINTENANCE_INTERVAL).await;
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_sync_status,
            commands::import_into_vault,
            commands::cancel_import,
            commands::get_db_open_status,
            commands::retry_db_open,
            commands::move_damaged_database_aside,
            commands::list_files,
            commands::list_trash,
            commands::get_vault_status,
            commands::create_vault,
            commands::confirm_recovery_key,
            commands::unlock,
            commands::lock,
            commands::get_vault_lock_state,
            commands::sync_now,
            commands::resolve_conflict,
            commands::list_dead_letter_errors,
            commands::create_backup_now,
            commands::verify_vault,
            commands::restore_vault,
            commands::change_passphrase,
            commands::soft_delete,
            commands::restore_from_trash,
            commands::purge,
            commands::set_legal_hold,
            commands::list_versions,
            commands::verify_audit_chain,
            commands::list_audit_log,
            commands::export_audit,
            commands::get_retention_policy,
            commands::set_retention_policy,
            commands::check_disk_encryption,
            commands::default_sync_folder,
            commands::get_autostart_enabled,
            commands::set_autostart_enabled,
            commands::kiosk_lock,
            commands::get_auth_state,
            commands::get_storage_settings,
            commands::set_storage_provider,
            commands::save_s3_config,
            commands::sign_in,
            commands::sign_out,
            commands::create_drive_vault_folder
        ])
        .run(tauri::generate_context!())
}
