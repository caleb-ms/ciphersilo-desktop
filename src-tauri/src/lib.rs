mod commands;
mod dto;
mod media_server;
mod notify;
mod state;
mod tray;

use state::AppState;
use tauri::{Manager, WindowEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::initialize().expect("failed to initialize CipherSilo app state");

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .manage(app_state)
        .setup(|app| {
            if let (Some(window), Some(icon)) =
                (app.get_webview_window("main"), app.default_window_icon())
            {
                let _ = window.set_icon(icon.clone());
            }
            if let Some(listener) = app.state::<AppState>().take_media_listener() {
                let media_server = app.state::<AppState>().media_server.clone();
                tauri::async_runtime::spawn(media_server.serve(listener));
            }
            tray::setup_tray(app)?;
            tray::spawn_background_sync_loop(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                let state = window.state::<AppState>();
                if !state.is_quitting() && state.should_minimize_to_tray() {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    state.emergency_lock_and_wipe();
                }
            }
            WindowEvent::Destroyed => {
                let state = window.state::<AppState>();
                state.emergency_lock_and_wipe();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::get_bootstrap_state,
            commands::try_auto_unlock,
            commands::evaluate_passphrase,
            commands::probe_and_connect,
            commands::init_vault,
            commands::unlock_with_passphrase,
            commands::unlock_with_recovery,
            commands::lock_vault,
            commands::disconnect_bucket,
            commands::get_dashboard_snapshot,
            commands::sync_now,
            commands::set_sync_paused,
            commands::clear_completed_transfers,
            commands::list_vault_contents,
            commands::search_vault,
            commands::create_folder,
            commands::rename_folder,
            commands::delete_folder,
            commands::upload_files,
            commands::download_file,
            commands::move_file,
            commands::delete_file,
            commands::get_thumbnail_data_url,
            commands::prepare_media_preview,
            commands::cancel_media_preview,
            commands::close_media_preview,
            commands::open_file_with_system,
            commands::list_backup_rules,
            commands::add_backup_rule,
            commands::toggle_backup_rule,
            commands::delete_backup_rule,
            commands::run_backup_rules_now,
            commands::run_local_reconciliation,
            commands::list_connected_devices,
            commands::remove_connected_device,
            commands::update_settings,
            commands::rotate_passphrase,
            commands::rebuild_local_index,
            commands::generate_missing_thumbnails,
            commands::cancel_thumbnail_backfill,
            commands::get_thumbnail_cache_stats,
            commands::clear_thumbnail_cache,
            commands::get_redacted_usage_report,
            commands::save_redacted_usage_report,
            commands::open_external_url,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CipherSilo desktop application");
}
