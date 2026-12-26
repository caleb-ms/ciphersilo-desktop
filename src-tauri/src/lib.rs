mod commands;
mod dto;
mod state;

use state::AppState;
use tauri::{Manager, WindowEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::initialize().expect("failed to initialize CipherSilo app state");

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .on_window_event(|window, event| {
            if let WindowEvent::Destroyed = event {
                let state = window.state::<AppState>();
                state.emergency_lock_and_wipe();
            }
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
            commands::create_folder,
            commands::rename_folder,
            commands::delete_folder,
            commands::upload_files,
            commands::download_file,
            commands::move_file,
            commands::delete_file,
            commands::get_thumbnail_data_url,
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running CipherSilo desktop application");
}
