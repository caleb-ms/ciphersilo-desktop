//! System tray menu, window restoration, and background sync loop.

use std::time::Duration;

use chrono::Utc;
use ciphersilo_core::db::VaultLocalStore;
use ciphersilo_core::keyring::{delete_master_key, master_key_secret_key};
use ciphersilo_core::models::BackupSourceType;
use ciphersilo_core::vault::wipe_preview_cache;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

use crate::notify::{
    format_locked_notification, format_sync_completed_notification, format_sync_error_notification,
    send_notification_if_enabled,
};
use crate::state::{staging_dir, AppState};

pub const TRAY_ID: &str = "main-tray";

const WATCHER_DEBOUNCE_DELAY: Duration = Duration::from_millis(2500);

/// Shows, unminimizes, and focuses the main desktop window if it exists.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Configures the system tray icon, context menu, and click/menu event handlers.
pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "Show CipherSilo", true, None::<&str>)?;
    let sync_item = MenuItem::with_id(app, "sync", "Sync Now", true, None::<&str>)?;
    let pause_item = MenuItem::with_id(app, "pause_resume", "Pause Sync", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, "lock", "Lock Vault", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit CipherSilo", true, None::<&str>)?;

    app.state::<AppState>()
        .set_pause_menu_item(pause_item.clone());

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &sync_item,
            &pause_item,
            &lock_item,
            &separator,
            &quit_item,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("CipherSilo")
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| {
            let app_handle = app.clone();
            match event.id.as_ref() {
                "show" => show_main_window(&app_handle),
                "sync" => {
                    tauri::async_runtime::spawn(async move {
                        run_sync_pass(&app_handle, false, false).await;
                    });
                }
                "pause_resume" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_handle.state::<AppState>();
                        let paused = {
                            let mut session = state.session.lock().await;
                            session.sync_paused = !session.sync_paused;
                            let paused = session.sync_paused;
                            session.restart_watcher(state.watcher_notify.clone());
                            paused
                        };
                        state.set_tray_pause_label(paused);
                        let _ = app_handle.emit("ciphersilo://state-changed", ());
                    });
                }
                "lock" => {
                    tauri::async_runtime::spawn(async move {
                        let state = app_handle.state::<AppState>();
                        {
                            let mut session = state.session.lock().await;
                            if let Some(vid) =
                                session.config.as_ref().and_then(|c| c.vault_id.as_deref())
                            {
                                let _ = delete_master_key(
                                    state.secret_store.as_ref(),
                                    &master_key_secret_key(vid),
                                );
                            }
                            session.clear_sensitive();
                        }
                        let _ = wipe_preview_cache(&state.paths.media_preview_cache_dir());
                        let (title, body) = format_locked_notification();
                        send_notification_if_enabled(
                            &app_handle,
                            state.notifications_enabled(),
                            &title,
                            &body,
                        );
                        let _ = app_handle.emit("ciphersilo://locked", ());
                        let _ = app_handle.emit("ciphersilo://state-changed", ());
                    });
                }
                "quit" => {
                    let state = app_handle.state::<AppState>();
                    state.set_quitting(true);
                    state.emergency_lock_and_wipe();
                    app_handle.exit(0);
                }
                _ => {}
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}

/// Spawns the scheduled (configurable 0/1/6/24h) and watcher-triggered (2.5 s debounced)
/// background sync loop.
pub fn spawn_background_sync_loop(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let (hours, schedule_notify, watcher_notify) = {
                let state = app.state::<AppState>();
                (
                    state.sync_interval_hours(),
                    state.schedule_notify.clone(),
                    state.watcher_notify.clone(),
                )
            };

            let triggered_by_watcher = if hours == 0 {
                tokio::select! {
                    _ = schedule_notify.notified() => continue,
                    _ = watcher_notify.notified() => {
                        tokio::time::sleep(WATCHER_DEBOUNCE_DELAY).await;
                        true
                    }
                }
            } else {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(u64::from(hours) * 3600)) => false,
                    _ = schedule_notify.notified() => continue,
                    _ = watcher_notify.notified() => {
                        tokio::time::sleep(WATCHER_DEBOUNCE_DELAY).await;
                        true
                    }
                }
            };

            run_sync_pass(&app, true, triggered_by_watcher).await;
        }
    });
}

async fn run_sync_pass(app: &AppHandle, respect_paused: bool, triggered_by_watcher: bool) {
    let state = app.state::<AppState>();
    let (service, mk, has_enabled_rules) = {
        let session = state.session.lock().await;
        if session.master_key.is_none() || (respect_paused && session.sync_paused) {
            return;
        }
        let Ok((service, mk, store, _cfg)) = session.unlocked_context(state.secret_store.clone())
        else {
            return;
        };
        let has_enabled_rules = store
            .get_backup_rules()
            .map(|rules| {
                rules
                    .into_iter()
                    .any(|r| r.enabled && r.source_type == BackupSourceType::FsPath)
            })
            .unwrap_or(false);
        (service, mk, has_enabled_rules)
    };

    let sync_result = match service.sync_now(&mk).await {
        Ok(res) => res,
        Err(_) => {
            let (title, body) = format_sync_error_notification();
            send_notification_if_enabled(app, state.notifications_enabled(), &title, &body);
            return;
        }
    };

    let remote_ops = sync_result.pull_summary.applied_op_count;
    let mut uploaded_files = 0usize;

    let should_run_rules = triggered_by_watcher || (respect_paused && has_enabled_rules);
    if should_run_rules {
        let stage = staging_dir(&state.paths);
        match service.sync_backup_rules(&mk, &stage).await {
            Ok(summary) => {
                uploaded_files = summary.uploaded_count;
            }
            Err(_) => {
                let (title, body) = format_sync_error_notification();
                send_notification_if_enabled(app, state.notifications_enabled(), &title, &body);
                return;
            }
        }
    }

    let now = Utc::now().timestamp_millis();
    {
        let mut session = state.session.lock().await;
        if session.master_key.is_none() {
            return;
        }
        session.last_sync_epoch_ms = Some(now);
    }

    let _ = app.emit("ciphersilo://sync-updated", ());

    if let Some((title, body)) = format_sync_completed_notification(remote_ops, uploaded_files) {
        send_notification_if_enabled(app, state.notifications_enabled(), &title, &body);
    }
}
