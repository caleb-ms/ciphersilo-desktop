//! Tauri v2 IPC commands wired strictly to `ciphersilo-core`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::Utc;
use ciphersilo_core::constants::{CIPHER_SUITE_ID, VAULT_FORMAT_VERSION};
use ciphersilo_core::crypto::evaluate_passphrase_strength as core_evaluate_passphrase;
use ciphersilo_core::db::{SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::keyring::{
    delete_master_key, delete_storage_credentials, load_master_key, load_storage_credentials,
    master_key_secret_key, store_storage_credentials,
};
use ciphersilo_core::models::{
    current_desktop_platform, BackupRule, BackupSourceType, BucketConfig, ProviderPreset,
    StorageCredentials, TransferDirection, TransferStatus, TransferTask, UsageTimeframe,
};
use ciphersilo_core::storage::ProviderPresets;
use ciphersilo_core::vault::{DesktopConfig, VaultService, MAIN_ROOT_FOLDER_ID};
use tauri::{Emitter, State};
use tauri_plugin_opener::OpenerExt;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::dto::{
    dedupe_download_path, format_redacted_usage_report, is_valid_webp, sanitize_error, AppInfo,
    BackupRuleDto, BootstrapState, ConnectRequest, DashboardSnapshotDto, DeviceProfileDto,
    DownloadResultDto, InitVaultResultDto, MoveFileResultDto, OpenWithResultDto,
    PassphraseStrengthDto, PreparedMediaDto, PreviewProgressDto, ProbeResultDto,
    ReconciliationResultDto, RuleBackupResultDto, SettingsDto, SyncCycleResultDto,
    ThumbCacheClearDto, ThumbCacheStatsDto, ThumbnailBackfillProgressDto, TransferTaskDto,
    UsageSummaryDto, VaultContentsDto, VaultFileDto, VaultFolderDto,
};
use crate::media_server::{resolve_safe_media_mime, webview_media_kind};
use crate::notify::{format_sync_error_notification, send_notification_if_enabled};
use crate::state::{build_storage_provider, config_path, credentials_key, staging_dir, AppState};

fn default_friendly_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "CipherSilo Desktop".to_owned())
}

fn parse_timeframe(raw: &str) -> UsageTimeframe {
    match raw {
        "Today" => UsageTimeframe::Today,
        "Last7Days" => UsageTimeframe::Last7Days,
        "Last30Days" => UsageTimeframe::Last30Days,
        _ => UsageTimeframe::AllTime,
    }
}

fn build_bootstrap_state(
    state: &AppState,
    config: Option<&DesktopConfig>,
    unlocked: bool,
    last_sync_epoch_ms: Option<i64>,
) -> BootstrapState {
    let (has_cached_credentials, has_cached_master_key) = match config {
        Some(cfg) => {
            let creds_ok =
                load_storage_credentials(state.secret_store.as_ref(), &credentials_key(cfg))
                    .ok()
                    .flatten()
                    .is_some();
            let mk_ok = cfg
                .vault_id
                .as_deref()
                .and_then(|vid| {
                    load_master_key(state.secret_store.as_ref(), &master_key_secret_key(vid))
                        .ok()
                        .flatten()
                })
                .is_some();
            (creds_ok, mk_ok)
        }
        None => (false, false),
    };

    BootstrapState {
        configured: config.is_some(),
        unlocked,
        has_cached_credentials,
        has_cached_master_key,
        vault_id: config.and_then(|c| c.vault_id.clone()),
        bucket_name: config.map(|c| c.bucket_name.clone()),
        endpoint_url: config.map(|c| c.endpoint_url.clone()),
        preset: config.map(|c| c.preset),
        region: config.map(|c| c.region.clone()),
        addressing_style: config.map(|c| c.addressing_style),
        device_id: config.map(|c| c.device_id.clone()),
        friendly_name: config.map(|c| c.friendly_name.clone()),
        download_dir: config
            .map(|c| c.download_dir.to_string_lossy().into_owned())
            .unwrap_or_else(|| {
                DesktopConfig::default_download_dir()
                    .to_string_lossy()
                    .into_owned()
            }),
        theme_mode: config
            .map(|c| c.theme_mode.clone())
            .unwrap_or_else(|| "system".to_owned()),
        minimize_to_tray: config.map(|c| c.minimize_to_tray).unwrap_or(true),
        notifications_enabled: config.map(|c| c.notifications_enabled).unwrap_or(true),
        sync_interval_hours: config
            .map(|c| c.sync_interval_hours)
            .unwrap_or_else(|| state.sync_interval_hours()),
        last_sync_epoch_ms,
    }
}

fn build_bucket_config(request: &ConnectRequest) -> Result<BucketConfig, String> {
    let credentials = StorageCredentials {
        access_key_id: request.access_key_id.trim().to_owned(),
        secret_access_key: request.secret_access_key.trim().to_owned(),
        session_token: request
            .session_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    };
    if credentials.access_key_id.is_empty() || credentials.secret_access_key.is_empty() {
        return Err("Access key ID and secret access key are required.".to_owned());
    }

    let bucket_cfg = match request.preset {
        ProviderPreset::CloudflareR2 => {
            let account_id = request
                .account_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Cloudflare R2 Account ID is required.".to_owned())?;
            ProviderPresets::cloudflare_r2(account_id, &request.bucket_name, credentials)
        }
        ProviderPreset::AwsS3 => {
            ProviderPresets::aws_s3(&request.region, &request.bucket_name, credentials)
        }
        ProviderPreset::BackblazeB2 => ProviderPresets::backblaze_b2(
            &request.endpoint_url,
            &request.bucket_name,
            credentials,
            request.addressing_style,
        ),
        ProviderPreset::CustomS3 => ProviderPresets::custom_s3(
            &request.endpoint_url,
            &request.bucket_name,
            &request.region,
            request.addressing_style,
            credentials,
        ),
    };
    bucket_cfg.map_err(|err| sanitize_error(&err))
}

fn settings_from_config(
    config: Option<&DesktopConfig>,
    sync_interval_hours: u32,
    last_sync_epoch_ms: Option<i64>,
) -> SettingsDto {
    SettingsDto {
        preset: config.map(|c| c.preset),
        endpoint_url: config.map(|c| c.endpoint_url.clone()),
        bucket_name: config.map(|c| c.bucket_name.clone()),
        region: config.map(|c| c.region.clone()),
        addressing_style: config.map(|c| c.addressing_style),
        device_id: config.map(|c| c.device_id.clone()),
        friendly_name: config.map(|c| c.friendly_name.clone()),
        vault_id: config.and_then(|c| c.vault_id.clone()),
        download_dir: config
            .map(|c| c.download_dir.to_string_lossy().into_owned())
            .unwrap_or_else(|| {
                DesktopConfig::default_download_dir()
                    .to_string_lossy()
                    .into_owned()
            }),
        theme_mode: config
            .map(|c| c.theme_mode.clone())
            .unwrap_or_else(|| "system".to_owned()),
        minimize_to_tray: config.map(|c| c.minimize_to_tray).unwrap_or(true),
        notifications_enabled: config.map(|c| c.notifications_enabled).unwrap_or(true),
        sync_interval_hours: config
            .map(|c| c.sync_interval_hours)
            .unwrap_or(sync_interval_hours),
        last_sync_epoch_ms,
    }
}

#[tauri::command]
pub fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        cipher_suite: CIPHER_SUITE_ID,
        format_version: VAULT_FORMAT_VERSION,
        platform: current_desktop_platform(),
    }
}

#[tauri::command]
pub async fn get_bootstrap_state(state: State<'_, AppState>) -> Result<BootstrapState, String> {
    let session = state.session.lock().await;
    Ok(build_bootstrap_state(
        &state,
        session.config.as_ref(),
        session.master_key.is_some(),
        session.last_sync_epoch_ms,
    ))
}

#[tauri::command]
pub async fn try_auto_unlock(state: State<'_, AppState>) -> Result<bool, String> {
    let (service, cached_mk) = {
        let session = state.session.lock().await;
        if session.master_key.is_some() {
            return Ok(true);
        }
        let Some(config) = session.config.as_ref() else {
            return Ok(false);
        };
        let Some(vault_id) = config.vault_id.as_deref() else {
            return Ok(false);
        };
        if session.storage.is_none() || session.store.is_none() {
            return Ok(false);
        }
        let Some(mk) = load_master_key(
            state.secret_store.as_ref(),
            &master_key_secret_key(vault_id),
        )
        .ok()
        .flatten() else {
            return Ok(false);
        };
        let service = session
            .build_vault_service(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?;
        (service, mk)
    };

    let sync_ok = service.sync_now(&cached_mk).await.is_ok();
    let mut session = state.session.lock().await;
    session.master_key = Some(cached_mk);
    if sync_ok {
        session.last_sync_epoch_ms = Some(Utc::now().timestamp_millis());
    }
    session.restart_watcher(&state.paths, state.watcher_notify.clone());
    Ok(true)
}

#[tauri::command]
pub fn evaluate_passphrase(passphrase: String) -> PassphraseStrengthDto {
    let wrapped = Zeroizing::new(passphrase);
    PassphraseStrengthDto::from(core_evaluate_passphrase(&wrapped))
}

#[tauri::command]
pub async fn probe_and_connect(
    state: State<'_, AppState>,
    request: ConnectRequest,
) -> Result<ProbeResultDto, String> {
    let bucket_cfg = build_bucket_config(&request)?;
    let friendly = {
        let trimmed = request.friendly_name.trim();
        if trimmed.is_empty() {
            default_friendly_name()
        } else {
            trimmed.to_owned()
        }
    };

    let (store, existing_cfg) = {
        let session = state.session.lock().await;
        let existing_store = session.store.clone();
        let existing_cfg = session.config.clone();
        (existing_store, existing_cfg)
    };

    let store = match store {
        Some(s) => s,
        None => Arc::new(
            SqliteVaultStore::open(&state.paths.vault_db_path())
                .map_err(|err| sanitize_error(&err))?,
        ),
    };

    let same_bucket = existing_cfg.as_ref().is_some_and(|c| {
        c.endpoint_url == bucket_cfg.endpoint_url && c.bucket_name == bucket_cfg.bucket_name
    });
    let device_id = if same_bucket {
        existing_cfg
            .as_ref()
            .map(|c| c.device_id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string())
    } else {
        Uuid::new_v4().to_string()
    };

    let desktop_cfg = DesktopConfig {
        preset: bucket_cfg.preset,
        endpoint_url: bucket_cfg.endpoint_url.clone(),
        bucket_name: bucket_cfg.bucket_name.clone(),
        region: bucket_cfg.region.clone(),
        addressing_style: bucket_cfg.addressing_style,
        device_id,
        friendly_name: friendly,
        vault_id: if same_bucket {
            existing_cfg.as_ref().and_then(|c| c.vault_id.clone())
        } else {
            None
        },
        download_dir: existing_cfg
            .as_ref()
            .map(|c| c.download_dir.clone())
            .unwrap_or_else(DesktopConfig::default_download_dir),
        theme_mode: existing_cfg
            .as_ref()
            .map(|c| c.theme_mode.clone())
            .unwrap_or_else(|| "system".to_owned()),
        minimize_to_tray: existing_cfg
            .as_ref()
            .map(|c| c.minimize_to_tray)
            .unwrap_or(true),
        notifications_enabled: existing_cfg
            .as_ref()
            .map(|c| c.notifications_enabled)
            .unwrap_or(true),
        sync_interval_hours: existing_cfg
            .as_ref()
            .map(|c| c.sync_interval_hours)
            .unwrap_or(6),
    };

    let storage =
        build_storage_provider(&desktop_cfg, bucket_cfg.credentials.clone(), store.clone())
            .map_err(|err| sanitize_error(&err))?;

    let probe_service = VaultService::new(
        storage.clone(),
        store.clone(),
        state.secret_store.clone(),
        desktop_cfg.device_id.clone(),
        env!("CARGO_PKG_VERSION"),
    );
    let outcome = probe_service
        .probe_bucket()
        .await
        .map_err(|err| sanitize_error(&err))?;

    let mut persisted_cfg = desktop_cfg;
    if let Some(summary) = outcome.summary.as_ref() {
        persisted_cfg.vault_id = Some(summary.vault_id.clone());
    }

    store_storage_credentials(
        state.secret_store.as_ref(),
        &credentials_key(&persisted_cfg),
        &bucket_cfg.credentials,
    )
    .map_err(|err| sanitize_error(&err))?;
    persisted_cfg
        .save(&config_path(&state.paths))
        .map_err(|err| sanitize_error(&err))?;

    let dto = ProbeResultDto::from_probe(
        &persisted_cfg,
        outcome.bucket_reachable,
        outcome.existing_vault_detected,
        outcome.summary.as_ref(),
    );

    let mut session = state.session.lock().await;
    session.clear_sensitive();
    session.config = Some(persisted_cfg);
    session.store = Some(store);
    session.storage = Some(storage);
    Ok(dto)
}

#[tauri::command]
pub async fn init_vault(
    state: State<'_, AppState>,
    passphrase: String,
    remember_in_keyring: bool,
) -> Result<InitVaultResultDto, String> {
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.is_empty() {
        return Err("Passphrase must not be empty.".to_owned());
    }

    let (service, friendly_name) = {
        let session = state.session.lock().await;
        let service = session
            .build_vault_service(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?;
        let name = session
            .config
            .as_ref()
            .map(|c| c.friendly_name.clone())
            .unwrap_or_else(default_friendly_name);
        (service, name)
    };

    let outcome = service
        .init_new_vault(&passphrase, &friendly_name, remember_in_keyring)
        .await
        .map_err(|err| sanitize_error(&err))?;

    let mut session = state.session.lock().await;
    if let Some(cfg) = session.config.as_mut() {
        cfg.vault_id = Some(outcome.summary.vault_id.clone());
        cfg.save(&config_path(&state.paths))
            .map_err(|err| sanitize_error(&err))?;
    }
    session.master_key = Some(outcome.master_key);
    session.last_sync_epoch_ms = Some(Utc::now().timestamp_millis());
    session.restart_watcher(&state.paths, state.watcher_notify.clone());

    Ok(InitVaultResultDto {
        vault_id: outcome.summary.vault_id,
        recovery_mnemonic_words: outcome.recovery_mnemonic_words,
        main_root_folder: VaultFolderDto::from(outcome.main_root_folder),
    })
}

#[tauri::command]
pub async fn unlock_with_passphrase(
    state: State<'_, AppState>,
    passphrase: String,
    remember_in_keyring: bool,
    rebuild_index: bool,
) -> Result<BootstrapState, String> {
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.is_empty() {
        return Err("Passphrase must not be empty.".to_owned());
    }

    let (service, friendly_name) = {
        let session = state.session.lock().await;
        let service = session
            .build_vault_service(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?;
        let name = session
            .config
            .as_ref()
            .map(|c| c.friendly_name.clone())
            .unwrap_or_else(default_friendly_name);
        (service, name)
    };

    let outcome = service
        .unlock_with_passphrase(
            &passphrase,
            &friendly_name,
            rebuild_index,
            remember_in_keyring,
        )
        .await
        .map_err(|err| sanitize_error(&err))?;

    let mut session = state.session.lock().await;
    if let Some(cfg) = session.config.as_mut() {
        cfg.vault_id = Some(outcome.summary.vault_id.clone());
        cfg.save(&config_path(&state.paths))
            .map_err(|err| sanitize_error(&err))?;
    }
    session.master_key = Some(outcome.master_key);
    session.last_sync_epoch_ms = Some(Utc::now().timestamp_millis());
    session.restart_watcher(&state.paths, state.watcher_notify.clone());
    Ok(build_bootstrap_state(
        &state,
        session.config.as_ref(),
        true,
        session.last_sync_epoch_ms,
    ))
}

#[tauri::command]
pub async fn unlock_with_recovery(
    state: State<'_, AppState>,
    mnemonic: String,
    remember_in_keyring: bool,
    rebuild_index: bool,
) -> Result<BootstrapState, String> {
    let raw = Zeroizing::new(mnemonic);
    let words: Vec<String> = raw
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    if words.len() != 24 {
        return Err("Please enter all 24 words of your BIP39 recovery key.".to_owned());
    }

    let (service, friendly_name) = {
        let session = state.session.lock().await;
        let service = session
            .build_vault_service(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?;
        let name = session
            .config
            .as_ref()
            .map(|c| c.friendly_name.clone())
            .unwrap_or_else(default_friendly_name);
        (service, name)
    };

    let outcome = service
        .unlock_with_recovery_key(&words, &friendly_name, rebuild_index, remember_in_keyring)
        .await
        .map_err(|err| sanitize_error(&err))?;

    let mut session = state.session.lock().await;
    if let Some(cfg) = session.config.as_mut() {
        cfg.vault_id = Some(outcome.summary.vault_id.clone());
        cfg.save(&config_path(&state.paths))
            .map_err(|err| sanitize_error(&err))?;
    }
    session.master_key = Some(outcome.master_key);
    session.last_sync_epoch_ms = Some(Utc::now().timestamp_millis());
    session.restart_watcher(&state.paths, state.watcher_notify.clone());
    Ok(build_bootstrap_state(
        &state,
        session.config.as_ref(),
        true,
        session.last_sync_epoch_ms,
    ))
}

#[tauri::command]
pub async fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    let mut session = state.session.lock().await;
    if let Some(vid) = session.config.as_ref().and_then(|c| c.vault_id.as_deref()) {
        let _ = delete_master_key(state.secret_store.as_ref(), &master_key_secret_key(vid));
    }
    session.clear_sensitive();
    drop(session);
    state
        .media_server
        .clear_all(&state.paths.media_preview_cache_dir());
    Ok(())
}

#[tauri::command]
pub async fn disconnect_bucket(state: State<'_, AppState>) -> Result<(), String> {
    let mut session = state.session.lock().await;
    if let Some(cfg) = session.config.as_ref() {
        let _ = delete_storage_credentials(state.secret_store.as_ref(), &credentials_key(cfg));
        if let Some(vid) = cfg.vault_id.as_deref() {
            let _ = delete_master_key(state.secret_store.as_ref(), &master_key_secret_key(vid));
        }
    }
    session.clear_sensitive();
    session.storage = None;
    session.config = None;
    session.last_sync_epoch_ms = None;
    session.sync_paused = false;
    drop(session);

    state.set_minimize_to_tray(true);
    state.set_notifications_enabled(true);
    state.set_sync_interval_hours(6);
    state.set_sync_paused_flag(false);
    state.set_tray_pause_label(false);

    let cfg_path = config_path(&state.paths);
    if cfg_path.exists() {
        std::fs::remove_file(&cfg_path)
            .map_err(|err| format!("Failed to remove configuration file: {err}"))?;
    }
    state
        .media_server
        .clear_all(&state.paths.media_preview_cache_dir());
    Ok(())
}

#[tauri::command]
pub async fn get_dashboard_snapshot(
    state: State<'_, AppState>,
    timeframe: String,
) -> Result<DashboardSnapshotDto, String> {
    let session = state.session.lock().await;
    let (service, _mk, store, config) = session
        .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
        .map_err(|err| sanitize_error(&err))?;
    let sync_paused = session.sync_paused;
    let last_sync_epoch_ms = session.last_sync_epoch_ms;
    drop(session);

    let tf = parse_timeframe(&timeframe);
    let usage = service
        .usage_summary(tf)
        .map_err(|err| sanitize_error(&err))?;
    let mut transfers = store
        .get_transfer_queue()
        .map_err(|err| sanitize_error(&err))?;
    transfers.reverse();
    let folder_count = service
        .list_all_folders()
        .map_err(|err| sanitize_error(&err))?
        .len();

    Ok(DashboardSnapshotDto {
        usage: UsageSummaryDto::from(usage),
        transfers: transfers.into_iter().map(TransferTaskDto::from).collect(),
        folder_count,
        sync_paused,
        last_sync_epoch_ms,
        bucket_name: config.bucket_name,
        device_id: config.device_id,
        friendly_name: config.friendly_name,
    })
}

#[tauri::command]
pub async fn sync_now(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<SyncCycleResultDto, String> {
    let _sync_guard = state.sync_lock.clone().lock_owned().await;
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let result = match service.sync_now(&mk).await {
        Ok(res) => res,
        Err(err) => {
            let (title, body) = format_sync_error_notification();
            send_notification_if_enabled(&app, state.notifications_enabled(), &title, &body);
            return Err(sanitize_error(&err));
        }
    };
    let now = Utc::now().timestamp_millis();
    let mut session = state.session.lock().await;
    session.last_sync_epoch_ms = Some(now);
    Ok(SyncCycleResultDto::from_core(result, now))
}

#[tauri::command]
pub async fn set_sync_paused(state: State<'_, AppState>, paused: bool) -> Result<bool, String> {
    let mut session = state.session.lock().await;
    session.sync_paused = paused;
    state.set_sync_paused_flag(paused);
    session.restart_watcher(&state.paths, state.watcher_notify.clone());
    drop(session);
    state.set_tray_pause_label(paused);
    Ok(paused)
}

#[tauri::command]
pub async fn clear_completed_transfers(state: State<'_, AppState>) -> Result<usize, String> {
    let store = {
        let session = state.session.lock().await;
        session
            .store
            .clone()
            .ok_or_else(|| "Local vault database is not open.".to_owned())?
    };
    let tasks = store
        .get_transfer_queue()
        .map_err(|err| sanitize_error(&err))?;
    let mut removed = 0usize;
    for task in tasks {
        if task.status == TransferStatus::Completed {
            store
                .delete_transfer_task(&task.task_id)
                .map_err(|err| sanitize_error(&err))?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[tauri::command]
pub async fn list_vault_contents(
    state: State<'_, AppState>,
    parent_folder_id: Option<String>,
) -> Result<VaultContentsDto, String> {
    let service = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
            .0
    };

    let current_id = parent_folder_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(MAIN_ROOT_FOLDER_ID);

    let folders = service
        .list_folders(Some(current_id))
        .map_err(|err| sanitize_error(&err))?;
    let files = service
        .list_files(Some(current_id))
        .map_err(|err| sanitize_error(&err))?;
    let all_folders = service
        .list_all_folders()
        .map_err(|err| sanitize_error(&err))?;

    Ok(VaultContentsDto {
        folders: folders.into_iter().map(VaultFolderDto::from).collect(),
        files: files.into_iter().map(VaultFileDto::from).collect(),
        all_folders: all_folders.into_iter().map(VaultFolderDto::from).collect(),
    })
}

#[tauri::command]
pub async fn search_vault(
    state: State<'_, AppState>,
    query: String,
) -> Result<VaultContentsDto, String> {
    let service = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
            .0
    };

    let (folders, files) = service
        .search_vault(&query)
        .map_err(|err| sanitize_error(&err))?;
    let all_folders = service
        .list_all_folders()
        .map_err(|err| sanitize_error(&err))?;

    Ok(VaultContentsDto {
        folders: folders.into_iter().map(VaultFolderDto::from).collect(),
        files: files.into_iter().map(VaultFileDto::from).collect(),
        all_folders: all_folders.into_iter().map(VaultFolderDto::from).collect(),
    })
}

#[tauri::command]
pub async fn create_folder(
    state: State<'_, AppState>,
    parent_id: Option<String>,
    name: String,
) -> Result<VaultFolderDto, String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let folder = service
        .create_folder(&mk, parent_id.as_deref(), &name)
        .await
        .map_err(|err| sanitize_error(&err))?;
    Ok(VaultFolderDto::from(folder))
}

#[tauri::command]
pub async fn rename_folder(
    state: State<'_, AppState>,
    folder_id: String,
    new_name: String,
) -> Result<VaultFolderDto, String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let folder = service
        .rename_folder(&mk, &folder_id, &new_name)
        .await
        .map_err(|err| sanitize_error(&err))?;
    Ok(VaultFolderDto::from(folder))
}

#[tauri::command]
pub async fn delete_folder(state: State<'_, AppState>, folder_id: String) -> Result<(), String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    service
        .delete_folder(&mk, &folder_id)
        .await
        .map_err(|err| sanitize_error(&err))
}

#[tauri::command]
pub async fn upload_files(
    state: State<'_, AppState>,
    paths: Vec<String>,
    target_folder_id: String,
) -> Result<Vec<VaultFileDto>, String> {
    let (service, mk, store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let stage = staging_dir(&state.paths);
    let mut uploaded = Vec::new();
    let mut first_error: Option<String> = None;

    for raw_path in paths {
        let local_path = PathBuf::from(&raw_path);
        let display_name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_owned();
        let total_bytes = std::fs::metadata(&local_path)
            .map(|m| i64::try_from(m.len()).unwrap_or(i64::MAX))
            .unwrap_or(0);

        let mut task = TransferTask {
            task_id: Uuid::new_v4().to_string(),
            direction: TransferDirection::Upload,
            file_id: None,
            local_uri: raw_path.clone(),
            target_folder_id: target_folder_id.clone(),
            status: TransferStatus::Running,
            bytes_transferred: 0,
            total_bytes,
            retry_count: 0,
            s3_multipart_upload_id: None,
            part_checkpoints_json: None,
            last_error: None,
            created_at_epoch_ms: Utc::now().timestamp_millis(),
            display_name,
            mime_type: "application/octet-stream".to_owned(),
        };
        let _ = store.upsert_transfer_task(&task);

        match service
            .upload_file(&mk, &local_path, &target_folder_id, None, &stage)
            .await
        {
            Ok(file) => {
                task.file_id = Some(file.file_id.clone());
                task.mime_type = file.mime_type.clone();
                task.bytes_transferred = file.plain_size_bytes;
                task.total_bytes = file.plain_size_bytes;
                task.status = TransferStatus::Completed;
                let _ = store.upsert_transfer_task(&task);
                uploaded.push(VaultFileDto::from(file));
            }
            Err(err) => {
                let msg = sanitize_error(&err);
                task.status = TransferStatus::Failed;
                task.last_error = Some(msg.clone());
                let _ = store.upsert_transfer_task(&task);
                if first_error.is_none() {
                    first_error = Some(msg);
                }
            }
        }
    }

    if uploaded.is_empty() {
        if let Some(err) = first_error {
            return Err(err);
        }
    }

    Ok(uploaded)
}

#[tauri::command]
pub async fn download_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<DownloadResultDto, String> {
    let (service, mk, store, config) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let record = store
        .get_file_record_by_id(&file_id)
        .map_err(|err| sanitize_error(&err))?
        .ok_or_else(|| "File not found in local vault index.".to_owned())?;
    let file = record.file;

    std::fs::create_dir_all(&config.download_dir)
        .map_err(|err| format!("Failed to create download folder: {err}"))?;
    let destination = dedupe_download_path(&config.download_dir, &file.display_name);

    let mut task = TransferTask {
        task_id: Uuid::new_v4().to_string(),
        direction: TransferDirection::Download,
        file_id: Some(file.file_id.clone()),
        local_uri: destination.to_string_lossy().into_owned(),
        target_folder_id: file.folder_id.clone(),
        status: TransferStatus::Running,
        bytes_transferred: 0,
        total_bytes: file.plain_size_bytes,
        retry_count: 0,
        s3_multipart_upload_id: None,
        part_checkpoints_json: None,
        last_error: None,
        created_at_epoch_ms: Utc::now().timestamp_millis(),
        display_name: file.display_name.clone(),
        mime_type: file.mime_type.clone(),
    };
    let _ = store.upsert_transfer_task(&task);

    match service
        .download_file(&mk, &file_id, &destination, &staging_dir(&state.paths))
        .await
    {
        Ok(outcome) => {
            task.bytes_transferred = i64::try_from(outcome.plain_size_bytes).unwrap_or(i64::MAX);
            task.status = TransferStatus::Completed;
            let _ = store.upsert_transfer_task(&task);
            let _ = app.emit("ciphersilo://sync-updated", ());
            Ok(DownloadResultDto {
                file_id: outcome.file_id,
                display_name: outcome.display_name,
                destination: outcome.destination.to_string_lossy().into_owned(),
                plain_size_bytes: outcome.plain_size_bytes,
            })
        }
        Err(err) => {
            let msg = sanitize_error(&err);
            task.status = TransferStatus::Failed;
            task.last_error = Some(msg.clone());
            let _ = store.upsert_transfer_task(&task);
            Err(msg)
        }
    }
}

#[tauri::command]
pub async fn move_file(
    state: State<'_, AppState>,
    file_id: String,
    target_folder_id: String,
) -> Result<MoveFileResultDto, String> {
    let (service, mk, store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let previous_folder_id = store
        .get_file_record_by_id(&file_id)
        .map_err(|err| sanitize_error(&err))?
        .ok_or_else(|| "File not found in local vault index.".to_owned())?
        .file
        .folder_id;

    let moved = service
        .move_file(&mk, &file_id, &target_folder_id)
        .await
        .map_err(|err| sanitize_error(&err))?;

    Ok(MoveFileResultDto {
        file: VaultFileDto::from(moved),
        previous_folder_id,
    })
}

#[tauri::command]
pub async fn delete_file(state: State<'_, AppState>, file_id: String) -> Result<(), String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    service
        .delete_file(&mk, &file_id)
        .await
        .map_err(|err| sanitize_error(&err))
}

#[tauri::command]
pub async fn get_thumbnail_data_url(
    state: State<'_, AppState>,
    file_id: String,
) -> Result<Option<String>, String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let entry_lock = {
        let mut map = state.thumb_in_flight.lock().await;
        map.entry(file_id.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let in_flight_guard = entry_lock.lock().await;

    let result = match service.decrypt_thumbnail(&mk, &file_id).await {
        Ok(Some(bytes)) if is_valid_webp(&bytes) => Ok(Some(format!(
            "data:image/webp;base64,{}",
            BASE64_STANDARD.encode(&bytes)
        ))),
        Ok(Some(_)) => Err("Decrypted thumbnail failed WebP format validation.".to_owned()),
        Ok(None) => Ok(None),
        Err(err) => Err(sanitize_error(&err)),
    };

    drop(in_flight_guard);
    {
        let mut map = state.thumb_in_flight.lock().await;
        if map
            .get(&file_id)
            .is_some_and(|arc| Arc::strong_count(arc) == 2)
        {
            map.remove(&file_id);
        }
    }

    result
}

struct PreviewCancelGuard<'a> {
    state: &'a AppState,
    file_id: String,
    cancel: Arc<AtomicBool>,
    active: bool,
}

impl Drop for PreviewCancelGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.cancel.store(true, Ordering::Relaxed);
        if let Ok(mut map) = self.state.preview_cancels.try_lock() {
            if map
                .get(&self.file_id)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.cancel))
            {
                map.remove(&self.file_id);
            }
        }
    }
}

async fn finish_preview_cancel(mut guard: PreviewCancelGuard<'_>) {
    guard.active = false;
    let mut map = guard.state.preview_cancels.lock().await;
    if map
        .get(&guard.file_id)
        .is_some_and(|existing| Arc::ptr_eq(existing, &guard.cancel))
    {
        map.remove(&guard.file_id);
    }
}

#[tauri::command]
pub async fn prepare_media_preview(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<PreparedMediaDto, String> {
    let (service, mk, store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let record = store
        .get_file_record_by_id(&file_id)
        .map_err(|err| sanitize_error(&err))?
        .ok_or_else(|| "File not found in local vault index.".to_owned())?;
    if record.file.is_deleted {
        return Err("File not found in local vault index.".to_owned());
    }

    let kind =
        webview_media_kind(&record.file.mime_type, &record.file.display_name).ok_or_else(|| {
            "This file type cannot be previewed safely in-app. Use Open with... instead.".to_owned()
        })?;
    let resolved_mime = resolve_safe_media_mime(&record.file.mime_type, &record.file.display_name)
        .ok_or_else(|| {
            "This file type cannot be previewed safely in-app. Use Open with... instead.".to_owned()
        })?;

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut map = state.preview_cancels.lock().await;
        if let Some(prev) = map.insert(file_id.clone(), cancel.clone()) {
            prev.store(true, Ordering::Relaxed);
        }
    }
    let guard = PreviewCancelGuard {
        state: &state,
        file_id: file_id.clone(),
        cancel: cancel.clone(),
        active: true,
    };

    let preview_dir = state.paths.media_preview_cache_dir();
    let stage = staging_dir(&state.paths);
    let app_handle = app.clone();
    let progress_file_id = file_id.clone();
    let result = service
        .prepare_file_preview(
            &mk,
            &file_id,
            &preview_dir,
            &stage,
            cancel.clone(),
            move |p| {
                let _ = app_handle.emit(
                    "ciphersilo://preview-progress",
                    PreviewProgressDto {
                        file_id: progress_file_id.clone(),
                        bytes_decrypted: p.bytes_decrypted,
                        total_bytes: p.total_bytes,
                    },
                );
            },
        )
        .await;

    finish_preview_cancel(guard).await;

    let prepared = result.map_err(|err| sanitize_error(&err))?;
    let (preview_id, url) = state.media_server.register(
        prepared.path,
        &resolved_mime,
        prepared.is_ephemeral,
        preview_dir,
    )?;

    Ok(PreparedMediaDto {
        preview_id,
        file_id: prepared.file_id,
        display_name: prepared.display_name,
        mime_type: resolved_mime,
        kind: kind.to_owned(),
        url,
        plain_size_bytes: prepared.plain_size_bytes,
        is_ephemeral: prepared.is_ephemeral,
    })
}

#[tauri::command]
pub async fn cancel_media_preview(
    state: State<'_, AppState>,
    file_id: String,
) -> Result<(), String> {
    let map = state.preview_cancels.lock().await;
    if let Some(cancel) = map.get(&file_id) {
        cancel.store(true, Ordering::Relaxed);
    }
    Ok(())
}

#[tauri::command]
pub fn close_media_preview(state: State<'_, AppState>, preview_id: String) -> Result<(), String> {
    state.media_server.unregister_and_cleanup(&preview_id);
    Ok(())
}

#[tauri::command]
pub async fn open_file_with_system(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<OpenWithResultDto, String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut map = state.preview_cancels.lock().await;
        if let Some(prev) = map.insert(file_id.clone(), cancel.clone()) {
            prev.store(true, Ordering::Relaxed);
        }
    }
    let guard = PreviewCancelGuard {
        state: &state,
        file_id: file_id.clone(),
        cancel: cancel.clone(),
        active: true,
    };

    let preview_dir = state.paths.media_preview_cache_dir();
    let stage = staging_dir(&state.paths);
    let app_handle = app.clone();
    let progress_file_id = file_id.clone();
    let result = service
        .prepare_file_preview(
            &mk,
            &file_id,
            &preview_dir,
            &stage,
            cancel.clone(),
            move |p| {
                let _ = app_handle.emit(
                    "ciphersilo://preview-progress",
                    PreviewProgressDto {
                        file_id: progress_file_id.clone(),
                        bytes_decrypted: p.bytes_decrypted,
                        total_bytes: p.total_bytes,
                    },
                );
            },
        )
        .await;

    finish_preview_cancel(guard).await;

    let prepared = result.map_err(|err| sanitize_error(&err))?;
    let path_str = prepared.path.to_string_lossy().into_owned();
    app.opener()
        .open_path(path_str, None::<&str>)
        .map_err(|err| format!("Failed to open file with system application: {err}"))?;

    Ok(OpenWithResultDto {
        file_id: prepared.file_id,
        is_ephemeral: prepared.is_ephemeral,
    })
}

#[tauri::command]
pub async fn list_backup_rules(state: State<'_, AppState>) -> Result<Vec<BackupRuleDto>, String> {
    let store = {
        let session = state.session.lock().await;
        session
            .store
            .clone()
            .ok_or_else(|| "Local vault database is not open.".to_owned())?
    };
    let rules = store
        .get_backup_rules()
        .map_err(|err| sanitize_error(&err))?;
    Ok(rules.into_iter().map(BackupRuleDto::from).collect())
}

#[tauri::command]
pub async fn add_backup_rule(
    state: State<'_, AppState>,
    path: String,
    target_folder_id: String,
    include_videos: bool,
) -> Result<BackupRuleDto, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Folder path must not be empty.".to_owned());
    }
    let dir_path = Path::new(trimmed);
    if !dir_path.is_dir() {
        return Err("Selected path does not exist or is not a directory.".to_owned());
    }

    let source_label = dir_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_owned();

    let rule = BackupRule {
        rule_id: Uuid::new_v4().to_string(),
        source_type: BackupSourceType::FsPath,
        source_identifier: trimmed.to_owned(),
        source_label,
        target_folder_id,
        enabled: true,
        include_videos,
        created_at_epoch_ms: Utc::now().timestamp_millis(),
        last_scan_cursor: None,
    };

    let mut session = state.session.lock().await;
    let store = session
        .store
        .as_ref()
        .ok_or_else(|| "Local vault database is not open.".to_owned())?;
    store
        .upsert_backup_rule(&rule)
        .map_err(|err| sanitize_error(&err))?;
    session.restart_watcher(&state.paths, state.watcher_notify.clone());
    Ok(BackupRuleDto::from(rule))
}

#[tauri::command]
pub async fn toggle_backup_rule(
    state: State<'_, AppState>,
    rule_id: String,
    enabled: bool,
) -> Result<BackupRuleDto, String> {
    let mut session = state.session.lock().await;
    let store = session
        .store
        .as_ref()
        .ok_or_else(|| "Local vault database is not open.".to_owned())?;
    let mut rule = store
        .get_backup_rules()
        .map_err(|err| sanitize_error(&err))?
        .into_iter()
        .find(|r| r.rule_id == rule_id)
        .ok_or_else(|| "Backup rule not found.".to_owned())?;
    rule.enabled = enabled;
    store
        .upsert_backup_rule(&rule)
        .map_err(|err| sanitize_error(&err))?;
    session.restart_watcher(&state.paths, state.watcher_notify.clone());
    Ok(BackupRuleDto::from(rule))
}

#[tauri::command]
pub async fn delete_backup_rule(state: State<'_, AppState>, rule_id: String) -> Result<(), String> {
    let mut session = state.session.lock().await;
    let store = session
        .store
        .as_ref()
        .ok_or_else(|| "Local vault database is not open.".to_owned())?;
    store
        .delete_backup_rule(&rule_id)
        .map_err(|err| sanitize_error(&err))?;
    session.restart_watcher(&state.paths, state.watcher_notify.clone());
    Ok(())
}

#[tauri::command]
pub async fn run_backup_rules_now(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<RuleBackupResultDto, String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let summary = match service
        .sync_backup_rules(&mk, &staging_dir(&state.paths))
        .await
    {
        Ok(s) => s,
        Err(err) => {
            let (title, body) = format_sync_error_notification();
            send_notification_if_enabled(&app, state.notifications_enabled(), &title, &body);
            return Err(sanitize_error(&err));
        }
    };
    Ok(RuleBackupResultDto::from(summary))
}

#[tauri::command]
pub async fn run_local_reconciliation(
    state: State<'_, AppState>,
    directory: String,
) -> Result<ReconciliationResultDto, String> {
    let service = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
            .0
    };

    let roots = if directory.trim().is_empty() {
        Vec::new()
    } else {
        vec![PathBuf::from(directory.trim())]
    };
    let summary = service
        .reconcile(&roots)
        .map_err(|err| sanitize_error(&err))?;
    Ok(ReconciliationResultDto::from(summary))
}

#[tauri::command]
pub async fn list_connected_devices(
    state: State<'_, AppState>,
    refresh: Option<bool>,
) -> Result<Vec<DeviceProfileDto>, String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let devices = if refresh.unwrap_or(false) {
        service
            .list_devices(&mk)
            .await
            .map_err(|err| sanitize_error(&err))?
    } else {
        service
            .list_cached_devices()
            .map_err(|err| sanitize_error(&err))?
    };
    Ok(devices.into_iter().map(DeviceProfileDto::from).collect())
}

#[tauri::command]
pub async fn remove_connected_device(
    state: State<'_, AppState>,
    device_id: String,
) -> Result<(), String> {
    let (service, _mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    service
        .remove_device(&device_id)
        .await
        .map_err(|err| sanitize_error(&err))
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, AppState>,
    download_dir: Option<String>,
    theme_mode: Option<String>,
    friendly_name: Option<String>,
    minimize_to_tray: Option<bool>,
    notifications_enabled: Option<bool>,
    sync_interval_hours: Option<u32>,
) -> Result<SettingsDto, String> {
    if let Some(hours) = sync_interval_hours {
        if !matches!(hours, 0 | 1 | 6 | 24) {
            return Err("Invalid sync interval. Expected 0, 1, 6, or 24 hours.".to_owned());
        }
    }

    let mut session = state.session.lock().await;
    if let Some(cfg) = session.config.as_mut() {
        if let Some(dir) = download_dir {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                cfg.download_dir = PathBuf::from(trimmed);
            }
        }
        if let Some(mode) = theme_mode {
            match mode.as_str() {
                "system" | "dark" | "light" => cfg.theme_mode = mode,
                _ => return Err("Invalid theme mode. Expected system, dark, or light.".to_owned()),
            }
        }
        if let Some(name) = friendly_name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                cfg.friendly_name = trimmed.to_owned();
            }
        }
        if let Some(min_tray) = minimize_to_tray {
            cfg.minimize_to_tray = min_tray;
            state.set_minimize_to_tray(min_tray);
        }
        if let Some(notif) = notifications_enabled {
            cfg.notifications_enabled = notif;
            state.set_notifications_enabled(notif);
        }
        if let Some(hours) = sync_interval_hours {
            cfg.sync_interval_hours = hours;
            state.set_sync_interval_hours(hours);
        }
        cfg.save(&config_path(&state.paths))
            .map_err(|err| sanitize_error(&err))?;
    } else {
        if let Some(min_tray) = minimize_to_tray {
            state.set_minimize_to_tray(min_tray);
        }
        if let Some(notif) = notifications_enabled {
            state.set_notifications_enabled(notif);
        }
        if let Some(hours) = sync_interval_hours {
            state.set_sync_interval_hours(hours);
        }
    }
    Ok(settings_from_config(
        session.config.as_ref(),
        state.sync_interval_hours(),
        session.last_sync_epoch_ms,
    ))
}

#[tauri::command]
pub async fn rotate_passphrase(
    state: State<'_, AppState>,
    current_passphrase: Option<String>,
    new_passphrase: String,
) -> Result<(), String> {
    let current_passphrase = current_passphrase.map(Zeroizing::new);
    let new_passphrase = Zeroizing::new(new_passphrase);
    if new_passphrase.is_empty() {
        return Err("New passphrase must not be empty.".to_owned());
    }

    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    match current_passphrase.as_ref().map(|s| s.as_str()) {
        Some("") => return Err("Current passphrase must not be empty.".to_owned()),
        Some(curr) => {
            service
                .rotate_passphrase_verified(curr, &mk, &new_passphrase)
                .await
                .map_err(|err| sanitize_error(&err))?;
        }
        None => {
            service
                .rotate_passphrase(&mk, &new_passphrase)
                .await
                .map_err(|err| sanitize_error(&err))?;
        }
    }
    Ok(())
}

struct ThumbBackfillGuard<'a>(&'a AppState);

impl Drop for ThumbBackfillGuard<'_> {
    fn drop(&mut self) {
        self.0.finish_thumb_backfill();
    }
}

#[tauri::command]
pub async fn generate_missing_thumbnails(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ThumbnailBackfillProgressDto, String> {
    if !state.try_begin_thumb_backfill() {
        return Err("Thumbnail backfill is already running.".to_owned());
    }
    let _guard = ThumbBackfillGuard(&state);

    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let cancel = state.thumb_backfill_cancel();
    let app_handle = app.clone();
    let progress = service
        .generate_missing_thumbnails(&mk, cancel, move |p| {
            let _ = app_handle.emit(
                "ciphersilo://thumb-backfill-progress",
                ThumbnailBackfillProgressDto::from(p.clone()),
            );
        })
        .await
        .map_err(|err| sanitize_error(&err))?;

    if progress.generated > 0 {
        let _ = app.emit("ciphersilo://sync-updated", ());
    }

    Ok(ThumbnailBackfillProgressDto::from(progress))
}

#[tauri::command]
pub fn cancel_thumbnail_backfill(state: State<'_, AppState>) -> Result<(), String> {
    state.cancel_thumb_backfill();
    Ok(())
}

#[tauri::command]
pub fn get_thumbnail_cache_stats(state: State<'_, AppState>) -> Result<ThumbCacheStatsDto, String> {
    Ok(ThumbCacheStatsDto::from(state.thumb_cache.stats()))
}

#[tauri::command]
pub fn clear_thumbnail_cache(state: State<'_, AppState>) -> Result<ThumbCacheClearDto, String> {
    state
        .thumb_cache
        .clear()
        .map(ThumbCacheClearDto::from)
        .map_err(|err| sanitize_error(&err))
}

#[tauri::command]
pub async fn get_redacted_usage_report(state: State<'_, AppState>) -> Result<String, String> {
    let service = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
            .0
    };

    let usage = service
        .usage_summary(UsageTimeframe::AllTime)
        .map_err(|err| sanitize_error(&err))?;
    let info = app_info();
    let generated_at = Utc::now().to_rfc3339();
    Ok(format_redacted_usage_report(&info, &usage, &generated_at))
}

#[tauri::command]
pub async fn save_redacted_usage_report(
    state: State<'_, AppState>,
    path: String,
) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Report destination path must not be empty.".to_owned());
    }

    let report = get_redacted_usage_report(state).await?;
    std::fs::write(trimmed, report.as_bytes())
        .map_err(|err| format!("Failed to save redacted usage report: {err}"))?;
    Ok(())
}

#[tauri::command]
pub fn open_external_url(app: tauri::AppHandle, url: String) -> Result<(), String> {
    let allowed = matches!(
        url.as_str(),
        "https://github.com/caleb-ms/ciphersilo-desktop"
            | "https://github.com/caleb-ms/ciphersilo-desktop/issues"
            | "https://ciphersilo.calebms.com"
            | "https://ciphersilo.calebms.com/privacy"
    );
    if !allowed {
        return Err("URL is not in the permitted external link allowlist.".to_owned());
    }
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|err| format!("Failed to open external link: {err}"))
}

#[tauri::command]
pub async fn rebuild_local_index(state: State<'_, AppState>) -> Result<SyncCycleResultDto, String> {
    let (service, mk, _store, _cfg) = {
        let session = state.session.lock().await;
        session
            .unlocked_context(state.secret_store.clone(), state.thumb_cache.clone())
            .map_err(|err| sanitize_error(&err))?
    };

    let pull = service
        .journal_engine()
        .rebuild_local_index_from_bucket(&mk)
        .await
        .map_err(|err| sanitize_error(&err))?;
    let now = Utc::now().timestamp_millis();
    let mut session = state.session.lock().await;
    session.last_sync_epoch_ms = Some(now);
    Ok(SyncCycleResultDto {
        applied_snapshot_id: pull.applied_snapshot_id,
        applied_journal_count: pull.applied_journal_count,
        applied_op_count: pull.applied_op_count,
        flushed_seq: None,
        created_snapshot_id: None,
        synced_at_epoch_ms: now,
    })
}
