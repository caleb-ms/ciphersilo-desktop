//! Managed Tauri application state holding non-secret config, SQLite store,
//! S3 storage provider, zeroized `MasterKey`, and active `FolderWatcher`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use ciphersilo_core::crypto::MasterKey;
use ciphersilo_core::db::{AppPaths, SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::keyring::{credentials_secret_key, OsKeyringStore, SecretStore};
use ciphersilo_core::models::{BackupSourceType, StorageCredentials};
use ciphersilo_core::storage::S3StorageProvider;
use ciphersilo_core::sync::FolderWatcher;
use ciphersilo_core::vault::{
    wipe_preview_cache, DesktopConfig, ThumbnailDiskCache, VaultService,
    DEFAULT_THUMB_CACHE_MAX_BYTES,
};
use tauri::menu::MenuItem;
use tokio::sync::{Mutex, Notify};

use crate::media_server::MediaPreviewServer;

/// Returns the keyring key used to store S3 credentials for `config`, matching `ciphersilo-cli`.
pub fn credentials_key(config: &DesktopConfig) -> String {
    credentials_secret_key(&format!("{}:{}", config.endpoint_url, config.bucket_name))
}

/// Returns the canonical `config.json` path inside `paths.config_dir`.
pub fn config_path(paths: &AppPaths) -> PathBuf {
    paths.config_dir.join("config.json")
}

/// Returns the ephemeral staging directory for streaming encryption/decryption.
pub fn staging_dir(paths: &AppPaths) -> PathBuf {
    paths.cache_dir.join("staging")
}

/// Builds an [`S3StorageProvider`] wired directly to `store.append_usage_event`.
pub fn build_storage_provider(
    config: &DesktopConfig,
    credentials: StorageCredentials,
    store: Arc<SqliteVaultStore>,
) -> Result<Arc<S3StorageProvider>, CoreError> {
    let bucket_config = config.to_bucket_config(credentials);
    let usage_store = store;
    let provider = S3StorageProvider::new(bucket_config)?
        .with_usage_sink(Arc::new(move |event| {
            let _ = usage_store.append_usage_event(&event);
        }))
        .with_source_tag("desktop");
    Ok(Arc::new(provider))
}

/// Mutable runtime session guarded by an async [`Mutex`].
#[derive(Default)]
pub struct SessionState {
    pub config: Option<DesktopConfig>,
    pub store: Option<Arc<SqliteVaultStore>>,
    pub storage: Option<Arc<S3StorageProvider>>,
    pub master_key: Option<MasterKey>,
    pub sync_paused: bool,
    pub last_sync_epoch_ms: Option<i64>,
    pub watcher: Option<FolderWatcher>,
}

impl SessionState {
    /// Drops the in-memory `MasterKey` (zeroized on drop) and stops any active folder watcher.
    pub fn clear_sensitive(&mut self) {
        self.master_key = None;
        self.watcher = None;
    }

    /// Builds a [`VaultService`] from the currently configured session handles.
    pub fn build_vault_service(
        &self,
        secret_store: Arc<dyn SecretStore>,
        thumb_cache: Arc<ThumbnailDiskCache>,
    ) -> Result<VaultService, CoreError> {
        let config = self.config.as_ref().ok_or_else(|| {
            CoreError::InvalidConfig("no bucket is currently configured".to_owned())
        })?;
        let store = self
            .store
            .clone()
            .ok_or_else(|| CoreError::Database("local vault database is not open".to_owned()))?;
        let storage = self.storage.clone().ok_or_else(|| {
            CoreError::InvalidConfig("storage client is not initialized".to_owned())
        })?;

        Ok(VaultService::new(
            storage,
            store,
            secret_store,
            config.device_id.clone(),
            env!("CARGO_PKG_VERSION"),
        )
        .with_thumb_cache(thumb_cache))
    }

    /// Clones unlocked handles so async commands can release the session mutex before I/O.
    pub fn unlocked_context(
        &self,
        secret_store: Arc<dyn SecretStore>,
        thumb_cache: Arc<ThumbnailDiskCache>,
    ) -> Result<
        (
            VaultService,
            MasterKey,
            Arc<SqliteVaultStore>,
            DesktopConfig,
        ),
        CoreError,
    > {
        let master_key = self
            .master_key
            .clone()
            .ok_or(CoreError::AuthenticationFailed)?;
        let service = self.build_vault_service(secret_store, thumb_cache)?;
        let store = self
            .store
            .clone()
            .ok_or_else(|| CoreError::Database("local vault database is not open".to_owned()))?;
        let config = self.config.clone().ok_or_else(|| {
            CoreError::InvalidConfig("no bucket is currently configured".to_owned())
        })?;
        Ok((service, master_key, store, config))
    }

    /// Rebuilds the filesystem watcher for all enabled `FsPath` backup rules that exist on disk,
    /// excluding CipherSilo app/data/cache/download directories, and bridges events to `watcher_notify`.
    pub fn restart_watcher(&mut self, paths: &AppPaths, watcher_notify: Arc<Notify>) {
        self.watcher = None;
        if self.master_key.is_none() || self.sync_paused {
            return;
        }
        let Some(store) = self.store.as_ref() else {
            return;
        };
        let Ok(rules) = store.get_backup_rules() else {
            return;
        };
        let dirs: Vec<PathBuf> = rules
            .into_iter()
            .filter(|r| r.enabled && r.source_type == BackupSourceType::FsPath)
            .map(|r| PathBuf::from(r.source_identifier))
            .filter(|p| p.is_dir())
            .collect();
        if dirs.is_empty() {
            return;
        }

        let mut excluded_roots = Vec::new();
        let mut push_root = |root: PathBuf| {
            if !excluded_roots.contains(&root) {
                if let Ok(canon) = std::fs::canonicalize(&root) {
                    if !excluded_roots.contains(&canon) {
                        excluded_roots.push(canon);
                    }
                }
                if !excluded_roots.contains(&root) {
                    excluded_roots.push(root);
                }
            }
        };
        push_root(paths.data_dir.clone());
        push_root(paths.config_dir.clone());
        push_root(paths.cache_dir.clone());
        if let Some(cfg) = self.config.as_ref() {
            push_root(cfg.download_dir.clone());
        }

        if let Ok((watcher, mut rx)) = FolderWatcher::watch_filtered(&dirs, excluded_roots) {
            self.watcher = Some(watcher);
            tauri::async_runtime::spawn(async move {
                while rx.recv().await.is_some() {
                    watcher_notify.notify_one();
                }
            });
        }
    }
}

/// Top-level Tauri managed application state.
pub struct AppState {
    pub paths: AppPaths,
    pub secret_store: Arc<dyn SecretStore>,
    pub session: Mutex<SessionState>,
    quitting: AtomicBool,
    minimize_to_tray: AtomicBool,
    notifications_enabled: AtomicBool,
    sync_interval_hours: AtomicU32,
    sync_paused: AtomicBool,
    pub sync_lock: Arc<Mutex<()>>,
    pub thumb_in_flight: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    pub thumb_cache: Arc<ThumbnailDiskCache>,
    pub watcher_notify: Arc<Notify>,
    pub schedule_notify: Arc<Notify>,
    thumb_backfill_running: AtomicBool,
    thumb_backfill_cancel: Arc<AtomicBool>,
    pub media_server: Arc<MediaPreviewServer>,
    media_listener: std::sync::Mutex<Option<std::net::TcpListener>>,
    pub preview_cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    pause_menu_item: std::sync::Mutex<Option<MenuItem<tauri::Wry>>>,
}

impl AppState {
    /// Initializes XDG paths, opens existing `config.json` and SQLite index if present,
    /// wipes any stale preview cache, binds the loopback media preview server,
    /// and prepares the OS keyring store without requiring an active unlock.
    pub fn initialize() -> Result<Self, CoreError> {
        let paths = AppPaths::discover()?;
        let _ = std::fs::create_dir_all(&paths.data_dir);
        let _ = std::fs::create_dir_all(&paths.config_dir);
        let _ = std::fs::create_dir_all(&paths.cache_dir);
        let _ = wipe_preview_cache(&paths.media_preview_cache_dir());

        let (media_server, media_listener) = MediaPreviewServer::bind()?;

        let thumb_cache = Arc::new(ThumbnailDiskCache::new(
            paths.thumb_cache_dir(),
            DEFAULT_THUMB_CACHE_MAX_BYTES,
        ));

        let secret_store: Arc<dyn SecretStore> = Arc::new(OsKeyringStore::new());
        let cfg_path = config_path(&paths);

        let mut session = SessionState::default();
        let mut minimize_to_tray = true;
        let mut notifications_enabled = true;
        let mut sync_interval_hours = 6u32;
        if cfg_path.exists() {
            if let Ok(config) = DesktopConfig::load(&cfg_path) {
                minimize_to_tray = config.minimize_to_tray;
                notifications_enabled = config.notifications_enabled;
                sync_interval_hours = config.sync_interval_hours;
                if let Ok(store) = SqliteVaultStore::open(&paths.vault_db_path()) {
                    let store = Arc::new(store);
                    let cred_key = credentials_key(&config);
                    if let Ok(Some(creds)) = ciphersilo_core::keyring::load_storage_credentials(
                        secret_store.as_ref(),
                        &cred_key,
                    ) {
                        if let Ok(storage) = build_storage_provider(&config, creds, store.clone()) {
                            session.storage = Some(storage);
                        }
                    }
                    session.store = Some(store);
                    session.config = Some(config);
                }
            }
        }

        Ok(Self {
            paths,
            secret_store,
            session: Mutex::new(session),
            quitting: AtomicBool::new(false),
            minimize_to_tray: AtomicBool::new(minimize_to_tray),
            notifications_enabled: AtomicBool::new(notifications_enabled),
            sync_interval_hours: AtomicU32::new(sync_interval_hours),
            sync_paused: AtomicBool::new(false),
            sync_lock: Arc::new(Mutex::new(())),
            thumb_in_flight: Arc::new(Mutex::new(HashMap::new())),
            thumb_cache,
            watcher_notify: Arc::new(Notify::new()),
            schedule_notify: Arc::new(Notify::new()),
            thumb_backfill_running: AtomicBool::new(false),
            thumb_backfill_cancel: Arc::new(AtomicBool::new(false)),
            media_server,
            media_listener: std::sync::Mutex::new(Some(media_listener)),
            preview_cancels: Mutex::new(HashMap::new()),
            pause_menu_item: std::sync::Mutex::new(None),
        })
    }

    /// Takes the bound loopback media preview listener once during Tauri setup.
    pub fn take_media_listener(&self) -> Option<std::net::TcpListener> {
        self.media_listener
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    pub fn is_sync_paused(&self) -> bool {
        self.sync_paused.load(Ordering::Relaxed)
    }

    pub fn set_sync_paused_flag(&self, paused: bool) {
        self.sync_paused.store(paused, Ordering::Relaxed);
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::Relaxed)
    }

    pub fn set_quitting(&self, value: bool) {
        self.quitting.store(value, Ordering::Relaxed);
    }

    pub fn should_minimize_to_tray(&self) -> bool {
        self.minimize_to_tray.load(Ordering::Relaxed)
    }

    pub fn set_minimize_to_tray(&self, value: bool) {
        self.minimize_to_tray.store(value, Ordering::Relaxed);
    }

    pub fn notifications_enabled(&self) -> bool {
        self.notifications_enabled.load(Ordering::Relaxed)
    }

    pub fn set_notifications_enabled(&self, value: bool) {
        self.notifications_enabled.store(value, Ordering::Relaxed);
    }

    pub fn sync_interval_hours(&self) -> u32 {
        self.sync_interval_hours.load(Ordering::Relaxed)
    }

    pub fn set_sync_interval_hours(&self, hours: u32) {
        self.sync_interval_hours.store(hours, Ordering::Relaxed);
        self.schedule_notify.notify_one();
    }

    pub fn thumb_backfill_cancel(&self) -> Arc<AtomicBool> {
        self.thumb_backfill_cancel.clone()
    }

    pub fn try_begin_thumb_backfill(&self) -> bool {
        if self
            .thumb_backfill_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            self.thumb_backfill_cancel.store(false, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    pub fn finish_thumb_backfill(&self) {
        self.thumb_backfill_cancel.store(false, Ordering::SeqCst);
        self.thumb_backfill_running.store(false, Ordering::SeqCst);
    }

    pub fn cancel_thumb_backfill(&self) {
        self.thumb_backfill_cancel.store(true, Ordering::SeqCst);
    }

    pub fn set_pause_menu_item(&self, item: MenuItem<tauri::Wry>) {
        if let Ok(mut guard) = self.pause_menu_item.lock() {
            *guard = Some(item);
        }
    }

    pub fn set_tray_pause_label(&self, paused: bool) {
        if let Ok(guard) = self.pause_menu_item.lock() {
            if let Some(item) = guard.as_ref() {
                let label = if paused { "Resume Sync" } else { "Pause Sync" };
                let _ = item.set_text(label);
            }
        }
    }

    /// Best-effort lock and preview-cache wipe invoked when the main window is destroyed or app quits.
    pub fn emergency_lock_and_wipe(&self) {
        if let Ok(mut session) = self.session.try_lock() {
            session.clear_sensitive();
        }
        self.media_server
            .clear_all(&self.paths.media_preview_cache_dir());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphersilo_core::keyring::InMemorySecretStore;
    use ciphersilo_core::models::{AddressingStyle, ProviderPreset};

    fn test_app_state() -> AppState {
        let base = std::env::temp_dir().join(format!("cs-state-test-{}", uuid::Uuid::new_v4()));
        let paths = AppPaths {
            data_dir: base.join("data"),
            config_dir: base.join("config"),
            cache_dir: base.join("cache"),
        };
        let thumb_cache = Arc::new(ThumbnailDiskCache::new(
            paths.thumb_cache_dir(),
            DEFAULT_THUMB_CACHE_MAX_BYTES,
        ));
        let (media_server, media_listener) = MediaPreviewServer::bind().unwrap();
        AppState {
            paths,
            secret_store: Arc::new(InMemorySecretStore::new()),
            session: Mutex::new(SessionState::default()),
            quitting: AtomicBool::new(false),
            minimize_to_tray: AtomicBool::new(true),
            notifications_enabled: AtomicBool::new(true),
            sync_interval_hours: AtomicU32::new(6),
            sync_paused: AtomicBool::new(false),
            sync_lock: Arc::new(Mutex::new(())),
            thumb_in_flight: Arc::new(Mutex::new(HashMap::new())),
            thumb_cache,
            watcher_notify: Arc::new(Notify::new()),
            schedule_notify: Arc::new(Notify::new()),
            thumb_backfill_running: AtomicBool::new(false),
            thumb_backfill_cancel: Arc::new(AtomicBool::new(false)),
            media_server,
            media_listener: std::sync::Mutex::new(Some(media_listener)),
            preview_cancels: Mutex::new(HashMap::new()),
            pause_menu_item: std::sync::Mutex::new(None),
        }
    }

    #[test]
    fn default_sync_interval_paused_flag_and_single_flight_lock() {
        let state = test_app_state();
        assert_eq!(state.sync_interval_hours(), 6);

        let raw_cfg = serde_json::json!({
            "preset": ProviderPreset::CloudflareR2,
            "endpoint_url": "https://acct.r2.cloudflarestorage.com",
            "bucket_name": "bucket",
            "region": "auto",
            "addressing_style": AddressingStyle::PathStyle,
            "device_id": "dev-1",
            "friendly_name": "Desktop",
            "vault_id": null
        });
        let parsed: DesktopConfig = serde_json::from_value(raw_cfg).unwrap();
        assert_eq!(parsed.sync_interval_hours, 6);

        assert!(!state.is_sync_paused());
        state.set_sync_paused_flag(true);
        assert!(state.is_sync_paused());
        state.set_sync_paused_flag(false);
        assert!(!state.is_sync_paused());

        let guard = state.sync_lock.try_lock().expect("first lock succeeds");
        assert!(
            state.sync_lock.try_lock().is_err(),
            "overlapping sync_lock acquisition must be blocked"
        );
        drop(guard);
        assert!(
            state.sync_lock.try_lock().is_ok(),
            "sync_lock should be released after drop"
        );
    }
}
