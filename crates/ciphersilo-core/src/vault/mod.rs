//! Reusable vault orchestration service shared by `ciphersilo-cli` and the Tauri v2 shell.
//!
//! Coordinates cryptography, S3 storage, local SQLite indexing, journal sync, device profiles,
//! and OS secret storage without any Tauri or UI dependencies.

pub mod thumb_cache;

pub use thumb_cache::{
    ThumbCacheClearStats, ThumbCacheStats, ThumbnailDiskCache, DEFAULT_THUMB_CACHE_MAX_BYTES,
};

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use blake3::Hasher;
use bytes::Bytes;
use chrono::Utc;
use directories::UserDirs;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::constants::{
    blob_object_key, thumb_object_key, PLAINTEXT_CHUNK_SIZE_BYTES, VAULT_METADATA_KEY,
};
use crate::crypto::{
    create_vault_envelope, decrypt_blob_stream, decrypt_thumbnail as crypto_decrypt_thumbnail,
    encrypt_blob_stream, encrypt_thumbnail as crypto_encrypt_thumbnail, generate_blob_id,
    generate_webp_thumbnail, is_thumbnail_candidate, parse_vault_summary,
    rotate_passphrase as crypto_rotate_passphrase,
    unlock_with_passphrase as crypto_unlock_with_passphrase,
    unlock_with_recovery_key as crypto_unlock_with_recovery_key, unwrap_file_dek, wrap_file_dek,
    FileDek, MasterKey, VaultEnvelopeSummary,
};
use crate::db::VaultLocalStore;
use crate::error::CoreError;
use crate::keyring::{delete_master_key, master_key_secret_key, store_master_key, SecretStore};
use crate::models::{
    current_desktop_platform, AddressingStyle, BackupSourceType, BucketConfig, DeviceProfile,
    LocalPresenceState, LocalReconciliationSummary, ProviderPreset, StorageCredentials,
    UsageSummary, UsageTimeframe, VaultFile, VaultFolder,
};
use crate::storage::{ResumableMultipartUploader, StorageProvider};
use crate::sync::{
    JournalSyncEngine, LocalReconciliationEngine, PullSummary, SyncCycleResult,
    DEFAULT_COMPACTION_THRESHOLD,
};

/// Canonical folder ID for the vault's immutable root folder, matching Android `VaultBootstrapper.kt`.
pub const MAIN_ROOT_FOLDER_ID: &str = "main-root";

const JSON_CONTENT_TYPE: &str = "application/json";
const DEFAULT_THEME_MODE: &str = "system";

fn default_theme_mode() -> String {
    DEFAULT_THEME_MODE.to_owned()
}

fn default_download_dir() -> PathBuf {
    DesktopConfig::default_download_dir()
}

fn default_true() -> bool {
    true
}

fn default_sync_interval_hours() -> u32 {
    6
}

/// Non-secret desktop configuration persisted at `<config_dir>/config.json`.
///
/// S3 credentials and cached master keys are NEVER stored in this struct or file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopConfig {
    pub preset: ProviderPreset,
    pub endpoint_url: String,
    pub bucket_name: String,
    pub region: String,
    pub addressing_style: AddressingStyle,
    pub device_id: String,
    pub friendly_name: String,
    pub vault_id: Option<String>,
    #[serde(default = "default_download_dir")]
    pub download_dir: PathBuf,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    #[serde(default = "default_sync_interval_hours")]
    pub sync_interval_hours: u32,
}

impl DesktopConfig {
    /// Returns the default download folder (`~/Downloads/CipherSilo`).
    pub fn default_download_dir() -> PathBuf {
        if let Some(user_dirs) = UserDirs::new() {
            if let Some(downloads) = user_dirs.download_dir() {
                return downloads.join("CipherSilo");
            }
            return user_dirs.home_dir().join("Downloads").join("CipherSilo");
        }
        PathBuf::from("CipherSilo")
    }

    /// Loads `config.json` from `path`.
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        let raw = fs::read_to_string(path).map_err(|err| {
            CoreError::Io(format!(
                "failed to read config file '{}': {err}",
                path.display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|err| {
            CoreError::InvalidConfig(format!(
                "failed to parse config file '{}': {err}",
                path.display()
            ))
        })
    }

    /// Atomically writes `config.json` via a sibling temp file, `sync_all`, and rename.
    pub fn save(&self, path: &Path) -> Result<(), CoreError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|err| {
            CoreError::Io(format!(
                "failed to create config directory '{}': {err}",
                parent.display()
            ))
        })?;

        let payload = serde_json::to_string_pretty(self).map_err(|err| {
            CoreError::InvalidConfig(format!("failed to serialize config: {err}"))
        })?;

        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.json");
        let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));
        let guard = TempFileGuard::new(tmp_path.clone());

        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create temp config '{}': {err}",
                        tmp_path.display()
                    ))
                })?;
            file.write_all(payload.as_bytes()).map_err(|err| {
                CoreError::Io(format!(
                    "failed to write temp config '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            file.write_all(b"\n").map_err(|err| {
                CoreError::Io(format!(
                    "failed to finalize temp config '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                CoreError::Io(format!(
                    "failed to sync temp config '{}': {err}",
                    tmp_path.display()
                ))
            })?;
        }

        fs::rename(&tmp_path, path).map_err(|err| {
            CoreError::Io(format!(
                "failed to atomically replace config '{}': {err}",
                path.display()
            ))
        })?;
        guard.disarm();
        Ok(())
    }

    /// Combines this non-secret config with in-memory credentials into a [`BucketConfig`].
    pub fn to_bucket_config(&self, credentials: StorageCredentials) -> BucketConfig {
        BucketConfig {
            preset: self.preset,
            endpoint_url: self.endpoint_url.clone(),
            bucket_name: self.bucket_name.clone(),
            region: self.region.clone(),
            addressing_style: self.addressing_style,
            credentials,
        }
    }
}

/// Outcome of probing a bucket for reachability and existing `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultProbeOutcome {
    pub bucket_reachable: bool,
    pub existing_vault_detected: bool,
    pub summary: Option<VaultEnvelopeSummary>,
}

/// Outcome of initializing a new vault in an empty bucket.
pub struct VaultInitOutcome {
    pub summary: VaultEnvelopeSummary,
    pub master_key: MasterKey,
    pub recovery_mnemonic_words: Vec<String>,
    pub main_root_folder: VaultFolder,
}

impl fmt::Debug for VaultInitOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultInitOutcome")
            .field("summary", &self.summary)
            .field("master_key", &"<redacted>")
            .field("recovery_mnemonic_words", &"<redacted>")
            .field("main_root_folder", &self.main_root_folder)
            .finish()
    }
}

/// Outcome of unlocking an existing vault via passphrase or 24-word recovery mnemonic.
pub struct VaultUnlockOutcome {
    pub summary: VaultEnvelopeSummary,
    pub master_key: MasterKey,
    pub pull_summary: PullSummary,
}

impl fmt::Debug for VaultUnlockOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultUnlockOutcome")
            .field("summary", &self.summary)
            .field("master_key", &"<redacted>")
            .field("pull_summary", &self.pull_summary)
            .finish()
    }
}

/// Outcome of downloading and verifying a vault file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadOutcome {
    pub file_id: String,
    pub display_name: String,
    pub destination: PathBuf,
    pub plain_size_bytes: u64,
    pub blake3_hash_hex: String,
}

/// Prepared local or ephemeral decrypted file ready for preview or external open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPreview {
    pub file_id: String,
    pub display_name: String,
    pub mime_type: String,
    pub path: PathBuf,
    pub plain_size_bytes: u64,
    pub is_ephemeral: bool,
}

/// Decryption progress snapshot emitted while preparing a cloud-only preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreviewProgress {
    pub bytes_decrypted: u64,
    pub total_bytes: u64,
}

/// Summary returned after scanning and syncing enabled filesystem backup rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuleBackupSummary {
    pub scanned_count: usize,
    pub deduplicated_count: usize,
    pub uploaded_count: usize,
    pub failed_count: usize,
}

/// Progress snapshot emitted during encrypted cloud thumbnail backfill.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThumbnailBackfillProgress {
    pub total: usize,
    pub processed: usize,
    pub generated: usize,
    pub skipped: usize,
    pub failed: usize,
    pub cancelled: bool,
}

/// Safely removes all contents of `cache_dir` without failing if the directory does not exist.
pub fn wipe_preview_cache(cache_dir: &Path) -> Result<(), CoreError> {
    if !cache_dir.exists() {
        return Ok(());
    }
    let entries = match fs::read_dir(cache_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed to read preview cache directory '{}': {err}",
                cache_dir.display()
            )));
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to iterate preview cache directory '{}': {err}",
                    cache_dir.display()
                )));
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to inspect preview cache entry '{}': {err}",
                    path.display()
                )));
            }
        };
        let result = if file_type.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        match result {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to remove preview cache entry '{}': {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Pure-Rust vault orchestration service shared across CLI and desktop UI.
pub struct VaultService {
    storage: Arc<dyn StorageProvider>,
    local_store: Arc<dyn VaultLocalStore>,
    secret_store: Arc<dyn SecretStore>,
    local_device_id: String,
    app_version: String,
    compaction_threshold: usize,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    thumb_cache: Option<Arc<ThumbnailDiskCache>>,
}

impl VaultService {
    pub fn new(
        storage: Arc<dyn StorageProvider>,
        local_store: Arc<dyn VaultLocalStore>,
        secret_store: Arc<dyn SecretStore>,
        local_device_id: impl Into<String>,
        app_version: impl Into<String>,
    ) -> Self {
        Self {
            storage,
            local_store,
            secret_store,
            local_device_id: local_device_id.into(),
            app_version: app_version.into(),
            compaction_threshold: DEFAULT_COMPACTION_THRESHOLD,
            clock: Arc::new(|| Utc::now().timestamp_millis()),
            thumb_cache: None,
        }
    }

    pub fn with_compaction_threshold(mut self, threshold: usize) -> Self {
        self.compaction_threshold = threshold;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_thumb_cache(mut self, cache: Arc<ThumbnailDiskCache>) -> Self {
        self.thumb_cache = Some(cache);
        self
    }

    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    pub fn journal_engine(&self) -> JournalSyncEngine {
        JournalSyncEngine::new(
            self.storage.clone(),
            self.local_store.clone(),
            self.local_device_id.clone(),
        )
        .with_compaction_threshold(self.compaction_threshold)
        .with_clock(self.clock.clone())
    }

    /// Probes the bucket and, if `vault.json` exists, downloads and parses its non-secret summary.
    pub async fn probe_bucket(&self) -> Result<VaultProbeOutcome, CoreError> {
        let probe = self.storage.probe_bucket().await?;
        if !probe.existing_vault_detected {
            return Ok(VaultProbeOutcome {
                bucket_reachable: probe.bucket_reachable,
                existing_vault_detected: false,
                summary: None,
            });
        }

        let vault_json = self.fetch_vault_json().await?;
        let summary = parse_vault_summary(&vault_json)?;
        Ok(VaultProbeOutcome {
            bucket_reachable: true,
            existing_vault_detected: true,
            summary: Some(summary),
        })
    }

    /// Initializes a brand-new vault on an empty bucket.
    ///
    /// Hard safety guard: returns [`CoreError::VaultAlreadyExists`] if `vault.json` is already
    /// present, never overwriting an existing vault.
    pub async fn init_new_vault(
        &self,
        passphrase: &str,
        device_friendly_name: &str,
        cache_master_key: bool,
    ) -> Result<VaultInitOutcome, CoreError> {
        if self
            .storage
            .head_object(VAULT_METADATA_KEY)
            .await?
            .is_some()
        {
            return Err(CoreError::VaultAlreadyExists);
        }

        let now = (self.clock)();
        let vault_id = Uuid::new_v4().to_string();
        let init = create_vault_envelope(&vault_id, passphrase, now)?;

        self.storage
            .put_object(
                VAULT_METADATA_KEY,
                JSON_CONTENT_TYPE,
                Bytes::from(init.vault_json_utf8.into_bytes()),
            )
            .await?;

        let main_root_folder = VaultFolder {
            folder_id: MAIN_ROOT_FOLDER_ID.to_owned(),
            parent_id: None,
            name: "Main".to_owned(),
            is_main_root: true,
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
            is_deleted: false,
            modified_by_device_id: self.local_device_id.clone(),
        };

        let engine = self.journal_engine();
        engine.record_local_folder_mutation(main_root_folder.clone())?;
        engine.flush_pending_journal(&init.master_key).await?;

        let profile = self.build_local_device_profile(device_friendly_name, now)?;
        engine
            .publish_device_profile(&init.master_key, profile)
            .await?;

        if cache_master_key {
            store_master_key(
                self.secret_store.as_ref(),
                &master_key_secret_key(&init.summary.vault_id),
                &init.master_key,
            )?;
        }

        Ok(VaultInitOutcome {
            summary: init.summary,
            master_key: init.master_key,
            recovery_mnemonic_words: init.recovery_mnemonic_words,
            main_root_folder,
        })
    }

    /// Unlocks an existing vault using its passphrase.
    pub async fn unlock_with_passphrase(
        &self,
        passphrase: &str,
        device_friendly_name: &str,
        rebuild_index: bool,
        cache_master_key: bool,
    ) -> Result<VaultUnlockOutcome, CoreError> {
        let vault_json = self.fetch_vault_json().await?;
        let summary = parse_vault_summary(&vault_json)?;
        let master_key = crypto_unlock_with_passphrase(&vault_json, passphrase)?;
        self.finish_unlock(
            summary,
            master_key,
            device_friendly_name,
            rebuild_index,
            cache_master_key,
        )
        .await
    }

    /// Unlocks an existing vault using its 24-word BIP39 recovery mnemonic.
    pub async fn unlock_with_recovery_key(
        &self,
        mnemonic_words: &[String],
        device_friendly_name: &str,
        rebuild_index: bool,
        cache_master_key: bool,
    ) -> Result<VaultUnlockOutcome, CoreError> {
        let vault_json = self.fetch_vault_json().await?;
        let summary = parse_vault_summary(&vault_json)?;
        let master_key = crypto_unlock_with_recovery_key(&vault_json, mnemonic_words)?;
        self.finish_unlock(
            summary,
            master_key,
            device_friendly_name,
            rebuild_index,
            cache_master_key,
        )
        .await
    }

    async fn finish_unlock(
        &self,
        summary: VaultEnvelopeSummary,
        master_key: MasterKey,
        device_friendly_name: &str,
        rebuild_index: bool,
        cache_master_key: bool,
    ) -> Result<VaultUnlockOutcome, CoreError> {
        let engine = self.journal_engine();
        let pull_summary = if rebuild_index {
            engine.rebuild_local_index_from_bucket(&master_key).await?
        } else {
            engine.pull_remote_changes(&master_key).await?
        };

        // Ensure a main root folder exists even on sparse/freshly created vaults.
        if self.local_store.get_main_root_folder()?.is_none() {
            let now = (self.clock)();
            let main_root = VaultFolder {
                folder_id: MAIN_ROOT_FOLDER_ID.to_owned(),
                parent_id: None,
                name: "Main".to_owned(),
                is_main_root: true,
                created_at_epoch_ms: now,
                updated_at_epoch_ms: now,
                is_deleted: false,
                modified_by_device_id: self.local_device_id.clone(),
            };
            engine.record_local_folder_mutation(main_root)?;
            engine.flush_pending_journal(&master_key).await?;
        }

        // Pull remote device profiles BEFORE publishing ours so existing
        // `first_connected_at_epoch_ms` is preserved across rebuilds or restarts.
        let _ = engine.pull_device_profiles(&master_key).await?;
        let now = (self.clock)();
        let profile = self.build_local_device_profile(device_friendly_name, now)?;
        engine.publish_device_profile(&master_key, profile).await?;

        if cache_master_key {
            store_master_key(
                self.secret_store.as_ref(),
                &master_key_secret_key(&summary.vault_id),
                &master_key,
            )?;
        }

        Ok(VaultUnlockOutcome {
            summary,
            master_key,
            pull_summary,
        })
    }

    /// Deletes any cached `MasterKey` for `vault_id` from the secret store.
    pub fn lock(&self, vault_id: &str) -> Result<(), CoreError> {
        delete_master_key(self.secret_store.as_ref(), &master_key_secret_key(vault_id))
    }

    /// Rotates the vault passphrase in `vault.json` while preserving `vaultId`,
    /// `createdAtEpochMs`, `recoveryWrap`, `devices/`, and all encrypted blobs.
    pub async fn rotate_passphrase(
        &self,
        master_key: &MasterKey,
        new_passphrase: &str,
    ) -> Result<VaultEnvelopeSummary, CoreError> {
        let existing_json = self.fetch_vault_json().await?;
        let updated_json = crypto_rotate_passphrase(&existing_json, master_key, new_passphrase)?;
        let summary = parse_vault_summary(&updated_json)?;
        self.storage
            .put_object(
                VAULT_METADATA_KEY,
                JSON_CONTENT_TYPE,
                Bytes::from(updated_json.into_bytes()),
            )
            .await?;
        Ok(summary)
    }

    /// Verifies `current_passphrase` unlocks the same `MasterKey` as `master_key` before
    /// rotating `vault.json` to `new_passphrase`.
    pub async fn rotate_passphrase_verified(
        &self,
        current_passphrase: &str,
        master_key: &MasterKey,
        new_passphrase: &str,
    ) -> Result<VaultEnvelopeSummary, CoreError> {
        let existing_json = self.fetch_vault_json().await?;
        let unlocked_mk = crypto_unlock_with_passphrase(&existing_json, current_passphrase)?;
        if unlocked_mk.as_bytes() != master_key.as_bytes() {
            return Err(CoreError::WrongPassphraseOrKey);
        }
        let updated_json = crypto_rotate_passphrase(&existing_json, master_key, new_passphrase)?;
        let summary = parse_vault_summary(&updated_json)?;
        self.storage
            .put_object(
                VAULT_METADATA_KEY,
                JSON_CONTENT_TYPE,
                Bytes::from(updated_json.into_bytes()),
            )
            .await?;
        Ok(summary)
    }

    /// Runs a full pull -> flush -> optional snapshot compaction cycle without polling device profiles.
    pub async fn sync_now(&self, master_key: &MasterKey) -> Result<SyncCycleResult, CoreError> {
        self.journal_engine().sync_cycle(master_key).await
    }

    pub fn list_folders(&self, parent_id: Option<&str>) -> Result<Vec<VaultFolder>, CoreError> {
        self.local_store.get_active_folders(parent_id)
    }

    pub fn list_all_folders(&self) -> Result<Vec<VaultFolder>, CoreError> {
        self.local_store.get_all_active_folders()
    }

    pub fn list_files(&self, folder_id: Option<&str>) -> Result<Vec<VaultFile>, CoreError> {
        let mut files = match folder_id {
            Some(fid) => self.local_store.get_active_files(fid)?,
            None => self.local_store.get_all_active_files()?,
        };
        self.verify_local_presence(&mut files)?;
        Ok(files)
    }

    /// Searches active non-root folders and active files across the entire local SQLite index.
    ///
    /// Returns empty vectors when `query` is blank after trimming.
    pub fn search_vault(
        &self,
        query: &str,
    ) -> Result<(Vec<VaultFolder>, Vec<VaultFile>), CoreError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let folders = self.local_store.search_active_folders(trimmed)?;
        let mut files = self.local_store.search_active_files(trimmed)?;
        self.verify_local_presence(&mut files)?;
        Ok((folders, files))
    }

    /// Checks whether files marked `LocalAndBackedUp` still exist on disk with matching sizes.
    ///
    /// Missing or size-mismatched files are downgraded in-memory and in SQLite to `CloudOnly`
    /// without emitting any journal mutation.
    pub fn verify_local_presence(&self, files: &mut [VaultFile]) -> Result<(), CoreError> {
        let now = (self.clock)();
        for file in files {
            if file.local_presence_state != LocalPresenceState::LocalAndBackedUp {
                continue;
            }
            let exists_with_size = file
                .local_uri
                .as_deref()
                .and_then(|p| fs::metadata(p).ok())
                .is_some_and(|m| {
                    m.is_file() && i64::try_from(m.len()).ok() == Some(file.plain_size_bytes)
                });
            if !exists_with_size {
                file.local_uri = None;
                file.local_presence_state = LocalPresenceState::CloudOnly;
                file.local_last_checked_at_epoch_ms = Some(now);
                self.local_store.update_file_local_presence(
                    &file.file_id,
                    None,
                    LocalPresenceState::CloudOnly,
                    now,
                )?;
            }
        }
        Ok(())
    }

    /// Creates a new vault folder (defaulting parent to [`MAIN_ROOT_FOLDER_ID`]) and flushes the journal.
    pub async fn create_folder(
        &self,
        master_key: &MasterKey,
        parent_id: Option<&str>,
        name: &str,
    ) -> Result<VaultFolder, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidConfig(
                "folder name must not be empty".to_owned(),
            ));
        }

        let now = (self.clock)();
        let folder = VaultFolder {
            folder_id: Uuid::new_v4().to_string(),
            parent_id: Some(parent_id.unwrap_or(MAIN_ROOT_FOLDER_ID).to_owned()),
            name: trimmed.to_owned(),
            is_main_root: false,
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
            is_deleted: false,
            modified_by_device_id: self.local_device_id.clone(),
        };

        let engine = self.journal_engine();
        engine.record_local_folder_mutation(folder.clone())?;
        engine.flush_pending_journal(master_key).await?;
        Ok(folder)
    }

    /// Renames an active vault folder and flushes the journal.
    pub async fn rename_folder(
        &self,
        master_key: &MasterKey,
        folder_id: &str,
        new_name: &str,
    ) -> Result<VaultFolder, CoreError> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidConfig(
                "folder name must not be empty".to_owned(),
            ));
        }

        let mut folder = self
            .local_store
            .get_folder_by_id(folder_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(folder_id.to_owned()))?;
        if folder.is_deleted {
            return Err(CoreError::ObjectNotFound(folder_id.to_owned()));
        }

        folder.name = trimmed.to_owned();
        folder.updated_at_epoch_ms = (self.clock)();

        let engine = self.journal_engine();
        engine.record_local_folder_mutation(folder)?;
        engine.flush_pending_journal(master_key).await?;

        self.local_store
            .get_folder_by_id(folder_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(folder_id.to_owned()))
    }

    /// Tombstones a non-root vault folder and flushes the journal.
    pub async fn delete_folder(
        &self,
        master_key: &MasterKey,
        folder_id: &str,
    ) -> Result<(), CoreError> {
        if folder_id == MAIN_ROOT_FOLDER_ID {
            return Err(CoreError::InvalidConfig(
                "cannot delete the Main root folder".to_owned(),
            ));
        }

        let mut folder = self
            .local_store
            .get_folder_by_id(folder_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(folder_id.to_owned()))?;
        if folder.is_deleted {
            return Err(CoreError::ObjectNotFound(folder_id.to_owned()));
        }
        if folder.is_main_root {
            return Err(CoreError::InvalidConfig(
                "cannot delete the Main root folder".to_owned(),
            ));
        }

        folder.is_deleted = true;
        folder.updated_at_epoch_ms = (self.clock)();

        let engine = self.journal_engine();
        engine.record_local_folder_mutation(folder)?;
        engine.flush_pending_journal(master_key).await?;
        Ok(())
    }

    /// Streams `local_path` through `CSL1` encryption into `staging_dir`, uploads via single PUT
    /// (`<= 8,388,672` B) or `~8 MiB` multipart parts, wraps the DEK, and flushes the journal.
    pub async fn upload_file(
        &self,
        master_key: &MasterKey,
        local_path: &Path,
        target_folder_id: &str,
        mime_type: Option<&str>,
        staging_dir: &Path,
    ) -> Result<VaultFile, CoreError> {
        let meta = fs::metadata(local_path).map_err(|err| {
            CoreError::Io(format!(
                "failed to stat local file '{}': {err}",
                local_path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(CoreError::InvalidConfig(format!(
                "upload path '{}' is not a regular file",
                local_path.display()
            )));
        }

        let display_name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "upload path '{}' has no filename",
                    local_path.display()
                ))
            })?;
        let resolved_mime = mime_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| guess_mime_type(local_path).to_owned());

        let now = (self.clock)();
        let original_created_at_epoch_ms = meta
            .created()
            .or_else(|_| meta.modified())
            .ok()
            .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(now);

        fs::create_dir_all(staging_dir).map_err(|err| {
            CoreError::Io(format!(
                "failed to create staging directory '{}': {err}",
                staging_dir.display()
            ))
        })?;

        let blob_id = generate_blob_id()?;
        let file_dek = FileDek::generate();
        let file_id = Uuid::new_v4().to_string();

        let staged_path = staging_dir.join(format!("upload-{}.tmp", Uuid::new_v4()));
        let _staged_guard = TempFileGuard::new(staged_path.clone());

        let src_path = local_path.to_path_buf();
        let dst_path = staged_path.clone();
        let blob_id_for_enc = blob_id.clone();
        let dek_for_enc = file_dek.clone();

        let enc_result = tokio::task::spawn_blocking(move || {
            let mut plain_file = File::open(&src_path).map_err(|err| {
                CoreError::Io(format!(
                    "failed to open local file '{}': {err}",
                    src_path.display()
                ))
            })?;
            let mut enc_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst_path)
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create staging file '{}': {err}",
                        dst_path.display()
                    ))
                })?;
            let result = encrypt_blob_stream(
                &blob_id_for_enc,
                &dek_for_enc,
                &mut plain_file,
                &mut enc_file,
            )?;
            enc_file
                .flush()
                .map_err(|err| CoreError::Io(format!("failed to flush staging file: {err}")))?;
            Ok::<_, CoreError>(result)
        })
        .await
        .map_err(|err| CoreError::Internal(format!("encryption task failed: {err}")))??;

        let object_key = blob_object_key(&blob_id)?;
        let mut async_reader = tokio::fs::File::open(&staged_path).await.map_err(|err| {
            CoreError::Io(format!(
                "failed to open staged encrypted file '{}': {err}",
                staged_path.display()
            ))
        })?;

        ResumableMultipartUploader
            .upload_encrypted_blob(
                self.storage.as_ref(),
                &object_key,
                enc_result.encrypted_size_bytes,
                &mut async_reader,
                None,
                None,
            )
            .await?;

        let mut has_thumbnail = false;
        let mut thumb_encrypted_size_bytes = None;
        if is_thumbnail_candidate(local_path, &resolved_mime) {
            let thumb_path = local_path.to_path_buf();
            let thumb_mime = resolved_mime.clone();
            let thumb_gen = tokio::task::spawn_blocking(move || {
                generate_webp_thumbnail(&thumb_path, &thumb_mime)
            })
            .await;
            if let Ok(Ok(webp_bytes)) = thumb_gen {
                if let (Ok(encrypted), Ok(thumb_key)) = (
                    crypto_encrypt_thumbnail(&blob_id, &file_dek, &webp_bytes),
                    thumb_object_key(&blob_id),
                ) {
                    let encrypted_len = i64::try_from(encrypted.len()).ok();
                    let encrypted_bytes = Bytes::from(encrypted);
                    if self
                        .storage
                        .put_object(
                            &thumb_key,
                            "application/octet-stream",
                            encrypted_bytes.clone(),
                        )
                        .await
                        .is_ok()
                    {
                        if let Some(cache) = &self.thumb_cache {
                            let _ = cache.put(&blob_id, &encrypted_bytes);
                        }
                        has_thumbnail = true;
                        thumb_encrypted_size_bytes = encrypted_len;
                    }
                }
            }
        }

        let wrapped_dek = wrap_file_dek(master_key, &file_id, &blob_id, &file_dek)?;
        let plain_size_bytes = i64::try_from(enc_result.plain_size_bytes).map_err(|_| {
            CoreError::IntegrityCheckFailed("file size exceeds i64::MAX".to_owned())
        })?;
        let encrypted_size_bytes =
            i64::try_from(enc_result.encrypted_size_bytes).map_err(|_| {
                CoreError::IntegrityCheckFailed("encrypted file size exceeds i64::MAX".to_owned())
            })?;

        let vault_file = VaultFile {
            file_id,
            folder_id: target_folder_id.to_owned(),
            blob_id,
            encrypted_dek_base64: wrapped_dek,
            display_name,
            mime_type: resolved_mime,
            plain_size_bytes,
            encrypted_size_bytes,
            chunk_size_bytes: PLAINTEXT_CHUNK_SIZE_BYTES,
            content_hash_hex: enc_result.blake3_hash_hex,
            original_created_at_epoch_ms,
            updated_at_epoch_ms: now,
            is_deleted: false,
            local_uri: Some(local_path.to_string_lossy().into_owned()),
            local_presence_state: LocalPresenceState::LocalAndBackedUp,
            local_last_checked_at_epoch_ms: Some(now),
            has_thumbnail,
            thumb_encrypted_size_bytes,
        };

        let engine = self.journal_engine();
        engine.record_local_file_mutation(vault_file.clone())?;
        engine.flush_pending_journal(master_key).await?;

        Ok(vault_file)
    }

    /// Downloads, decrypts, and verifies (`Poly1305` + exact size + `BLAKE3-256`) a vault file.
    ///
    /// Leaves zero staging files on success or failure and never creates `destination` unless
    /// cryptographic authentication and BLAKE3 integrity verification both succeed.
    pub async fn download_file(
        &self,
        master_key: &MasterKey,
        file_id: &str,
        destination: &Path,
        staging_dir: &Path,
    ) -> Result<DownloadOutcome, CoreError> {
        let record = self
            .local_store
            .get_file_record_by_id(file_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(file_id.to_owned()))?;
        if record.file.is_deleted {
            return Err(CoreError::ObjectNotFound(file_id.to_owned()));
        }

        let file = record.file;
        let file_dek = unwrap_file_dek(
            master_key,
            &file.file_id,
            &file.blob_id,
            &file.encrypted_dek_base64,
        )?;
        let expected_plain_size = u64::try_from(file.plain_size_bytes).map_err(|_| {
            CoreError::IntegrityCheckFailed("negative plain_size_bytes in metadata".to_owned())
        })?;

        fs::create_dir_all(staging_dir).map_err(|err| {
            CoreError::Io(format!(
                "failed to create staging directory '{}': {err}",
                staging_dir.display()
            ))
        })?;

        let enc_tmp_path = staging_dir.join(format!("download-enc-{}.tmp", Uuid::new_v4()));
        let plain_tmp_path = staging_dir.join(format!("download-plain-{}.tmp", Uuid::new_v4()));
        let _enc_guard = TempFileGuard::new(enc_tmp_path.clone());
        let plain_guard = TempFileGuard::new(plain_tmp_path.clone());

        let object_key = blob_object_key(&file.blob_id)?;
        let mut stream = self.storage.get_object_stream(&object_key).await?;
        {
            let mut enc_file = tokio::fs::File::create(&enc_tmp_path)
                .await
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create encrypted staging file '{}': {err}",
                        enc_tmp_path.display()
                    ))
                })?;
            while let Some(chunk_result) = stream.next().await {
                let chunk = chunk_result?;
                tokio::io::AsyncWriteExt::write_all(&mut enc_file, &chunk)
                    .await
                    .map_err(|err| {
                        CoreError::Io(format!("failed to write encrypted staging file: {err}"))
                    })?;
            }
            tokio::io::AsyncWriteExt::flush(&mut enc_file)
                .await
                .map_err(|err| {
                    CoreError::Io(format!("failed to flush encrypted staging file: {err}"))
                })?;
        }

        let enc_path_dec = enc_tmp_path.clone();
        let plain_path_dec = plain_tmp_path.clone();
        let blob_id_dec = file.blob_id.clone();

        let (plain_size_bytes, computed_hash_hex) = tokio::task::spawn_blocking(move || {
            let mut enc_file = File::open(&enc_path_dec).map_err(|err| {
                CoreError::Io(format!(
                    "failed to open encrypted staging file '{}': {err}",
                    enc_path_dec.display()
                ))
            })?;
            let plain_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&plain_path_dec)
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create plaintext staging file '{}': {err}",
                        plain_path_dec.display()
                    ))
                })?;
            let mut hashing_writer = HashingWriter::new(plain_file);
            let written =
                decrypt_blob_stream(&blob_id_dec, &file_dek, &mut enc_file, &mut hashing_writer)?;
            let hash_hex = hashing_writer.finish()?;
            Ok::<_, CoreError>((written, hash_hex))
        })
        .await
        .map_err(|err| CoreError::Internal(format!("decryption task failed: {err}")))??;

        if plain_size_bytes != expected_plain_size {
            return Err(CoreError::IntegrityCheckFailed(format!(
                "size mismatch for '{}': expected {expected_plain_size} bytes, got {plain_size_bytes} bytes",
                file.file_id
            )));
        }
        if !computed_hash_hex.eq_ignore_ascii_case(&file.content_hash_hex) {
            return Err(CoreError::IntegrityCheckFailed(format!(
                "BLAKE3-256 mismatch for '{}': expected {}, got {computed_hash_hex}",
                file.file_id, file.content_hash_hex
            )));
        }

        if let Some(parent) = destination.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create destination directory '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
        }

        if fs::rename(&plain_tmp_path, destination).is_err() {
            // Cross-filesystem fallback: copy to sibling temp file, sync, then rename.
            let dest_parent = destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let dest_tmp = dest_parent.join(format!(".ciphersilo-dl-{}.tmp", Uuid::new_v4()));
            let dest_tmp_guard = TempFileGuard::new(dest_tmp.clone());
            fs::copy(&plain_tmp_path, &dest_tmp).map_err(|err| {
                CoreError::Io(format!(
                    "failed to copy verified file to '{}': {err}",
                    dest_tmp.display()
                ))
            })?;
            if let Ok(f) = File::open(&dest_tmp) {
                let _ = f.sync_all();
            }
            fs::rename(&dest_tmp, destination).map_err(|err| {
                CoreError::Io(format!(
                    "failed to move verified file into '{}': {err}",
                    destination.display()
                ))
            })?;
            dest_tmp_guard.disarm();
        } else {
            plain_guard.disarm();
        }

        let now = (self.clock)();
        let dest_str = destination.to_string_lossy().into_owned();
        self.local_store.update_file_local_presence(
            &file.file_id,
            Some(&dest_str),
            LocalPresenceState::LocalAndBackedUp,
            now,
        )?;

        Ok(DownloadOutcome {
            file_id: file.file_id,
            display_name: file.display_name,
            destination: destination.to_path_buf(),
            plain_size_bytes,
            blake3_hash_hex: computed_hash_hex,
        })
    }

    /// Prepares a file for in-app preview or external open.
    ///
    /// Local-first: if the file is `LocalAndBackedUp` and exists with the exact expected size,
    /// returns the existing path with `is_ephemeral = false` and performs zero S3 operations.
    /// Otherwise downloads and decrypts strictly inside `preview_dir`, verifies exact size and
    /// `BLAKE3-256`, never writes to `download_dir`, and never modifies `local_presence_state`.
    pub async fn prepare_file_preview<F>(
        &self,
        master_key: &MasterKey,
        file_id: &str,
        preview_dir: &Path,
        staging_dir: &Path,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<PreparedPreview, CoreError>
    where
        F: FnMut(PreviewProgress) + Send + 'static,
    {
        let record = self
            .local_store
            .get_file_record_by_id(file_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(file_id.to_owned()))?;
        if record.file.is_deleted {
            return Err(CoreError::ObjectNotFound(file_id.to_owned()));
        }

        let file = record.file;
        let expected_plain_size = u64::try_from(file.plain_size_bytes).map_err(|_| {
            CoreError::IntegrityCheckFailed("negative plain_size_bytes in metadata".to_owned())
        })?;

        if file.local_presence_state == LocalPresenceState::LocalAndBackedUp {
            let valid_local = file.local_uri.as_deref().and_then(|uri| {
                let path = PathBuf::from(uri);
                let meta = fs::metadata(&path).ok()?;
                (meta.is_file() && meta.len() == expected_plain_size).then_some(path)
            });
            if let Some(local_path) = valid_local {
                on_progress(PreviewProgress {
                    bytes_decrypted: expected_plain_size,
                    total_bytes: expected_plain_size,
                });
                return Ok(PreparedPreview {
                    file_id: file.file_id,
                    display_name: file.display_name,
                    mime_type: file.mime_type,
                    path: local_path,
                    plain_size_bytes: expected_plain_size,
                    is_ephemeral: false,
                });
            }
            self.local_store.update_file_local_presence(
                &file.file_id,
                None,
                LocalPresenceState::CloudOnly,
                (self.clock)(),
            )?;
        }

        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let file_dek = unwrap_file_dek(
            master_key,
            &file.file_id,
            &file.blob_id,
            &file.encrypted_dek_base64,
        )?;

        ensure_private_dir(preview_dir)?;
        fs::create_dir_all(staging_dir).map_err(|err| {
            CoreError::Io(format!(
                "failed to create staging directory '{}': {err}",
                staging_dir.display()
            ))
        })?;

        let preview_name = match safe_preview_extension(&file.display_name, &file.mime_type) {
            Some(ext) => format!("preview-{}.{ext}", Uuid::new_v4()),
            None => format!("preview-{}", Uuid::new_v4()),
        };
        let preview_path = preview_dir.join(preview_name);
        let enc_tmp_path = staging_dir.join(format!("preview-enc-{}.tmp", Uuid::new_v4()));
        let plain_tmp_path = preview_dir.join(format!("preview-plain-{}.tmp", Uuid::new_v4()));
        let _enc_guard = TempFileGuard::new(enc_tmp_path.clone());
        let plain_guard = TempFileGuard::new(plain_tmp_path.clone());

        let object_key = blob_object_key(&file.blob_id)?;
        let mut stream = self.storage.get_object_stream(&object_key).await?;
        {
            let mut enc_file = tokio::fs::File::create(&enc_tmp_path)
                .await
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create encrypted preview staging file '{}': {err}",
                        enc_tmp_path.display()
                    ))
                })?;
            while let Some(chunk_result) = stream.next().await {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                let chunk = chunk_result?;
                tokio::io::AsyncWriteExt::write_all(&mut enc_file, &chunk)
                    .await
                    .map_err(|err| {
                        CoreError::Io(format!(
                            "failed to write encrypted preview staging file: {err}"
                        ))
                    })?;
            }
            tokio::io::AsyncWriteExt::flush(&mut enc_file)
                .await
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to flush encrypted preview staging file: {err}"
                    ))
                })?;
        }

        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let enc_path_dec = enc_tmp_path.clone();
        let plain_path_dec = plain_tmp_path.clone();
        let blob_id_dec = file.blob_id.clone();
        let cancel_dec = cancel.clone();

        let (plain_size_bytes, computed_hash_hex) = tokio::task::spawn_blocking(move || {
            let mut enc_file = File::open(&enc_path_dec).map_err(|err| {
                CoreError::Io(format!(
                    "failed to open encrypted preview staging file '{}': {err}",
                    enc_path_dec.display()
                ))
            })?;
            let plain_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&plain_path_dec)
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create ephemeral preview file '{}': {err}",
                        plain_path_dec.display()
                    ))
                })?;
            set_private_file_permissions(&plain_path_dec)?;

            let mut writer = ProgressHashingWriter::new(
                plain_file,
                cancel_dec.clone(),
                expected_plain_size,
                on_progress,
            );
            let written =
                match decrypt_blob_stream(&blob_id_dec, &file_dek, &mut enc_file, &mut writer) {
                    Ok(n) => n,
                    Err(_) if cancel_dec.load(Ordering::Relaxed) => {
                        return Err(CoreError::Cancelled);
                    }
                    Err(err) => return Err(err),
                };
            let hash_hex = writer.finish()?;
            Ok::<_, CoreError>((written, hash_hex))
        })
        .await
        .map_err(|err| CoreError::Internal(format!("preview decryption task failed: {err}")))??;

        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        if plain_size_bytes != expected_plain_size {
            return Err(CoreError::IntegrityCheckFailed(format!(
                "size mismatch for '{}': expected {expected_plain_size} bytes, got {plain_size_bytes} bytes",
                file.file_id
            )));
        }
        if !computed_hash_hex.eq_ignore_ascii_case(&file.content_hash_hex) {
            return Err(CoreError::IntegrityCheckFailed(format!(
                "BLAKE3-256 mismatch for '{}': expected {}, got {computed_hash_hex}",
                file.file_id, file.content_hash_hex
            )));
        }

        if fs::rename(&plain_tmp_path, &preview_path).is_err() {
            let dest_parent = preview_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(preview_dir);
            let dest_tmp = dest_parent.join(format!(".ciphersilo-preview-{}.tmp", Uuid::new_v4()));
            let dest_tmp_guard = TempFileGuard::new(dest_tmp.clone());
            fs::copy(&plain_tmp_path, &dest_tmp).map_err(|err| {
                CoreError::Io(format!(
                    "failed to copy verified preview file to '{}': {err}",
                    dest_tmp.display()
                ))
            })?;
            set_private_file_permissions(&dest_tmp)?;
            if let Ok(f) = File::open(&dest_tmp) {
                let _ = f.sync_all();
            }
            fs::rename(&dest_tmp, &preview_path).map_err(|err| {
                CoreError::Io(format!(
                    "failed to move verified preview file into '{}': {err}",
                    preview_path.display()
                ))
            })?;
            dest_tmp_guard.disarm();
        } else {
            plain_guard.disarm();
        }

        set_private_file_permissions(&preview_path)?;

        Ok(PreparedPreview {
            file_id: file.file_id,
            display_name: file.display_name,
            mime_type: file.mime_type,
            path: preview_path,
            plain_size_bytes,
            is_ephemeral: true,
        })
    }

    /// Moves an active vault file into `target_folder_id` and flushes the journal.
    pub async fn move_file(
        &self,
        master_key: &MasterKey,
        file_id: &str,
        target_folder_id: &str,
    ) -> Result<VaultFile, CoreError> {
        let record = self
            .local_store
            .get_file_record_by_id(file_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(file_id.to_owned()))?;
        if record.file.is_deleted {
            return Err(CoreError::ObjectNotFound(file_id.to_owned()));
        }

        let mut file = record.file;
        file.folder_id = target_folder_id.to_owned();
        file.updated_at_epoch_ms = (self.clock)();

        let engine = self.journal_engine();
        engine.record_local_file_mutation(file.clone())?;
        engine.flush_pending_journal(master_key).await?;
        Ok(file)
    }

    /// Tombstones `file_id`, flushes the journal, and garbage-collects the blob and thumbnail
    /// objects if no active file record still references `blob_id`.
    pub async fn delete_file(
        &self,
        master_key: &MasterKey,
        file_id: &str,
    ) -> Result<(), CoreError> {
        let record = self
            .local_store
            .get_file_record_by_id(file_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(file_id.to_owned()))?;
        if record.file.is_deleted {
            return Err(CoreError::ObjectNotFound(file_id.to_owned()));
        }

        let mut file = record.file;
        let blob_id = file.blob_id.clone();
        file.is_deleted = true;
        file.updated_at_epoch_ms = (self.clock)();

        let engine = self.journal_engine();
        engine.record_local_file_mutation(file)?;
        engine.flush_pending_journal(master_key).await?;

        if self.local_store.count_active_references_to_blob(&blob_id)? == 0 {
            let blob_key = blob_object_key(&blob_id)?;
            match self.storage.delete_object(&blob_key).await {
                Ok(()) | Err(CoreError::ObjectNotFound(_)) => {}
                Err(err) => return Err(err),
            }
            let thumb_key = thumb_object_key(&blob_id)?;
            match self.storage.delete_object(&thumb_key).await {
                Ok(()) | Err(CoreError::ObjectNotFound(_)) => {}
                Err(err) => return Err(err),
            }
            if let Some(cache) = &self.thumb_cache {
                cache.remove(&blob_id);
            }
        }

        Ok(())
    }

    /// Runs read-only BLAKE3-256 reconciliation against `scan_roots`.
    pub fn reconcile(
        &self,
        scan_roots: &[PathBuf],
    ) -> Result<LocalReconciliationSummary, CoreError> {
        LocalReconciliationEngine::new(self.local_store.clone())
            .with_clock(self.clock.clone())
            .reconcile(scan_roots)
    }

    /// Returns cached connected device profiles from local SQLite (0 S3 operations).
    pub fn list_cached_devices(&self) -> Result<Vec<DeviceProfile>, CoreError> {
        self.local_store.get_device_profiles()
    }

    /// Pulls and returns all connected device profiles.
    pub async fn list_devices(
        &self,
        master_key: &MasterKey,
    ) -> Result<Vec<DeviceProfile>, CoreError> {
        self.journal_engine().pull_device_profiles(master_key).await
    }

    /// Removes another connected device profile remotely and locally.
    pub async fn remove_device(&self, device_id: &str) -> Result<(), CoreError> {
        self.journal_engine().remove_device_profile(device_id).await
    }

    /// Fetches, unwraps, decrypts (`CST1`), and validates a WebP cloud thumbnail for `file_id`.
    ///
    /// Returns `Ok(None)` if the file has no thumbnail or the remote thumbnail object is missing.
    pub async fn decrypt_thumbnail(
        &self,
        master_key: &MasterKey,
        file_id: &str,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let record = self
            .local_store
            .get_file_record_by_id(file_id)?
            .ok_or_else(|| CoreError::ObjectNotFound(file_id.to_owned()))?;
        if record.file.is_deleted {
            return Err(CoreError::ObjectNotFound(file_id.to_owned()));
        }

        let file = record.file;
        if !file.has_thumbnail {
            return Ok(None);
        }

        let file_dek = unwrap_file_dek(
            master_key,
            &file.file_id,
            &file.blob_id,
            &file.encrypted_dek_base64,
        )?;

        if let Some(cache) = &self.thumb_cache {
            if let Some(cached_encrypted) = cache.get(&file.blob_id) {
                match crypto_decrypt_thumbnail(&file.blob_id, &file_dek, &cached_encrypted) {
                    Ok(plaintext) if is_valid_webp_bytes(&plaintext) => {
                        return Ok(Some(plaintext.to_vec()));
                    }
                    _ => {
                        cache.remove(&file.blob_id);
                    }
                }
            }
        }

        let thumb_key = thumb_object_key(&file.blob_id)?;
        let encrypted = match self.storage.get_object(&thumb_key).await {
            Ok(bytes) => bytes,
            Err(CoreError::ObjectNotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };

        let plaintext = crypto_decrypt_thumbnail(&file.blob_id, &file_dek, &encrypted)?;
        if !is_valid_webp_bytes(&plaintext) {
            return Err(CoreError::IntegrityCheckFailed(format!(
                "decrypted thumbnail for '{file_id}' is not valid WebP"
            )));
        }

        if let Some(cache) = &self.thumb_cache {
            let _ = cache.put(&file.blob_id, &encrypted);
        }

        Ok(Some(plaintext.to_vec()))
    }

    /// Generates and uploads missing encrypted WebP cloud thumbnails for locally present
    /// active photo and video files.
    pub async fn generate_missing_thumbnails<F>(
        &self,
        master_key: &MasterKey,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<ThumbnailBackfillProgress, CoreError>
    where
        F: FnMut(&ThumbnailBackfillProgress) + Send,
    {
        let candidates: Vec<VaultFile> = self
            .local_store
            .get_all_active_files()?
            .into_iter()
            .filter(|file| {
                if file.has_thumbnail
                    || file.local_presence_state != LocalPresenceState::LocalAndBackedUp
                {
                    return false;
                }
                let Some(local_uri) = file.local_uri.as_deref() else {
                    return false;
                };
                let path = Path::new(local_uri);
                path.is_file() && is_thumbnail_candidate(path, &file.mime_type)
            })
            .collect();

        let mut progress = ThumbnailBackfillProgress {
            total: candidates.len(),
            ..Default::default()
        };
        on_progress(&progress);

        let engine = self.journal_engine();
        for mut file in candidates {
            if cancel.load(Ordering::Relaxed) {
                progress.cancelled = true;
                on_progress(&progress);
                break;
            }

            let Some(local_uri) = file.local_uri.clone() else {
                progress.skipped += 1;
                progress.processed += 1;
                on_progress(&progress);
                continue;
            };
            let local_path = PathBuf::from(&local_uri);
            if !local_path.is_file() {
                progress.skipped += 1;
                progress.processed += 1;
                on_progress(&progress);
                continue;
            }

            let file_dek = match unwrap_file_dek(
                master_key,
                &file.file_id,
                &file.blob_id,
                &file.encrypted_dek_base64,
            ) {
                Ok(dek) => dek,
                Err(_) => {
                    progress.failed += 1;
                    progress.processed += 1;
                    on_progress(&progress);
                    continue;
                }
            };

            let thumb_mime = file.mime_type.clone();
            let thumb_gen = tokio::task::spawn_blocking(move || {
                generate_webp_thumbnail(&local_path, &thumb_mime)
            })
            .await;

            let mut succeeded = false;
            if let Ok(Ok(webp_bytes)) = thumb_gen {
                if let (Ok(encrypted), Ok(thumb_key)) = (
                    crypto_encrypt_thumbnail(&file.blob_id, &file_dek, &webp_bytes),
                    thumb_object_key(&file.blob_id),
                ) {
                    let encrypted_len = i64::try_from(encrypted.len()).ok();
                    let encrypted_bytes = Bytes::from(encrypted);
                    if self
                        .storage
                        .put_object(
                            &thumb_key,
                            "application/octet-stream",
                            encrypted_bytes.clone(),
                        )
                        .await
                        .is_ok()
                    {
                        if let Some(cache) = &self.thumb_cache {
                            let _ = cache.put(&file.blob_id, &encrypted_bytes);
                        }
                        file.has_thumbnail = true;
                        file.thumb_encrypted_size_bytes = encrypted_len;
                        file.updated_at_epoch_ms = (self.clock)();
                        if engine.record_local_file_mutation(file).is_ok() {
                            succeeded = true;
                        }
                    }
                }
            }

            if succeeded {
                progress.generated += 1;
            } else {
                progress.failed += 1;
            }
            progress.processed += 1;
            on_progress(&progress);
        }

        if progress.generated > 0 {
            engine.flush_pending_journal(master_key).await?;
        }

        Ok(progress)
    }

    /// Walks enabled `FsPath` backup rules, skips videos when `include_videos` is false,
    /// deduplicates against active vault files via streaming BLAKE3-256, and uploads new files.
    pub async fn sync_backup_rules(
        &self,
        master_key: &MasterKey,
        staging_dir: &Path,
    ) -> Result<RuleBackupSummary, CoreError> {
        let mut summary = RuleBackupSummary::default();
        let rules = self.local_store.get_backup_rules()?;
        let mut hash_buf = vec![0u8; 256 * 1024];

        for mut rule in rules {
            if !rule.enabled || rule.source_type != BackupSourceType::FsPath {
                continue;
            }
            let root = PathBuf::from(&rule.source_identifier);
            if !root.is_dir() {
                continue;
            }

            let mut stack = vec![root];
            while let Some(dir) = stack.pop() {
                let Ok(read_dir) = fs::read_dir(&dir) else {
                    continue;
                };
                let mut entries: Vec<_> = read_dir.flatten().collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let path = entry.path();
                    if ft.is_dir() {
                        stack.push(path);
                        continue;
                    }
                    if !ft.is_file() {
                        continue;
                    }
                    if !rule.include_videos && guess_mime_type(&path).starts_with("video/") {
                        continue;
                    }

                    summary.scanned_count += 1;
                    let hash_hex = match hash_file_blake3_hex(&path, &mut hash_buf) {
                        Ok(h) => h,
                        Err(_) => {
                            summary.failed_count += 1;
                            continue;
                        }
                    };
                    if self
                        .local_store
                        .find_active_file_by_content_hash(&hash_hex)?
                        .is_some()
                    {
                        summary.deduplicated_count += 1;
                        continue;
                    }

                    match self
                        .upload_file(master_key, &path, &rule.target_folder_id, None, staging_dir)
                        .await
                    {
                        Ok(_) => summary.uploaded_count += 1,
                        Err(_) => summary.failed_count += 1,
                    }
                }
            }

            rule.last_scan_cursor = Some((self.clock)().to_string());
            let _ = self.local_store.upsert_backup_rule(&rule);
        }

        Ok(summary)
    }

    /// Returns aggregated storage usage metrics for `timeframe`.
    pub fn usage_summary(&self, timeframe: UsageTimeframe) -> Result<UsageSummary, CoreError> {
        self.local_store
            .get_usage_summary(timeframe, (self.clock)())
    }

    async fn fetch_vault_json(&self) -> Result<String, CoreError> {
        let bytes = match self.storage.get_object(VAULT_METADATA_KEY).await {
            Ok(data) => data,
            Err(CoreError::ObjectNotFound(_)) => return Err(CoreError::VaultNotFound),
            Err(err) => return Err(err),
        };
        String::from_utf8(bytes).map_err(|_| CoreError::MalformedHeader)
    }

    fn build_local_device_profile(
        &self,
        friendly_name: &str,
        now_epoch_ms: i64,
    ) -> Result<DeviceProfile, CoreError> {
        let existing = self.local_store.get_device_profile(&self.local_device_id)?;
        let first_connected_at_epoch_ms = existing
            .as_ref()
            .map(|p| p.first_connected_at_epoch_ms)
            .filter(|&ts| ts > 0)
            .unwrap_or(now_epoch_ms);
        let usage = self
            .local_store
            .get_usage_summary(UsageTimeframe::AllTime, now_epoch_ms)?;

        Ok(DeviceProfile {
            device_id: self.local_device_id.clone(),
            friendly_name: friendly_name.to_owned(),
            app_version: self.app_version.clone(),
            last_sync_epoch_ms: now_epoch_ms,
            total_class_a_ops: usage.class_a_ops,
            total_class_b_ops: usage.class_b_ops,
            total_bytes_up: usage.bytes_uploaded,
            total_bytes_down: usage.bytes_downloaded,
            platform: current_desktop_platform().to_owned(),
            first_connected_at_epoch_ms,
        })
    }
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Hasher,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Hasher::new(),
        }
    }

    fn finish(mut self) -> Result<String, CoreError> {
        self.inner
            .flush()
            .map_err(|err| CoreError::Io(format!("failed to flush decrypted file: {err}")))?;
        Ok(self.hasher.finalize().to_hex().to_string())
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

const PREVIEW_PROGRESS_INTERVAL_BYTES: u64 = 131_072;

struct ProgressHashingWriter<W: Write, F: FnMut(PreviewProgress)> {
    inner: W,
    hasher: Hasher,
    cancel: Arc<AtomicBool>,
    bytes_written: u64,
    total_bytes: u64,
    last_reported: u64,
    on_progress: F,
}

impl<W: Write, F: FnMut(PreviewProgress)> ProgressHashingWriter<W, F> {
    fn new(inner: W, cancel: Arc<AtomicBool>, total_bytes: u64, on_progress: F) -> Self {
        Self {
            inner,
            hasher: Hasher::new(),
            cancel,
            bytes_written: 0,
            total_bytes,
            last_reported: 0,
            on_progress,
        }
    }

    fn finish(mut self) -> Result<String, CoreError> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        self.inner
            .flush()
            .map_err(|err| CoreError::Io(format!("failed to flush decrypted preview: {err}")))?;
        if self.bytes_written != self.last_reported || self.total_bytes == 0 {
            (self.on_progress)(PreviewProgress {
                bytes_decrypted: self.bytes_written,
                total_bytes: self.total_bytes,
            });
            self.last_reported = self.bytes_written;
        }
        Ok(self.hasher.finalize().to_hex().to_string())
    }
}

impl<W: Write, F: FnMut(PreviewProgress)> Write for ProgressHashingWriter<W, F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "preview cancelled",
            ));
        }
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.bytes_written = self.bytes_written.saturating_add(written as u64);
        if self.bytes_written.saturating_sub(self.last_reported) >= PREVIEW_PROGRESS_INTERVAL_BYTES
        {
            (self.on_progress)(PreviewProgress {
                bytes_decrypted: self.bytes_written,
                total_bytes: self.total_bytes,
            });
            self.last_reported = self.bytes_written;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(path).map_err(|err| {
        CoreError::Io(format!(
            "failed to create preview directory '{}': {err}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms).map_err(|err| {
            CoreError::Io(format!(
                "failed to set private permissions on preview directory '{}': {err}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

fn set_private_file_permissions(path: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms).map_err(|err| {
            CoreError::Io(format!(
                "failed to set private permissions on preview file '{}': {err}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn safe_preview_extension(display_name: &str, mime_type: &str) -> Option<String> {
    if let Some(ext) = Path::new(display_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
    {
        if !ext.is_empty() && ext.len() <= 10 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Some(ext);
        }
    }

    let normalized_mime = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let fallback = match normalized_mime.as_str() {
        "image/jpeg" | "image/jpg" => Some("jpg"),
        "image/png" => Some("png"),
        "image/webp" => Some("webp"),
        "image/gif" => Some("gif"),
        "image/bmp" => Some("bmp"),
        "image/avif" => Some("avif"),
        "image/tiff" => Some("tiff"),
        "image/heic" => Some("heic"),
        "image/heif" => Some("heif"),
        "video/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "video/quicktime" => Some("mov"),
        "video/x-matroska" => Some("mkv"),
        "video/x-msvideo" => Some("avi"),
        "video/ogg" => Some("ogv"),
        "audio/mpeg" => Some("mp3"),
        "audio/wav" | "audio/x-wav" => Some("wav"),
        "audio/flac" => Some("flac"),
        "audio/ogg" => Some("ogg"),
        "audio/mp4" | "audio/x-m4a" => Some("m4a"),
        "audio/aac" => Some("aac"),
        "audio/opus" => Some("opus"),
        "application/pdf" => Some("pdf"),
        "text/plain" => Some("txt"),
        "application/json" => Some("json"),
        _ => None,
    };
    fallback.map(str::to_owned)
}

fn is_valid_webp_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
}

fn hash_file_blake3_hex(path: &Path, buf: &mut [u8]) -> Result<String, CoreError> {
    let mut file = File::open(path).map_err(|err| {
        CoreError::Io(format!(
            "failed to open '{}' for hashing: {err}",
            path.display()
        ))
    })?;
    let mut hasher = Hasher::new();
    loop {
        let read = file.read(buf).map_err(|err| {
            CoreError::Io(format!(
                "failed to read '{}' for hashing: {err}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn guess_mime_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("heic") => "image/heic",
        Some("heif") => "image/heif",
        Some("svg") => "image/svg+xml",
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        Some("3gp") => "video/3gpp",
        Some("wmv") => "video/x-ms-wmv",
        Some("flv") => "video/x-flv",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("ogg") => "audio/ogg",
        Some("pdf") => "application/pdf",
        Some("txt" | "md" | "log") => "text/plain",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("zip") => "application/zip",
        Some("tar") => "application/x-tar",
        Some("gz") => "application/gzip",
        _ => "application/octet-stream",
    }
}
