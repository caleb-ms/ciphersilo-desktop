//! Safe camelCase IPC DTOs and pure helpers for the Tauri v2 desktop shell.
//!
//! Secret material (`secret_access_key`, `access_key_id`, `session_token`, `MasterKey`,
//! and `encrypted_dek_base64`) is NEVER serialized out to the WebView.

use std::fmt;
use std::path::{Path, PathBuf};

use ciphersilo_core::crypto::{PassphraseStrength, VaultEnvelopeSummary};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::models::{
    AddressingStyle, BackupRule, DeviceProfile, LocalReconciliationSummary, ProviderPreset,
    TransferTask, UsageSummary, VaultFile, VaultFolder,
};
use ciphersilo_core::sync::SyncCycleResult;
use ciphersilo_core::vault::{
    DesktopConfig, RuleBackupSummary, ThumbCacheClearStats, ThumbCacheStats,
    ThumbnailBackfillProgress,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: &'static str,
    pub cipher_suite: &'static str,
    pub format_version: u32,
    pub platform: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapState {
    pub configured: bool,
    pub unlocked: bool,
    pub has_cached_credentials: bool,
    pub has_cached_master_key: bool,
    pub vault_id: Option<String>,
    pub bucket_name: Option<String>,
    pub endpoint_url: Option<String>,
    pub preset: Option<ProviderPreset>,
    pub region: Option<String>,
    pub addressing_style: Option<AddressingStyle>,
    pub device_id: Option<String>,
    pub friendly_name: Option<String>,
    pub download_dir: String,
    pub theme_mode: String,
    pub minimize_to_tray: bool,
    pub notifications_enabled: bool,
    pub sync_interval_hours: u32,
    pub last_sync_epoch_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    pub preset: ProviderPreset,
    pub endpoint_url: String,
    pub account_id: Option<String>,
    pub region: String,
    pub bucket_name: String,
    pub addressing_style: AddressingStyle,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub friendly_name: String,
}

impl Drop for ConnectRequest {
    fn drop(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(token) = &mut self.session_token {
            token.zeroize();
        }
    }
}

impl fmt::Debug for ConnectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectRequest")
            .field("preset", &self.preset)
            .field("endpoint_url", &self.endpoint_url)
            .field("account_id", &self.account_id)
            .field("region", &self.region)
            .field("bucket_name", &self.bucket_name)
            .field("addressing_style", &self.addressing_style)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .field("friendly_name", &self.friendly_name)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResultDto {
    pub bucket_reachable: bool,
    pub existing_vault_detected: bool,
    pub vault_id: Option<String>,
    pub format_version: Option<u32>,
    pub cipher_suite: Option<String>,
    pub created_at_epoch_ms: Option<i64>,
    pub bucket_name: String,
    pub endpoint_url: String,
    pub preset: ProviderPreset,
    pub region: String,
    pub addressing_style: AddressingStyle,
}

impl ProbeResultDto {
    pub fn from_probe(
        config: &DesktopConfig,
        bucket_reachable: bool,
        existing_vault_detected: bool,
        summary: Option<&VaultEnvelopeSummary>,
    ) -> Self {
        Self {
            bucket_reachable,
            existing_vault_detected,
            vault_id: summary.map(|s| s.vault_id.clone()),
            format_version: summary.map(|s| s.version),
            cipher_suite: summary.map(|s| s.cipher_suite.clone()),
            created_at_epoch_ms: summary.map(|s| s.created_at_epoch_ms),
            bucket_name: config.bucket_name.clone(),
            endpoint_url: config.endpoint_url.clone(),
            preset: config.preset,
            region: config.region.clone(),
            addressing_style: config.addressing_style,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitVaultResultDto {
    pub vault_id: String,
    pub recovery_mnemonic_words: Vec<String>,
    pub main_root_folder: VaultFolderDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PassphraseStrengthDto {
    pub level: String,
    pub score: u8,
    pub label: String,
}

impl From<PassphraseStrength> for PassphraseStrengthDto {
    fn from(value: PassphraseStrength) -> Self {
        match value {
            PassphraseStrength::Weak => Self {
                level: "weak".to_owned(),
                score: 1,
                label: "Weak".to_owned(),
            },
            PassphraseStrength::Fair => Self {
                level: "fair".to_owned(),
                score: 2,
                label: "Fair".to_owned(),
            },
            PassphraseStrength::Strong => Self {
                level: "strong".to_owned(),
                score: 3,
                label: "Strong".to_owned(),
            },
            PassphraseStrength::VeryStrong => Self {
                level: "veryStrong".to_owned(),
                score: 4,
                label: "Very Strong".to_owned(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageSummaryDto {
    pub timeframe: String,
    pub total_vault_plain_bytes: i64,
    pub total_vault_encrypted_bytes: i64,
    pub total_files: i64,
    pub class_a_ops: i64,
    pub class_b_ops: i64,
    pub free_ops: i64,
    pub bytes_uploaded: i64,
    pub bytes_downloaded: i64,
}

impl From<UsageSummary> for UsageSummaryDto {
    fn from(s: UsageSummary) -> Self {
        let timeframe = format!("{:?}", s.timeframe);
        Self {
            timeframe,
            total_vault_plain_bytes: s.total_vault_plain_bytes,
            total_vault_encrypted_bytes: s.total_vault_encrypted_bytes,
            total_files: s.total_files,
            class_a_ops: s.class_a_ops,
            class_b_ops: s.class_b_ops,
            free_ops: s.free_ops,
            bytes_uploaded: s.bytes_uploaded,
            bytes_downloaded: s.bytes_downloaded,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferTaskDto {
    pub task_id: String,
    pub direction: String,
    pub file_id: Option<String>,
    pub target_folder_id: String,
    pub status: String,
    pub bytes_transferred: i64,
    pub total_bytes: i64,
    pub retry_count: i32,
    pub last_error: Option<String>,
    pub created_at_epoch_ms: i64,
    pub display_name: String,
    pub mime_type: String,
}

impl From<TransferTask> for TransferTaskDto {
    fn from(t: TransferTask) -> Self {
        Self {
            task_id: t.task_id,
            direction: t.direction.as_str().to_owned(),
            file_id: t.file_id,
            target_folder_id: t.target_folder_id,
            status: t.status.as_str().to_owned(),
            bytes_transferred: t.bytes_transferred,
            total_bytes: t.total_bytes,
            retry_count: t.retry_count,
            last_error: t.last_error,
            created_at_epoch_ms: t.created_at_epoch_ms,
            display_name: t.display_name,
            mime_type: t.mime_type,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSnapshotDto {
    pub usage: UsageSummaryDto,
    pub transfers: Vec<TransferTaskDto>,
    pub folder_count: usize,
    pub sync_paused: bool,
    pub last_sync_epoch_ms: Option<i64>,
    pub bucket_name: String,
    pub device_id: String,
    pub friendly_name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncCycleResultDto {
    pub applied_snapshot_id: Option<String>,
    pub applied_journal_count: usize,
    pub applied_op_count: usize,
    pub flushed_seq: Option<i64>,
    pub created_snapshot_id: Option<String>,
    pub synced_at_epoch_ms: i64,
}

impl SyncCycleResultDto {
    pub fn from_core(result: SyncCycleResult, synced_at_epoch_ms: i64) -> Self {
        Self {
            applied_snapshot_id: result.pull_summary.applied_snapshot_id,
            applied_journal_count: result.pull_summary.applied_journal_count,
            applied_op_count: result.pull_summary.applied_op_count,
            flushed_seq: result.flushed_seq,
            created_snapshot_id: result.created_snapshot_id,
            synced_at_epoch_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultFolderDto {
    pub folder_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub is_main_root: bool,
    pub created_at_epoch_ms: i64,
    pub updated_at_epoch_ms: i64,
}

impl From<VaultFolder> for VaultFolderDto {
    fn from(f: VaultFolder) -> Self {
        Self {
            folder_id: f.folder_id,
            parent_id: f.parent_id,
            name: f.name,
            is_main_root: f.is_main_root,
            created_at_epoch_ms: f.created_at_epoch_ms,
            updated_at_epoch_ms: f.updated_at_epoch_ms,
        }
    }
}

/// Safe file metadata DTO explicitly omitting `encrypted_dek_base64`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultFileDto {
    pub file_id: String,
    pub folder_id: String,
    pub blob_id: String,
    pub display_name: String,
    pub mime_type: String,
    pub plain_size_bytes: i64,
    pub encrypted_size_bytes: i64,
    pub content_hash_hex: String,
    pub original_created_at_epoch_ms: i64,
    pub updated_at_epoch_ms: i64,
    pub local_presence_state: String,
    pub has_thumbnail: bool,
}

impl From<VaultFile> for VaultFileDto {
    fn from(f: VaultFile) -> Self {
        Self {
            file_id: f.file_id,
            folder_id: f.folder_id,
            blob_id: f.blob_id,
            display_name: f.display_name,
            mime_type: f.mime_type,
            plain_size_bytes: f.plain_size_bytes,
            encrypted_size_bytes: f.encrypted_size_bytes,
            content_hash_hex: f.content_hash_hex,
            original_created_at_epoch_ms: f.original_created_at_epoch_ms,
            updated_at_epoch_ms: f.updated_at_epoch_ms,
            local_presence_state: f.local_presence_state.as_str().to_owned(),
            has_thumbnail: f.has_thumbnail,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultContentsDto {
    pub folders: Vec<VaultFolderDto>,
    pub files: Vec<VaultFileDto>,
    pub all_folders: Vec<VaultFolderDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MoveFileResultDto {
    pub file: VaultFileDto,
    pub previous_folder_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadResultDto {
    pub file_id: String,
    pub display_name: String,
    pub destination: String,
    pub plain_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedMediaDto {
    pub preview_id: String,
    pub file_id: String,
    pub display_name: String,
    pub mime_type: String,
    pub kind: String,
    pub url: String,
    pub plain_size_bytes: u64,
    pub is_ephemeral: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewProgressDto {
    pub file_id: String,
    pub bytes_decrypted: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenWithResultDto {
    pub file_id: String,
    pub is_ephemeral: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRuleDto {
    pub rule_id: String,
    pub source_type: String,
    pub source_identifier: String,
    pub source_label: String,
    pub target_folder_id: String,
    pub enabled: bool,
    pub include_videos: bool,
    pub created_at_epoch_ms: i64,
    pub last_scan_cursor: Option<String>,
}

impl From<BackupRule> for BackupRuleDto {
    fn from(r: BackupRule) -> Self {
        Self {
            rule_id: r.rule_id,
            source_type: r.source_type.as_str().to_owned(),
            source_identifier: r.source_identifier,
            source_label: r.source_label,
            target_folder_id: r.target_folder_id,
            enabled: r.enabled,
            include_videos: r.include_videos,
            created_at_epoch_ms: r.created_at_epoch_ms,
            last_scan_cursor: r.last_scan_cursor,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceProfileDto {
    pub device_id: String,
    pub friendly_name: String,
    pub app_version: String,
    pub last_sync_epoch_ms: i64,
    pub total_class_a_ops: i64,
    pub total_class_b_ops: i64,
    pub total_bytes_up: i64,
    pub total_bytes_down: i64,
    pub platform: String,
    pub first_connected_at_epoch_ms: i64,
}

impl From<DeviceProfile> for DeviceProfileDto {
    fn from(p: DeviceProfile) -> Self {
        Self {
            device_id: p.device_id,
            friendly_name: p.friendly_name,
            app_version: p.app_version,
            last_sync_epoch_ms: p.last_sync_epoch_ms,
            total_class_a_ops: p.total_class_a_ops,
            total_class_b_ops: p.total_class_b_ops,
            total_bytes_up: p.total_bytes_up,
            total_bytes_down: p.total_bytes_down,
            platform: p.platform,
            first_connected_at_epoch_ms: p.first_connected_at_epoch_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    pub preset: Option<ProviderPreset>,
    pub endpoint_url: Option<String>,
    pub bucket_name: Option<String>,
    pub region: Option<String>,
    pub addressing_style: Option<AddressingStyle>,
    pub device_id: Option<String>,
    pub friendly_name: Option<String>,
    pub vault_id: Option<String>,
    pub download_dir: String,
    pub theme_mode: String,
    pub minimize_to_tray: bool,
    pub notifications_enabled: bool,
    pub sync_interval_hours: u32,
    pub last_sync_epoch_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconciliationResultDto {
    pub matched_count: usize,
    pub downgraded_count: usize,
    pub remaining_cloud_only_count: usize,
}

impl From<LocalReconciliationSummary> for ReconciliationResultDto {
    fn from(s: LocalReconciliationSummary) -> Self {
        Self {
            matched_count: s.matched_count,
            downgraded_count: s.downgraded_count,
            remaining_cloud_only_count: s.remaining_cloud_only_count,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleBackupResultDto {
    pub scanned_count: usize,
    pub deduplicated_count: usize,
    pub uploaded_count: usize,
    pub failed_count: usize,
}

impl From<RuleBackupSummary> for RuleBackupResultDto {
    fn from(s: RuleBackupSummary) -> Self {
        Self {
            scanned_count: s.scanned_count,
            deduplicated_count: s.deduplicated_count,
            uploaded_count: s.uploaded_count,
            failed_count: s.failed_count,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThumbnailBackfillProgressDto {
    pub total: usize,
    pub processed: usize,
    pub generated: usize,
    pub skipped: usize,
    pub failed: usize,
    pub cancelled: bool,
}

impl From<ThumbnailBackfillProgress> for ThumbnailBackfillProgressDto {
    fn from(p: ThumbnailBackfillProgress) -> Self {
        Self {
            total: p.total,
            processed: p.processed,
            generated: p.generated,
            skipped: p.skipped,
            failed: p.failed,
            cancelled: p.cancelled,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThumbCacheStatsDto {
    pub file_count: usize,
    pub total_bytes: u64,
    pub max_bytes: u64,
}

impl From<ThumbCacheStats> for ThumbCacheStatsDto {
    fn from(s: ThumbCacheStats) -> Self {
        Self {
            file_count: s.file_count,
            total_bytes: s.total_bytes,
            max_bytes: s.max_bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThumbCacheClearDto {
    pub removed_files: usize,
    pub freed_bytes: u64,
}

impl From<ThumbCacheClearStats> for ThumbCacheClearDto {
    fn from(s: ThumbCacheClearStats) -> Self {
        Self {
            removed_files: s.removed_files,
            freed_bytes: s.freed_bytes,
        }
    }
}

/// Formats a strictly redacted, privacy-safe usage diagnostics report containing only aggregate
/// counters and app metadata — NEVER keys, passphrases, filenames, bucket names, or URLs.
pub fn format_redacted_usage_report(
    app_info: &AppInfo,
    usage: &UsageSummary,
    generated_at_iso: &str,
) -> String {
    format!(
        "CipherSilo Redacted Usage Report\n\
         ================================\n\
         Generated At: {generated_at_iso}\n\
         App Version: {}\n\
         Platform: {}\n\
         Cipher Suite: {}\n\
         Format Version: {}\n\
         \n\
         Aggregate Metrics (All Time)\n\
         ----------------------------\n\
         Total Files: {}\n\
         Total Plain Bytes: {}\n\
         Total Encrypted Bytes: {}\n\
         Class A Operations: {}\n\
         Class B Operations: {}\n\
         Free Operations: {}\n\
         Bytes Uploaded: {}\n\
         Bytes Downloaded: {}\n",
        app_info.version,
        app_info.platform,
        app_info.cipher_suite,
        app_info.format_version,
        usage.total_files,
        usage.total_vault_plain_bytes,
        usage.total_vault_encrypted_bytes,
        usage.class_a_ops,
        usage.class_b_ops,
        usage.free_ops,
        usage.bytes_uploaded,
        usage.bytes_downloaded,
    )
}

/// Computes a collision-free download path inside `dir`, stripping any directory traversal
/// segments from `display_name`.
pub fn dedupe_download_path(dir: &Path, display_name: &str) -> PathBuf {
    let safe_name = Path::new(display_name)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .unwrap_or("download");

    let candidate = dir.join(safe_name);
    if !candidate.exists() {
        return candidate;
    }

    let (stem, ext) = match safe_name.rfind('.') {
        Some(idx) if idx > 0 => (&safe_name[..idx], Some(&safe_name[idx..])),
        _ => (safe_name, None),
    };

    for counter in 1..10_000u32 {
        let name = match ext {
            Some(e) => format!("{stem} ({counter}){e}"),
            None => format!("{stem} ({counter})"),
        };
        let next = dir.join(name);
        if !next.exists() {
            return next;
        }
    }

    dir.join(format!("{stem}-{}", uuid::Uuid::new_v4()))
}

/// Validates that plaintext bytes begin with the RIFF/WEBP container magic header.
pub fn is_valid_webp(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
}

/// Formats a [`CoreError`] into a safe, user-facing string without leaking secrets or headers.
pub fn sanitize_error(err: &CoreError) -> String {
    match err {
        CoreError::WrongPassphraseOrKey => {
            "Incorrect passphrase or recovery key. Please try again.".to_owned()
        }
        CoreError::InvalidMnemonic => {
            "Invalid 24-word BIP39 recovery key. Check spelling and word order.".to_owned()
        }
        CoreError::VaultAlreadyExists => {
            "A CipherSilo vault already exists in this bucket. Choose Unlock instead.".to_owned()
        }
        CoreError::VaultNotFound => {
            "No vault metadata (vault.json) was found in this bucket.".to_owned()
        }
        CoreError::CannotRemoveCurrentDevice => {
            "You cannot remove the currently active device from this list.".to_owned()
        }
        CoreError::InvalidCredentials {
            diagnostic_code, ..
        } => {
            format!("Invalid storage credentials ({diagnostic_code}). Verify your access key and secret key.")
        }
        CoreError::AccessDenied {
            diagnostic_code, ..
        } => {
            format!("Access denied by storage provider ({diagnostic_code}). Check bucket permissions.")
        }
        CoreError::BucketNotFound {
            diagnostic_code, ..
        } => format!("Bucket not found ({diagnostic_code}). Verify bucket name and endpoint."),
        CoreError::RegionMismatch {
            diagnostic_code, ..
        } => format!("Bucket region mismatch ({diagnostic_code}). Check your configured region."),
        CoreError::ClockSkew { diagnostic_code } => {
            format!("System clock skew rejected by provider ({diagnostic_code}). Sync your system clock.")
        }
        CoreError::Timeout(_) => {
            "Storage request timed out. Check your network connection and retry.".to_owned()
        }
        CoreError::TlsHandshakeFailure(_) => {
            "TLS handshake failed when connecting to the storage endpoint.".to_owned()
        }
        CoreError::Offline(_) => {
            "Unable to reach the storage provider. Check your network connection.".to_owned()
        }
        CoreError::AuthenticationFailed => {
            "Cryptographic authentication failed. The encrypted object may be corrupted or tampered with."
                .to_owned()
        }
        CoreError::IntegrityCheckFailed(_) => {
            "File integrity verification failed. Refusing to save unverified data.".to_owned()
        }
        CoreError::Cancelled => "Preview cancelled.".to_owned(),
        CoreError::Keyring(_) => {
            "Unable to access the OS keyring. Unlock manually or check Secret Service availability."
                .to_owned()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphersilo_core::models::LocalPresenceState;

    #[test]
    fn dedupe_download_path_handles_collisions_extensions_and_traversal() {
        let unique = std::env::temp_dir().join(format!("cs-dedupe-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&unique).unwrap();

        let p0 = dedupe_download_path(&unique, "../../etc/photo.jpg");
        assert_eq!(p0, unique.join("photo.jpg"));

        std::fs::write(&p0, b"first").unwrap();
        let p1 = dedupe_download_path(&unique, "photo.jpg");
        assert_eq!(p1, unique.join("photo (1).jpg"));

        std::fs::write(&p1, b"second").unwrap();
        let p2 = dedupe_download_path(&unique, "photo.jpg");
        assert_eq!(p2, unique.join("photo (2).jpg"));

        let no_ext = dedupe_download_path(&unique, "README");
        assert_eq!(no_ext, unique.join("README"));
        std::fs::write(&no_ext, b"doc").unwrap();
        assert_eq!(
            dedupe_download_path(&unique, "README"),
            unique.join("README (1)")
        );

        let fallback = dedupe_download_path(&unique, "..");
        assert_eq!(fallback, unique.join("download"));

        let _ = std::fs::remove_dir_all(&unique);
    }

    #[test]
    fn is_valid_webp_checks_riff_and_webp_magic() {
        assert!(is_valid_webp(b"RIFF\x10\x00\x00\x00WEBPxxxx"));
        assert!(!is_valid_webp(b"RIFF\x10\x00\x00\x00WAVEfmt "));
        assert!(!is_valid_webp(b"<html>bad</html>"));
        assert!(!is_valid_webp(b"RIFF"));
    }

    #[test]
    fn vault_file_dto_redacts_encrypted_dek() {
        let file = VaultFile {
            file_id: "file-1".to_owned(),
            folder_id: "main-root".to_owned(),
            blob_id: "0123456789abcdef0123456789abcdef".to_owned(),
            encrypted_dek_base64: "SUPER_SECRET_WRAPPED_DEK_VALUE".to_owned(),
            display_name: "notes.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            plain_size_bytes: 12,
            encrypted_size_bytes: 60,
            chunk_size_bytes: 4_194_304,
            content_hash_hex: "abc".to_owned(),
            original_created_at_epoch_ms: 10,
            updated_at_epoch_ms: 20,
            is_deleted: false,
            local_uri: Some("/home/user/notes.txt".to_owned()),
            local_presence_state: LocalPresenceState::LocalAndBackedUp,
            local_last_checked_at_epoch_ms: Some(20),
            has_thumbnail: false,
            thumb_encrypted_size_bytes: None,
        };
        let dto = VaultFileDto::from(file);
        let json = serde_json::to_string(&dto).unwrap();
        assert!(!json.contains("SUPER_SECRET_WRAPPED_DEK_VALUE"));
        assert!(!json.contains("encryptedDek"));
        assert!(!json.contains("localUri"));
        assert!(json.contains("\"displayName\":\"notes.txt\""));
    }

    #[test]
    fn connect_request_debug_redacts_credentials() {
        let req = ConnectRequest {
            preset: ProviderPreset::CloudflareR2,
            endpoint_url: "https://acct.r2.cloudflarestorage.com".to_owned(),
            account_id: Some("acct".to_owned()),
            region: "auto".to_owned(),
            bucket_name: "my-bucket".to_owned(),
            addressing_style: AddressingStyle::PathStyle,
            access_key_id: "AKIA_SECRET_ID".to_owned(),
            secret_access_key: "TOP_SECRET_ACCESS_KEY".to_owned(),
            session_token: Some("SESSION_TOKEN_XYZ".to_owned()),
            friendly_name: "Linux Box".to_owned(),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("AKIA_SECRET_ID"));
        assert!(!dbg.contains("TOP_SECRET_ACCESS_KEY"));
        assert!(!dbg.contains("SESSION_TOKEN_XYZ"));
    }

    #[test]
    fn sanitize_error_hides_provider_internal_details() {
        let err = CoreError::InvalidCredentials {
            message: "raw server header with secret key".to_owned(),
            diagnostic_code: "SignatureDoesNotMatch".to_owned(),
        };
        let sanitized = sanitize_error(&err);
        assert!(sanitized.contains("SignatureDoesNotMatch"));
        assert!(!sanitized.contains("raw server header"));
    }

    #[test]
    fn redacted_usage_report_includes_metrics_and_excludes_sensitive_data() {
        let info = AppInfo {
            version: "0.1.0",
            cipher_suite: "xchacha20poly1305",
            format_version: 1,
            platform: "linux",
        };
        let usage = UsageSummary {
            timeframe: ciphersilo_core::models::UsageTimeframe::AllTime,
            total_vault_plain_bytes: 123_456,
            total_vault_encrypted_bytes: 123_999,
            total_files: 42,
            class_a_ops: 17,
            class_b_ops: 89,
            free_ops: 5,
            bytes_uploaded: 200_000,
            bytes_downloaded: 50_000,
        };

        let report = format_redacted_usage_report(&info, &usage, "2026-12-27T09:00:00Z");
        assert!(report.contains("0.1.0"));
        assert!(report.contains("linux"));
        assert!(report.contains("xchacha20poly1305"));
        assert!(report.contains("2026-12-27T09:00:00Z"));
        assert!(report.contains("Total Files: 42"));
        assert!(report.contains("Total Plain Bytes: 123456"));
        assert!(report.contains("Total Encrypted Bytes: 123999"));
        assert!(report.contains("Class A Operations: 17"));
        assert!(report.contains("Class B Operations: 89"));
        assert!(report.contains("Free Operations: 5"));
        assert!(report.contains("Bytes Uploaded: 200000"));
        assert!(report.contains("Bytes Downloaded: 50000"));

        let lower = report.to_ascii_lowercase();
        assert!(!lower.contains("http://"));
        assert!(!lower.contains("https://"));
        assert!(!lower.contains("passphrase"));
        assert!(!lower.contains("bucket"));
        assert!(!lower.contains("secret"));
        assert!(!lower.contains("access_key"));
        assert!(!lower.contains("master_key"));
        assert!(!lower.contains("filename"));
    }
}
