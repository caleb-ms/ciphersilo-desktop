//! Wire DTOs and domain types matching `caleb-ms/ciphersilo` v1 verbatim.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;

/// Inclusive HTTP byte range for ranged `CSL1` chunk fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start_inclusive: u64,
    pub end_inclusive: u64,
}

impl ByteRange {
    pub fn length(&self) -> u64 {
        self.end_inclusive
            .saturating_sub(self.start_inclusive)
            .saturating_add(1)
    }

    pub fn to_header_value(&self) -> String {
        format!("bytes={}-{}", self.start_inclusive, self.end_inclusive)
    }
}

/// Metadata returned for an S3 object from `HEAD` or `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMetadata {
    pub key: String,
    pub content_length: u64,
    pub etag: Option<String>,
    pub last_modified_epoch_ms: Option<i64>,
}

/// Single page returned from S3 `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectListPage {
    pub objects: Vec<ObjectMetadata>,
    pub next_continuation_token: Option<String>,
    pub is_truncated: bool,
}

/// Completed S3 multipart upload part descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

/// Result of probing an S3 bucket for reachability and existing `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionProbeResult {
    pub bucket_reachable: bool,
    pub existing_vault_detected: bool,
}

/// Billing class of an S3 storage operation for usage ledger accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationClass {
    ClassA,
    ClassB,
    Free,
}

impl OperationClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClassA => "ClassA",
            Self::ClassB => "ClassB",
            Self::Free => "Free",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, CoreError> {
        match value {
            "ClassA" => Ok(Self::ClassA),
            "ClassB" => Ok(Self::ClassB),
            "Free" => Ok(Self::Free),
            other => Err(CoreError::Database(format!(
                "unknown OperationClass: {other}"
            ))),
        }
    }
}

/// Specific S3 operation type recorded in the usage ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageOpType {
    HeadObject,
    GetObject,
    GetRange,
    ListObjectsV2,
    PutObject,
    InitMultipart,
    UploadPart,
    CompleteMultipart,
    AbortMultipart,
    DeleteObject,
    DeleteObjectsBatch,
}

impl StorageOpType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeadObject => "HeadObject",
            Self::GetObject => "GetObject",
            Self::GetRange => "GetRange",
            Self::ListObjectsV2 => "ListObjectsV2",
            Self::PutObject => "PutObject",
            Self::InitMultipart => "InitMultipart",
            Self::UploadPart => "UploadPart",
            Self::CompleteMultipart => "CompleteMultipart",
            Self::AbortMultipart => "AbortMultipart",
            Self::DeleteObject => "DeleteObject",
            Self::DeleteObjectsBatch => "DeleteObjectsBatch",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, CoreError> {
        match value {
            "HeadObject" => Ok(Self::HeadObject),
            "GetObject" => Ok(Self::GetObject),
            "GetRange" => Ok(Self::GetRange),
            "ListObjectsV2" => Ok(Self::ListObjectsV2),
            "PutObject" => Ok(Self::PutObject),
            "InitMultipart" => Ok(Self::InitMultipart),
            "UploadPart" => Ok(Self::UploadPart),
            "CompleteMultipart" => Ok(Self::CompleteMultipart),
            "AbortMultipart" => Ok(Self::AbortMultipart),
            "DeleteObject" => Ok(Self::DeleteObject),
            "DeleteObjectsBatch" => Ok(Self::DeleteObjectsBatch),
            other => Err(CoreError::Database(format!(
                "unknown StorageOpType: {other}"
            ))),
        }
    }
}

/// Usage ledger event emitted for each storage operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageLedgerEvent {
    pub event_id: String,
    pub timestamp_epoch_ms: i64,
    pub op_type: StorageOpType,
    pub op_class: OperationClass,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub source_tag: String,
}

/// `CSM1` envelope record type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ManifestRecordType {
    Snapshot = 0x01,
    Journal = 0x02,
    DeviceProfile = 0x03,
}

impl ManifestRecordType {
    pub const fn wire_byte(self) -> u8 {
        self as u8
    }

    pub fn from_wire_byte(value: u8) -> Result<Self, CoreError> {
        match value {
            0x01 => Ok(Self::Snapshot),
            0x02 => Ok(Self::Journal),
            0x03 => Ok(Self::DeviceProfile),
            other => Err(CoreError::UnknownRecordType(other)),
        }
    }
}

/// Wire DTO matching `vault.json` in `docs/CRYPTO.md` Section 3 verbatim.
///
/// Note: Android parses `vault.json` with `ignoreUnknownKeys = false`, so Desktop must
/// emit only these exact top-level and nested camelCase fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultEnvelopeDto {
    pub version: u32,
    pub vault_id: String,
    pub cipher_suite: String,
    pub chunk_size_bytes: u32,
    pub created_at_epoch_ms: i64,
    pub kdf: KdfParamsDto,
    pub passphrase_wrap: PassphraseWrapDto,
    pub recovery_wrap: RecoveryWrapDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KdfParamsDto {
    pub algorithm: String,
    pub ops_limit: u64,
    pub mem_limit_bytes: u64,
    pub parallelism: u32,
    pub salt_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PassphraseWrapDto {
    pub nonce_base64: String,
    pub ciphertext_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryWrapDto {
    pub kdf: String,
    pub salt_base64: String,
    pub nonce_base64: String,
    pub ciphertext_base64: String,
}

fn default_version() -> u32 {
    1
}

fn default_platform() -> String {
    "Android".to_owned()
}

/// Folder upsert/tombstone payload used inside both journals and snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertFolderDto {
    pub entity_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub is_main_root: bool,
    pub created_at_epoch_ms: i64,
    pub updated_at_epoch_ms: i64,
    pub is_deleted: bool,
    pub modified_by_device_id: String,
    #[serde(default)]
    pub has_thumbnail: bool,
    #[serde(default)]
    pub thumb_encrypted_size_bytes: Option<i64>,
}

/// File upsert/tombstone payload used inside both journals and snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertFileDto {
    pub entity_id: String,
    pub folder_id: String,
    pub blob_id: String,
    pub encrypted_dek_base64: String,
    pub display_name: String,
    pub mime_type: String,
    pub plain_size_bytes: i64,
    pub encrypted_size_bytes: i64,
    pub chunk_size_bytes: u32,
    pub content_hash_hex: String,
    pub original_created_at_epoch_ms: i64,
    pub updated_at_epoch_ms: i64,
    pub is_deleted: bool,
    pub modified_by_device_id: String,
    #[serde(default)]
    pub has_thumbnail: bool,
    #[serde(default)]
    pub thumb_encrypted_size_bytes: Option<i64>,
}

/// Tagged journal operation matching Android's sealed `JournalOpDto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum JournalOpDto {
    #[serde(rename = "folder")]
    UpsertFolder(UpsertFolderDto),
    #[serde(rename = "file")]
    UpsertFile(UpsertFileDto),
}

/// Per-device append-only journal batch written to `manifests/journals/<deviceId>/<seq>.enc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalBatchDto {
    #[serde(default = "default_version")]
    pub version: u32,
    pub device_id: String,
    pub seq: i64,
    pub created_at_epoch_ms: i64,
    pub ops: Vec<JournalOpDto>,
}

/// Compacted vault snapshot written to `manifests/snapshots/<ts>-<deviceId>.enc`.
///
/// Note: `folders` and `files` serialize concrete objects without a `"type"` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSnapshotDto {
    #[serde(default = "default_version")]
    pub version: u32,
    pub snapshot_id: String,
    pub created_at_epoch_ms: i64,
    pub created_by_device_id: String,
    pub watermarks: BTreeMap<String, i64>,
    pub folders: Vec<UpsertFolderDto>,
    pub files: Vec<UpsertFileDto>,
}

/// Device metadata envelope written to `devices/<deviceId>.enc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceProfileDto {
    pub device_id: String,
    pub friendly_name: String,
    pub app_version: String,
    pub last_sync_epoch_ms: i64,
    #[serde(default)]
    pub total_class_a_ops: i64,
    #[serde(default)]
    pub total_class_b_ops: i64,
    #[serde(default)]
    pub total_bytes_up: i64,
    #[serde(default)]
    pub total_bytes_down: i64,
    #[serde(default = "default_platform")]
    pub platform: String,
    #[serde(default)]
    pub first_connected_at_epoch_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderPreset {
    CloudflareR2,
    AwsS3,
    BackblazeB2,
    CustomS3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AddressingStyle {
    PathStyle,
    VirtualHosted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalPresenceState {
    LocalAndBackedUp,
    CloudOnly,
    PendingUpload,
    Conflict,
}

impl LocalPresenceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalAndBackedUp => "LocalAndBackedUp",
            Self::CloudOnly => "CloudOnly",
            Self::PendingUpload => "PendingUpload",
            Self::Conflict => "Conflict",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, CoreError> {
        match value {
            "LocalAndBackedUp" => Ok(Self::LocalAndBackedUp),
            "CloudOnly" => Ok(Self::CloudOnly),
            "PendingUpload" => Ok(Self::PendingUpload),
            "Conflict" => Ok(Self::Conflict),
            other => Err(CoreError::Database(format!(
                "unknown LocalPresenceState: {other}"
            ))),
        }
    }
}

/// Returns the current desktop operating system platform identifier written into
/// `devices/<deviceId>.enc`.
pub const fn current_desktop_platform() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS"
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        "Desktop"
    }
}

/// Logical encrypted vault folder stored in local SQLite and synced via journals/snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolder {
    pub folder_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub is_main_root: bool,
    pub created_at_epoch_ms: i64,
    pub updated_at_epoch_ms: i64,
    pub is_deleted: bool,
    pub modified_by_device_id: String,
}

impl VaultFolder {
    pub fn to_journal_op(&self) -> UpsertFolderDto {
        UpsertFolderDto {
            entity_id: self.folder_id.clone(),
            parent_id: self.parent_id.clone(),
            name: self.name.clone(),
            is_main_root: self.is_main_root,
            created_at_epoch_ms: self.created_at_epoch_ms,
            updated_at_epoch_ms: self.updated_at_epoch_ms,
            is_deleted: self.is_deleted,
            modified_by_device_id: self.modified_by_device_id.clone(),
            has_thumbnail: false,
            thumb_encrypted_size_bytes: None,
        }
    }
}

impl UpsertFolderDto {
    pub fn to_domain(self) -> VaultFolder {
        VaultFolder {
            folder_id: self.entity_id,
            parent_id: self.parent_id,
            name: self.name,
            is_main_root: self.is_main_root,
            created_at_epoch_ms: self.created_at_epoch_ms,
            updated_at_epoch_ms: self.updated_at_epoch_ms,
            is_deleted: self.is_deleted,
            modified_by_device_id: self.modified_by_device_id,
        }
    }
}

/// Logical encrypted vault file metadata plus device-local presence state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFile {
    pub file_id: String,
    pub folder_id: String,
    pub blob_id: String,
    pub encrypted_dek_base64: String,
    pub display_name: String,
    pub mime_type: String,
    pub plain_size_bytes: i64,
    pub encrypted_size_bytes: i64,
    pub chunk_size_bytes: u32,
    pub content_hash_hex: String,
    pub original_created_at_epoch_ms: i64,
    pub updated_at_epoch_ms: i64,
    pub is_deleted: bool,
    pub local_uri: Option<String>,
    pub local_presence_state: LocalPresenceState,
    pub local_last_checked_at_epoch_ms: Option<i64>,
    pub has_thumbnail: bool,
    pub thumb_encrypted_size_bytes: Option<i64>,
}

/// Vault file paired with the `modified_by_device_id` required for deterministic LWW merging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFileRecord {
    pub file: VaultFile,
    pub modified_by_device_id: String,
}

impl StoredFileRecord {
    pub fn to_journal_op(&self) -> UpsertFileDto {
        UpsertFileDto {
            entity_id: self.file.file_id.clone(),
            folder_id: self.file.folder_id.clone(),
            blob_id: self.file.blob_id.clone(),
            encrypted_dek_base64: self.file.encrypted_dek_base64.clone(),
            display_name: self.file.display_name.clone(),
            mime_type: self.file.mime_type.clone(),
            plain_size_bytes: self.file.plain_size_bytes,
            encrypted_size_bytes: self.file.encrypted_size_bytes,
            chunk_size_bytes: self.file.chunk_size_bytes,
            content_hash_hex: self.file.content_hash_hex.clone(),
            original_created_at_epoch_ms: self.file.original_created_at_epoch_ms,
            updated_at_epoch_ms: self.file.updated_at_epoch_ms,
            is_deleted: self.file.is_deleted,
            modified_by_device_id: self.modified_by_device_id.clone(),
            has_thumbnail: self.file.has_thumbnail,
            thumb_encrypted_size_bytes: self.file.thumb_encrypted_size_bytes,
        }
    }
}

impl UpsertFileDto {
    pub fn to_stored_record(self) -> StoredFileRecord {
        StoredFileRecord {
            file: VaultFile {
                file_id: self.entity_id,
                folder_id: self.folder_id,
                blob_id: self.blob_id,
                encrypted_dek_base64: self.encrypted_dek_base64,
                display_name: self.display_name,
                mime_type: self.mime_type,
                plain_size_bytes: self.plain_size_bytes,
                encrypted_size_bytes: self.encrypted_size_bytes,
                chunk_size_bytes: self.chunk_size_bytes,
                content_hash_hex: self.content_hash_hex,
                original_created_at_epoch_ms: self.original_created_at_epoch_ms,
                updated_at_epoch_ms: self.updated_at_epoch_ms,
                is_deleted: self.is_deleted,
                local_uri: None,
                local_presence_state: LocalPresenceState::CloudOnly,
                local_last_checked_at_epoch_ms: None,
                has_thumbnail: self.has_thumbnail,
                thumb_encrypted_size_bytes: self.thumb_encrypted_size_bytes,
            },
            modified_by_device_id: self.modified_by_device_id,
        }
    }
}

/// Connected device profile stored locally and remotely at `devices/<deviceId>.enc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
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

impl DeviceProfile {
    pub fn to_dto(&self) -> DeviceProfileDto {
        DeviceProfileDto {
            device_id: self.device_id.clone(),
            friendly_name: self.friendly_name.clone(),
            app_version: self.app_version.clone(),
            last_sync_epoch_ms: self.last_sync_epoch_ms,
            total_class_a_ops: self.total_class_a_ops,
            total_class_b_ops: self.total_class_b_ops,
            total_bytes_up: self.total_bytes_up,
            total_bytes_down: self.total_bytes_down,
            platform: self.platform.clone(),
            first_connected_at_epoch_ms: self.first_connected_at_epoch_ms,
        }
    }
}

impl DeviceProfileDto {
    pub fn to_domain(self) -> DeviceProfile {
        DeviceProfile {
            device_id: self.device_id,
            friendly_name: self.friendly_name,
            app_version: self.app_version,
            last_sync_epoch_ms: self.last_sync_epoch_ms,
            total_class_a_ops: self.total_class_a_ops,
            total_class_b_ops: self.total_class_b_ops,
            total_bytes_up: self.total_bytes_up,
            total_bytes_down: self.total_bytes_down,
            platform: self.platform,
            first_connected_at_epoch_ms: self.first_connected_at_epoch_ms,
        }
    }
}

/// Source kind for a configured backup rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupSourceType {
    FsPath,
    MediaStoreBucket,
    SafTree,
}

impl BackupSourceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FsPath => "FsPath",
            Self::MediaStoreBucket => "MediaStoreBucket",
            Self::SafTree => "SafTree",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, CoreError> {
        match value {
            "FsPath" => Ok(Self::FsPath),
            "MediaStoreBucket" => Ok(Self::MediaStoreBucket),
            "SafTree" => Ok(Self::SafTree),
            other => Err(CoreError::Database(format!(
                "unknown BackupSourceType: {other}"
            ))),
        }
    }
}

/// Local folder / bucket backup rule stored in SQLite (`backup_rules`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRule {
    pub rule_id: String,
    pub source_type: BackupSourceType,
    pub source_identifier: String,
    pub source_label: String,
    pub target_folder_id: String,
    pub enabled: bool,
    pub include_videos: bool,
    pub created_at_epoch_ms: i64,
    pub last_scan_cursor: Option<String>,
}

/// Transfer direction stored in `transfer_queue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Upload,
    Download,
}

impl TransferDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "Upload",
            Self::Download => "Download",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, CoreError> {
        match value {
            "Upload" => Ok(Self::Upload),
            "Download" => Ok(Self::Download),
            other => Err(CoreError::Database(format!(
                "unknown TransferDirection: {other}"
            ))),
        }
    }
}

/// Transfer lifecycle status stored in `transfer_queue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Queued,
    Running,
    Paused,
    Completed,
    Failed,
}

impl TransferStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, CoreError> {
        match value {
            "Queued" => Ok(Self::Queued),
            "Running" => Ok(Self::Running),
            "Paused" => Ok(Self::Paused),
            "Completed" => Ok(Self::Completed),
            "Failed" => Ok(Self::Failed),
            other => Err(CoreError::Database(format!(
                "unknown TransferStatus: {other}"
            ))),
        }
    }
}

/// Queued/resumable upload or download task persisted in `transfer_queue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTask {
    pub task_id: String,
    pub direction: TransferDirection,
    pub file_id: Option<String>,
    pub local_uri: String,
    pub target_folder_id: String,
    pub status: TransferStatus,
    pub bytes_transferred: i64,
    pub total_bytes: i64,
    pub retry_count: i32,
    pub s3_multipart_upload_id: Option<String>,
    pub part_checkpoints_json: Option<String>,
    pub last_error: Option<String>,
    pub created_at_epoch_ms: i64,
    pub display_name: String,
    pub mime_type: String,
}

/// Aggregation window for local storage usage metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsageTimeframe {
    Today,
    Last7Days,
    Last30Days,
    AllTime,
}

impl UsageTimeframe {
    pub fn start_epoch_ms(self, now_epoch_ms: i64) -> i64 {
        const MS_PER_DAY: i64 = 86_400_000;
        match self {
            Self::Today => now_epoch_ms.div_euclid(MS_PER_DAY) * MS_PER_DAY,
            Self::Last7Days => now_epoch_ms.saturating_sub(7 * MS_PER_DAY),
            Self::Last30Days => now_epoch_ms.saturating_sub(30 * MS_PER_DAY),
            Self::AllTime => 0,
        }
    }
}

/// Aggregated usage ledger and active-vault size summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSummary {
    pub timeframe: UsageTimeframe,
    pub total_vault_plain_bytes: i64,
    pub total_vault_encrypted_bytes: i64,
    pub total_files: i64,
    pub class_a_ops: i64,
    pub class_b_ops: i64,
    pub free_ops: i64,
    pub bytes_uploaded: i64,
    pub bytes_downloaded: i64,
}

/// Outbox entry awaiting flush into the next batched per-device journal file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingJournalOutboxOp {
    pub op_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub payload_json: String,
    pub created_at_epoch_ms: i64,
}

/// Per-device replay watermark persisted in `sync_watermarks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSyncWatermark {
    pub device_id: String,
    pub last_applied_seq: i64,
    pub last_snapshot_id: Option<String>,
    pub last_synced_at_epoch_ms: i64,
}

/// Summary returned by read-only local BLAKE3 reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocalReconciliationSummary {
    pub matched_count: usize,
    pub downgraded_count: usize,
    pub remaining_cloud_only_count: usize,
}

/// S3-compatible credentials zeroized on drop with redacted `Debug` output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct StorageCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for StorageCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageCredentials")
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

/// S3 bucket configuration with redacted credentials in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct BucketConfig {
    pub preset: ProviderPreset,
    pub endpoint_url: String,
    pub bucket_name: String,
    pub region: String,
    pub addressing_style: AddressingStyle,
    pub credentials: StorageCredentials,
}

impl BucketConfig {
    pub fn credential_manager_id(&self) -> String {
        format!("ciphersilo:{}", self.bucket_name)
    }
}

impl fmt::Debug for BucketConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BucketConfig")
            .field("preset", &self.preset)
            .field("endpoint_url", &self.endpoint_url)
            .field("bucket_name", &self.bucket_name)
            .field("region", &self.region)
            .field("addressing_style", &self.addressing_style)
            .field("credentials", &"<redacted>")
            .finish()
    }
}
