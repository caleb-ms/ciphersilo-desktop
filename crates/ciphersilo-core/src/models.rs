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
