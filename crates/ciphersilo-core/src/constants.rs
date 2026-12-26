//! Frozen cryptographic and binary-framing constants matching `docs/CRYPTO.md` (v1)
//! and `caleb-ms/ciphersilo` (`CryptoConstants.kt`).
//!
//! Modifying any constant here breaks cross-platform vault compatibility with Android.

use crate::error::CoreError;
use crate::models::ByteRange;

pub const VAULT_FORMAT_VERSION: u32 = 1;
pub const VAULT_FORMAT_VERSION_BYTE: u8 = 0x01;
pub const CIPHER_SUITE_ID: &str = "xchacha20poly1305-argon2id-blake3-v1";
pub const CIPHER_SUITE_BYTE: u8 = 0x01;

/// ASCII `"CSL1"` magic bytes for encrypted media/file blobs.
pub const BLOB_MAGIC: [u8; 4] = [0x43, 0x53, 0x4C, 0x31];

/// ASCII `"CSM1"` magic bytes for encrypted manifest/journal/device envelopes.
pub const MANIFEST_MAGIC: [u8; 4] = [0x43, 0x53, 0x4D, 0x31];

/// ASCII `"CST1"` magic bytes for encrypted cloud WebP thumbnails.
pub const THUMB_MAGIC: [u8; 4] = [0x43, 0x53, 0x54, 0x31];

pub const KEY_SIZE_BYTES: usize = 32;
pub const NONCE_SIZE_BYTES: usize = 24;
pub const POLY1305_TAG_SIZE_BYTES: usize = 16;
pub const BLOB_ID_SIZE_BYTES: usize = 16;
pub const BLOB_ID_HEX_LENGTH: usize = 32;

pub const BLOB_HEADER_SIZE_BYTES: usize = 32;
pub const MANIFEST_HEADER_SIZE_BYTES: usize = 31;
pub const THUMB_HEADER_SIZE_BYTES: usize = 30;
pub const THUMB_HKDF_INFO: &str = "ciphersilo-thumb-v1";

/// 4 MiB plaintext chunk size (`0x00400000`).
pub const PLAINTEXT_CHUNK_SIZE_BYTES: u32 = 4 * 1024 * 1024;

/// 4 MiB + 16-byte Poly1305 tag per non-final chunk.
pub const ENCRYPTED_CHUNK_STRIDE_BYTES: u64 =
    PLAINTEXT_CHUNK_SIZE_BYTES as u64 + POLY1305_TAG_SIZE_BYTES as u64;

/// Header (32 B) + 2 full encrypted chunks (2 * 4,194,320 B) = 8,388,672 B (~8 MiB).
pub const SINGLE_PUT_MAX_ENCRYPTED_BYTES: u64 =
    BLOB_HEADER_SIZE_BYTES as u64 + 2 * ENCRYPTED_CHUNK_STRIDE_BYTES;

/// S3, Cloudflare R2, and Backblaze B2 minimum non-final multipart upload part size (5 MiB).
pub const S3_MULTIPART_MIN_PART_BYTES: u64 = 5 * 1024 * 1024;

/// Default number of encrypted chunks buffered per multipart part (~8 MiB >= 5 MiB).
pub const MULTIPART_CHUNKS_PER_PART: usize = 2;

pub const ARGON2_ALGORITHM: &str = "argon2id13";
pub const ARGON2_OPS_LIMIT: u32 = 3;
/// Memory limit stored in `vault.json` (bytes: 64 MiB).
pub const ARGON2_MEM_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
/// Memory limit in KiB as required by Rust `argon2::Params`.
pub const ARGON2_MEM_LIMIT_KIB: u32 = 64 * 1024;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const ARGON2_SALT_SIZE_BYTES: usize = 16;

pub const BIP39_WORD_COUNT: usize = 24;
pub const RECOVERY_KDF_ID: &str = "hkdf-sha256-bip39-entropy-v1";

pub const VAULT_METADATA_KEY: &str = "vault.json";
pub const BLOBS_PREFIX: &str = "blobs/";
pub const THUMBS_PREFIX: &str = "thumbs/";
pub const SNAPSHOTS_PREFIX: &str = "manifests/snapshots/";
pub const JOURNALS_PREFIX: &str = "manifests/journals/";
pub const DEVICES_PREFIX: &str = "devices/";

/// Returns `true` if `blob_id` is exactly 32 lowercase ASCII hex characters.
pub fn is_valid_blob_id(blob_id: &str) -> bool {
    blob_id.len() == BLOB_ID_HEX_LENGTH
        && blob_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_device_id(device_id: &str) -> Result<(), CoreError> {
    if device_id.trim().is_empty() || device_id.contains('/') {
        return Err(CoreError::InvalidDeviceId);
    }
    Ok(())
}

/// Computes the number of encrypted chunks emitted for a file of `plain_size_bytes`.
///
/// A 0-byte file emits exactly 1 final chunk containing only the 16-byte Poly1305 tag.
pub fn compute_chunk_count(plain_size_bytes: u64) -> Result<u32, CoreError> {
    if plain_size_bytes == 0 {
        return Ok(1);
    }
    let chunk_size = u64::from(PLAINTEXT_CHUNK_SIZE_BYTES);
    let total = plain_size_bytes.div_ceil(chunk_size);
    u32::try_from(total).map_err(|_| CoreError::ChunkCountOverflow)
}

/// Computes the exact on-wire encrypted size of a `CSL1` blob for `plain_size_bytes`.
pub fn compute_encrypted_blob_size(plain_size_bytes: u64) -> Result<u64, CoreError> {
    let chunks = u64::from(compute_chunk_count(plain_size_bytes)?);
    let tag_bytes = chunks
        .checked_mul(POLY1305_TAG_SIZE_BYTES as u64)
        .ok_or(CoreError::ChunkCountOverflow)?;
    (BLOB_HEADER_SIZE_BYTES as u64)
        .checked_add(plain_size_bytes)
        .and_then(|v| v.checked_add(tag_bytes))
        .ok_or(CoreError::ChunkCountOverflow)
}

/// Returns `true` if a blob of `encrypted_size_bytes` fits in a single S3 `PUT` call.
pub fn should_use_single_put(encrypted_size_bytes: u64) -> Result<bool, CoreError> {
    let min_valid = (BLOB_HEADER_SIZE_BYTES + POLY1305_TAG_SIZE_BYTES) as u64;
    if encrypted_size_bytes < min_valid {
        return Err(CoreError::InvalidEncryptedSize(encrypted_size_bytes));
    }
    Ok(encrypted_size_bytes <= SINGLE_PUT_MAX_ENCRYPTED_BYTES)
}

/// Computes the inclusive HTTP byte range covering encrypted chunk `chunk_index`
/// inside a `CSL1` blob of `total_encrypted_size` bytes.
pub fn compute_chunk_byte_range(
    chunk_index: u64,
    total_encrypted_size: u64,
) -> Result<ByteRange, CoreError> {
    let min_valid = (BLOB_HEADER_SIZE_BYTES + POLY1305_TAG_SIZE_BYTES) as u64;
    if total_encrypted_size < min_valid {
        return Err(CoreError::InvalidEncryptedSize(total_encrypted_size));
    }
    let start = chunk_index
        .checked_mul(ENCRYPTED_CHUNK_STRIDE_BYTES)
        .and_then(|offset| (BLOB_HEADER_SIZE_BYTES as u64).checked_add(offset))
        .ok_or(CoreError::ChunkIndexOutOfBounds {
            chunk_index,
            total_size: total_encrypted_size,
        })?;
    if start >= total_encrypted_size {
        return Err(CoreError::ChunkIndexOutOfBounds {
            chunk_index,
            total_size: total_encrypted_size,
        });
    }
    let raw_end = start.saturating_add(ENCRYPTED_CHUNK_STRIDE_BYTES - 1);
    let end_inclusive = raw_end.min(total_encrypted_size - 1);
    Ok(ByteRange {
        start_inclusive: start,
        end_inclusive,
    })
}

/// Builds the opaque object key `blobs/<shard>/<blobId>.enc`.
pub fn blob_object_key(blob_id: &str) -> Result<String, CoreError> {
    if !is_valid_blob_id(blob_id) {
        return Err(CoreError::InvalidBlobId);
    }
    Ok(format!("{BLOBS_PREFIX}{}/{blob_id}.enc", &blob_id[..2]))
}

/// Builds the opaque object key `thumbs/<shard>/<blobId>.enc`.
pub fn thumb_object_key(blob_id: &str) -> Result<String, CoreError> {
    if !is_valid_blob_id(blob_id) {
        return Err(CoreError::InvalidBlobId);
    }
    Ok(format!("{THUMBS_PREFIX}{}/{blob_id}.enc", &blob_id[..2]))
}

/// Builds the per-device append-only journal object key with 12-digit zero-padded sequence.
pub fn journal_object_key(device_id: &str, sequence_number: u64) -> Result<String, CoreError> {
    validate_device_id(device_id)?;
    Ok(format!(
        "{JOURNALS_PREFIX}{device_id}/{sequence_number:012}.enc"
    ))
}

/// Builds the encrypted snapshot object key.
pub fn snapshot_object_key(timestamp_epoch_ms: u64, device_id: &str) -> Result<String, CoreError> {
    validate_device_id(device_id)?;
    Ok(format!(
        "{SNAPSHOTS_PREFIX}{timestamp_epoch_ms}-{device_id}.enc"
    ))
}

/// Builds the encrypted device profile object key.
pub fn device_profile_object_key(device_id: &str) -> Result<String, CoreError> {
    validate_device_id(device_id)?;
    Ok(format!("{DEVICES_PREFIX}{device_id}.enc"))
}

pub fn passphrase_wrap_ad(vault_id: &str) -> Vec<u8> {
    format!("ciphersilo:v1:mk-wrap:passphrase:{vault_id}").into_bytes()
}

pub fn recovery_wrap_ad(vault_id: &str) -> Vec<u8> {
    format!("ciphersilo:v1:mk-wrap:recovery:{vault_id}").into_bytes()
}

pub fn recovery_kek_info(vault_id: &str) -> Vec<u8> {
    format!("ciphersilo:v1:recovery-kek:{vault_id}").into_bytes()
}

pub fn file_dek_ad(file_id: &str, blob_id: &str) -> Vec<u8> {
    format!("ciphersilo:v1:dek:{file_id}:{blob_id}").into_bytes()
}

pub fn thumb_ad(blob_id: &str) -> Vec<u8> {
    format!("ciphersilo:v1:thumb:{blob_id}").into_bytes()
}
