//! Resumable `~8 MiB` S3 multipart uploader aggregating 2 encrypted `4 MiB` chunks per part.
//!
//! Ensures every non-final multipart part exceeds S3/R2/B2's `5 MiB` minimum (`EntityTooSmall`)
//! while keeping peak memory bounded to a single reusable `Zeroizing<Vec<u8>>` buffer.

use std::collections::BTreeMap;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

use crate::constants::{
    should_use_single_put, ENCRYPTED_CHUNK_STRIDE_BYTES, MULTIPART_CHUNKS_PER_PART,
    S3_MULTIPART_MIN_PART_BYTES, SINGLE_PUT_MAX_ENCRYPTED_BYTES,
};
use crate::error::CoreError;
use crate::models::{CompletedPart, ObjectMetadata};
use crate::storage::client::StorageProvider;

/// Maximum size of multipart part 1 (`header (32 B) + 2 encrypted chunks = 8,388,672 B`).
pub const FIRST_PART_MAX_BYTES: u64 = SINGLE_PUT_MAX_ENCRYPTED_BYTES;

/// Maximum size of multipart parts `2..N` (`2 encrypted chunks = 8,388,640 B`).
pub const NEXT_PART_MAX_BYTES: u64 =
    MULTIPART_CHUNKS_PER_PART as u64 * ENCRYPTED_CHUNK_STRIDE_BYTES;

/// Persisted checkpoint allowing an interrupted multipart upload to resume without
/// re-uploading already completed parts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartCheckpoint {
    pub upload_id: String,
    pub completed_parts: BTreeMap<u32, String>,
}

/// Listener notified as multipart upload state advances so callers can persist checkpoints.
#[async_trait]
pub trait MultipartCheckpointListener: Send + Sync {
    async fn on_upload_initiated(&self, upload_id: &str);
    async fn on_part_uploaded(&self, part_number: u32, etag: &str);
}

/// Streaming single-PUT / resumable multipart uploader for encrypted `CSL1` blobs.
#[derive(Debug, Default, Clone, Copy)]
pub struct ResumableMultipartUploader;

impl ResumableMultipartUploader {
    /// Computes exact part sizes for a multipart upload (`total_encrypted_size > 8,388,672`).
    ///
    /// Every non-final part is guaranteed to be `>= 5 MiB` (`S3_MULTIPART_MIN_PART_BYTES`).
    pub fn compute_part_sizes(total_encrypted_size: u64) -> Result<Vec<u64>, CoreError> {
        if total_encrypted_size <= FIRST_PART_MAX_BYTES {
            return Err(CoreError::InvalidEncryptedSize(total_encrypted_size));
        }

        let mut parts = Vec::new();
        parts.push(FIRST_PART_MAX_BYTES);

        let mut remaining = total_encrypted_size - FIRST_PART_MAX_BYTES;
        while remaining > NEXT_PART_MAX_BYTES {
            parts.push(NEXT_PART_MAX_BYTES);
            remaining -= NEXT_PART_MAX_BYTES;
        }
        parts.push(remaining);

        // Verify S3/R2/B2 non-final part minimum invariant.
        for &size in &parts[..parts.len() - 1] {
            if size < S3_MULTIPART_MIN_PART_BYTES {
                return Err(CoreError::MultipartPartTooSmall(format!(
                    "computed non-final part size {size} is below {S3_MULTIPART_MIN_PART_BYTES}"
                )));
            }
        }

        Ok(parts)
    }

    /// Uploads an encrypted blob from `reader`, using a single `PUT` for sizes
    /// `<= 8,388,672` bytes and a resumable multipart upload above that threshold.
    pub async fn upload_encrypted_blob<R: AsyncRead + Unpin + Send>(
        &self,
        storage: &dyn StorageProvider,
        key: &str,
        total_encrypted_size: u64,
        reader: &mut R,
        existing_checkpoint: Option<&MultipartCheckpoint>,
        listener: Option<&dyn MultipartCheckpointListener>,
    ) -> Result<ObjectMetadata, CoreError> {
        if should_use_single_put(total_encrypted_size)? {
            let mut buf = Zeroizing::new(vec![0u8; total_encrypted_size as usize]);
            read_exact_or_truncation(reader, &mut buf).await?;
            return storage
                .put_object(
                    key,
                    "application/octet-stream",
                    Bytes::copy_from_slice(&buf),
                )
                .await;
        }

        let part_sizes = Self::compute_part_sizes(total_encrypted_size)?;

        let (upload_id, mut completed_map) = match existing_checkpoint {
            Some(cp) if !cp.upload_id.is_empty() => {
                (cp.upload_id.clone(), cp.completed_parts.clone())
            }
            _ => {
                let id = storage
                    .initiate_multipart_upload(key, "application/octet-stream")
                    .await?;
                if let Some(l) = listener {
                    l.on_upload_initiated(&id).await;
                }
                (id, BTreeMap::new())
            }
        };

        let mut part_buf = Zeroizing::new(vec![0u8; FIRST_PART_MAX_BYTES as usize]);

        for (index, &part_size) in part_sizes.iter().enumerate() {
            let part_number = (index + 1) as u32;
            let slice = &mut part_buf[..part_size as usize];
            read_exact_or_truncation(reader, slice).await?;

            if completed_map.contains_key(&part_number) {
                continue;
            }

            let part = storage
                .upload_part(key, &upload_id, part_number, Bytes::copy_from_slice(slice))
                .await?;
            completed_map.insert(part.part_number, part.etag.clone());
            if let Some(l) = listener {
                l.on_part_uploaded(part.part_number, &part.etag).await;
            }
        }

        let completed_parts: Vec<CompletedPart> = completed_map
            .into_iter()
            .map(|(part_number, etag)| CompletedPart { part_number, etag })
            .collect();

        storage
            .complete_multipart_upload(key, &upload_id, &completed_parts)
            .await
    }
}

async fn read_exact_or_truncation<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), CoreError> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .await
            .map_err(|err| CoreError::Io(err.to_string()))?;
        if n == 0 {
            return Err(CoreError::UnexpectedTruncation);
        }
        filled += n;
    }
    Ok(())
}
