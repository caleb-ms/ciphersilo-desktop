//! Error types returned by `ciphersilo-core`.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid blobId: expected 32 lowercase hex characters")]
    InvalidBlobId,

    #[error("invalid deviceId: must be non-empty and must not contain '/'")]
    InvalidDeviceId,

    #[error("invalid encrypted blob size {0}: smaller than minimum valid CSL1 blob")]
    InvalidEncryptedSize(u64),

    #[error("chunk index {chunk_index} is out of bounds for encrypted size {total_size}")]
    ChunkIndexOutOfBounds { chunk_index: u64, total_size: u64 },

    #[error("file exceeds maximum supported chunk count")]
    ChunkCountOverflow,

    #[error("unsupported manifest record type byte: 0x{0:02x}")]
    UnknownRecordType(u8),
}
