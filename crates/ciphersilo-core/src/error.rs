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

    #[error("wrong passphrase or recovery key")]
    WrongPassphraseOrKey,

    #[error("invalid 24-word BIP39 recovery mnemonic")]
    InvalidMnemonic,

    #[error("malformed header or envelope")]
    MalformedHeader,

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("unexpected end of encrypted stream")]
    UnexpectedTruncation,

    #[error("unsupported vault format version: {0}")]
    UnsupportedVaultVersion(u32),

    #[error("invalid Argon2id parameters: {0}")]
    InvalidArgon2Params(String),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("internal crypto error: {0}")]
    Internal(String),
}
