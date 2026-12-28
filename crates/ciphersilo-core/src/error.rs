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

    #[error("invalid storage configuration: {0}")]
    InvalidConfig(String),

    #[error("device clock skew rejected by provider ({diagnostic_code})")]
    ClockSkew { diagnostic_code: String },

    #[error("bucket region mismatch ({diagnostic_code}): {message}")]
    RegionMismatch {
        message: String,
        diagnostic_code: String,
    },

    #[error("invalid storage credentials ({diagnostic_code}): {message}")]
    InvalidCredentials {
        message: String,
        diagnostic_code: String,
    },

    #[error("access denied by storage provider ({diagnostic_code}): {message}")]
    AccessDenied {
        message: String,
        diagnostic_code: String,
    },

    #[error("bucket not found ({diagnostic_code}): {message}")]
    BucketNotFound {
        message: String,
        diagnostic_code: String,
    },

    #[error("object not found: {0}")]
    ObjectNotFound(String),

    #[error("multipart part too small: {0}")]
    MultipartPartTooSmall(String),

    #[error("HTTP failure {status_code} ({provider_code:?}): {message}")]
    HttpFailure {
        status_code: u16,
        provider_code: Option<String>,
        message: String,
    },

    #[error("request timed out: {0}")]
    Timeout(String),

    #[error("TLS handshake failed: {0}")]
    TlsHandshakeFailure(String),

    #[error("storage unreachable / offline: {0}")]
    Offline(String),

    #[error("forbidden HTTP header policy violation: {0}")]
    ForbiddenHeader(String),

    #[error("XML parse error: {0}")]
    XmlParse(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("journal replay failed: {0}")]
    JournalReplayFailed(String),

    #[error("cannot remove the current device profile")]
    CannotRemoveCurrentDevice,

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("filesystem watcher error: {0}")]
    Watcher(String),

    #[error("a vault already exists in this bucket")]
    VaultAlreadyExists,

    #[error("no vault found in this bucket")]
    VaultNotFound,

    #[error("integrity check failed: {0}")]
    IntegrityCheckFailed(String),

    #[error("operation cancelled")]
    Cancelled,
}
