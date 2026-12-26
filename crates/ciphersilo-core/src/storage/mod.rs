//! S3-compatible storage layer for CipherSilo Desktop (Milestone D2).
//!
//! Pure Rust implementation using `reqwest` (`rustls-tls`) and AWS SigV4 with
//! unsigned `Range`, `Accept-Encoding: identity`, zero conditional writes,
//! XXE-safe XML parsing, usage ledger hooks, and resumable `~8 MiB` multipart uploads.

pub mod client;
pub mod multipart;
pub mod presets;
pub mod sigv4;
pub mod xml;

pub use client::{
    ByteStream, ClockFn, ObservedRequest, RequestObserver, S3StorageProvider, StorageProvider,
    UsageLedgerSink,
};
pub use multipart::{
    MultipartCheckpoint, MultipartCheckpointListener, ResumableMultipartUploader,
    FIRST_PART_MAX_BYTES, NEXT_PART_MAX_BYTES,
};
pub use presets::{BuiltS3Url, ProviderPresets, S3UrlBuilder};
pub use sigv4::{
    canonical_query_string, canonicalize_uri, format_amz_date, md5_base64, sha256_hex,
    sign_request, uri_encode, SignedRequestHeaders, EMPTY_PAYLOAD_SHA256, FORBIDDEN_SIGNED_HEADERS,
    SERVICE_S3, SIGV4_ALGORITHM, UNSIGNED_PAYLOAD,
};
pub use xml::S3XmlParser;
