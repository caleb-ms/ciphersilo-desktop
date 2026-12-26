//! S3-compatible storage module (Milestone D2).
//!
//! Will implement `reqwest` (`rustls-tls`) + AWS SigV4 signing (unsigned `Range`,
//! `Accept-Encoding: identity`, zero conditional writes) and ~8 MiB multipart uploads.
