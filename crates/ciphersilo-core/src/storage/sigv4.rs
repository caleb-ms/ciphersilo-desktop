//! AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signer for S3-compatible storage.
//!
//! Enforces CipherSilo protocol invariants from `docs/PARITY_SPEC.md`:
//! - `range`, `if-match`, and `if-none-match` are NEVER included in `SignedHeaders`.
//! - URI canonicalization preserves `/` (`encode_slash = false`); query canonicalization
//!   encodes `/` (`encode_slash = true`) and sorts by `(encoded_key, encoded_value)`.
//! - Intermediate and derived signing keys are wrapped in `zeroize::Zeroizing`.
//! - `SignedRequestHeaders` redacts secrets in `Debug`.

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::models::StorageCredentials;

pub const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub const SERVICE_S3: &str = "s3";
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Headers that MUST NEVER be included in SigV4 `SignedHeaders`.
pub const FORBIDDEN_SIGNED_HEADERS: [&str; 3] = ["range", "if-match", "if-none-match"];

type HmacSha256 = Hmac<Sha256>;

/// SigV4 authentication headers and metadata produced by [`sign_request`].
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequestHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub signed_headers: String,
    pub signature: String,
    pub canonical_request: String,
}

impl fmt::Debug for SignedRequestHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequestHeaders")
            .field("authorization", &"<redacted>")
            .field("amz_date", &self.amz_date)
            .field("content_sha256", &self.content_sha256)
            .field("signed_headers", &self.signed_headers)
            .field("signature", &"<redacted>")
            .field("canonical_request", &"<redacted>")
            .finish()
    }
}

/// RFC 3986 percent-encoding matching AWS SigV4 rules.
///
/// Unreserved characters `A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~` are preserved.
/// `/` is preserved when `encode_slash` is `false` and encoded as `%2F` when `true`.
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved || (byte == b'/' && !encode_slash) {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Canonicalizes a raw URI path for SigV4 (`encode_slash = false`).
pub fn canonicalize_uri(raw_path: &str) -> String {
    if raw_path.is_empty() {
        return "/".to_owned();
    }
    if raw_path.starts_with('/') {
        uri_encode(raw_path, false)
    } else {
        let mut with_slash = String::with_capacity(raw_path.len() + 1);
        with_slash.push('/');
        with_slash.push_str(raw_path);
        uri_encode(&with_slash, false)
    }
}

/// Canonicalizes query parameters sorted by `(encoded_key, encoded_value)` with `encode_slash = true`.
pub fn canonical_query_string(query_params: &[(String, String)]) -> String {
    if query_params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Computes lowercase hex SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Computes standard RFC 4648 Base64-encoded MD5 digest (for S3 `Content-MD5`).
pub fn md5_base64(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(Md5::digest(bytes))
}

/// Formats a UTC timestamp into `(amz_date, date_stamp)` (`YYYYMMDDTHHMMSSZ`, `YYYYMMDD`).
pub fn format_amz_date(timestamp_utc: DateTime<Utc>) -> (String, String) {
    let amz_date = timestamp_utc.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = timestamp_utc.format("%Y%m%d").to_string();
    (amz_date, date_stamp)
}

fn normalize_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&result);
    out
}

/// Signs an S3 HTTP request using AWS Signature Version 4.
///
/// Any header in [`FORBIDDEN_SIGNED_HEADERS`] (`range`, `if-match`, `if-none-match`)
/// is unconditionally excluded from the canonical request and `SignedHeaders`.
#[allow(clippy::too_many_arguments)]
pub fn sign_request(
    method: &str,
    canonical_path: &str,
    query_params: &[(String, String)],
    headers: &[(String, String)],
    payload_hash: &str,
    credentials: &StorageCredentials,
    region: &str,
    service: &str,
    timestamp_utc: DateTime<Utc>,
) -> SignedRequestHeaders {
    let (amz_date, date_stamp) = format_amz_date(timestamp_utc);

    let mut canonical_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, value) in headers {
        let lower_key = key.trim().to_ascii_lowercase();
        if lower_key.is_empty() || FORBIDDEN_SIGNED_HEADERS.contains(&lower_key.as_str()) {
            continue;
        }
        canonical_map
            .entry(lower_key)
            .or_default()
            .push(normalize_header_value(value));
    }

    canonical_map.insert(
        "x-amz-content-sha256".to_owned(),
        vec![normalize_header_value(payload_hash)],
    );
    canonical_map.insert("x-amz-date".to_owned(), vec![amz_date.clone()]);

    if let Some(token) = credentials.session_token.as_deref() {
        let normalized = normalize_header_value(token);
        if !normalized.is_empty() {
            canonical_map.insert("x-amz-security-token".to_owned(), vec![normalized]);
        }
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(canonical_map.len());
    for (name, values) in &canonical_map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&values.join(","));
        canonical_headers.push('\n');
        signed_header_names.push(name.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_uri = canonicalize_uri(canonical_path);
    let canonical_query = canonical_query_string(query_params);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = Zeroizing::new(format!("AWS4{}", credentials.secret_access_key).into_bytes());
    let k_date = hmac_sha256(k_secret.as_slice(), date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_slice(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_slice(), service.as_bytes());
    let signing_key = hmac_sha256(k_service.as_slice(), b"aws4_request");

    let signature_bytes = hmac_sha256(signing_key.as_slice(), string_to_sign.as_bytes());
    let signature = hex::encode(*signature_bytes);

    let authorization = format!(
        "{SIGV4_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id
    );

    SignedRequestHeaders {
        authorization,
        amz_date,
        content_sha256: payload_hash.to_owned(),
        signed_headers,
        signature,
        canonical_request,
    }
}
