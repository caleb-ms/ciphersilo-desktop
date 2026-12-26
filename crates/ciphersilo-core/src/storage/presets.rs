//! S3-compatible provider presets and canonical URL construction.
//!
//! Matches `docs/PARITY_SPEC.md` Section 5 and Android `ProviderPresets.kt`.

use url::Url;

use crate::error::CoreError;
use crate::models::{AddressingStyle, BucketConfig, ProviderPreset, StorageCredentials};
use crate::storage::sigv4::{canonical_query_string, uri_encode};

const DEFAULT_B2_REGION: &str = "us-west-004";
const DEFAULT_CUSTOM_REGION: &str = "us-east-1";

/// Factory helpers for supported S3-compatible storage providers.
pub struct ProviderPresets;

impl ProviderPresets {
    /// Configures Cloudflare R2 (`https://<accountId>.r2.cloudflarestorage.com`, region `"auto"`, `PathStyle`).
    pub fn cloudflare_r2(
        account_id: &str,
        bucket_name: &str,
        credentials: StorageCredentials,
    ) -> Result<BucketConfig, CoreError> {
        let account = account_id.trim();
        let bucket = validate_bucket_name(bucket_name)?;
        if account.is_empty()
            || account.contains('/')
            || account.contains('?')
            || account.contains('#')
            || account.chars().any(char::is_whitespace)
        {
            return Err(CoreError::InvalidConfig(
                "Cloudflare R2 account ID must be non-empty and valid".to_owned(),
            ));
        }

        Ok(BucketConfig {
            preset: ProviderPreset::CloudflareR2,
            endpoint_url: format!("https://{account}.r2.cloudflarestorage.com"),
            bucket_name: bucket,
            region: "auto".to_owned(),
            addressing_style: AddressingStyle::PathStyle,
            credentials,
        })
    }

    /// Configures AWS S3 (`https://s3.<region>.amazonaws.com`, `VirtualHosted`).
    pub fn aws_s3(
        region: &str,
        bucket_name: &str,
        credentials: StorageCredentials,
    ) -> Result<BucketConfig, CoreError> {
        let reg = region.trim();
        let bucket = validate_bucket_name(bucket_name)?;
        if reg.is_empty()
            || reg.contains('/')
            || reg.contains('?')
            || reg.contains('#')
            || reg.chars().any(char::is_whitespace)
        {
            return Err(CoreError::InvalidConfig(
                "AWS S3 region must be non-empty and valid".to_owned(),
            ));
        }

        Ok(BucketConfig {
            preset: ProviderPreset::AwsS3,
            endpoint_url: format!("https://s3.{reg}.amazonaws.com"),
            bucket_name: bucket,
            region: reg.to_owned(),
            addressing_style: AddressingStyle::VirtualHosted,
            credentials,
        })
    }

    /// Configures Backblaze B2, extracting the region from `s3.<region>.backblazeb2.com`
    /// (case-insensitive) with fallback to `"us-west-004"`.
    pub fn backblaze_b2(
        endpoint_url: &str,
        bucket_name: &str,
        credentials: StorageCredentials,
        addressing_style: AddressingStyle,
    ) -> Result<BucketConfig, CoreError> {
        let parsed = parse_and_validate_endpoint(endpoint_url)?;
        let bucket = validate_bucket_name(bucket_name)?;
        let host = parsed.host_str().unwrap_or_default();
        let region = extract_b2_region(host).unwrap_or_else(|| DEFAULT_B2_REGION.to_owned());

        Ok(BucketConfig {
            preset: ProviderPreset::BackblazeB2,
            endpoint_url: normalize_endpoint_string(endpoint_url),
            bucket_name: bucket,
            region,
            addressing_style,
            credentials,
        })
    }

    /// Configures a custom S3-compatible endpoint (e.g., MinIO, Wasabi, Ceph).
    /// Empty `region` defaults to `"us-east-1"`.
    pub fn custom_s3(
        endpoint_url: &str,
        bucket_name: &str,
        region: &str,
        addressing_style: AddressingStyle,
        credentials: StorageCredentials,
    ) -> Result<BucketConfig, CoreError> {
        let _ = parse_and_validate_endpoint(endpoint_url)?;
        let bucket = validate_bucket_name(bucket_name)?;
        let trimmed_region = region.trim();
        let resolved_region = if trimmed_region.is_empty() {
            DEFAULT_CUSTOM_REGION.to_owned()
        } else {
            trimmed_region.to_owned()
        };

        Ok(BucketConfig {
            preset: ProviderPreset::CustomS3,
            endpoint_url: normalize_endpoint_string(endpoint_url),
            bucket_name: bucket,
            region: resolved_region,
            addressing_style,
            credentials,
        })
    }
}

/// URL components produced by [`S3UrlBuilder::build_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltS3Url {
    pub full_url: String,
    pub host_header: String,
    /// Unencoded canonical URI path suitable for passing directly to `sigv4::sign_request`.
    pub canonical_path: String,
}

/// Constructs HTTP URLs, `Host` headers, and canonical paths for S3 requests.
pub struct S3UrlBuilder;

impl S3UrlBuilder {
    /// Builds the request URL, `Host` header (omitting default ports 80/443 and preserving
    /// non-default ports such as `:9000`), and raw canonical path preserving any endpoint base path.
    pub fn build_url(
        config: &BucketConfig,
        key: &str,
        query_params: &[(String, String)],
    ) -> Result<BuiltS3Url, CoreError> {
        let parsed = parse_and_validate_endpoint(&config.endpoint_url)?;
        let bucket = validate_bucket_name(&config.bucket_name)?;
        let scheme = parsed.scheme();
        let base_host = parsed
            .host_str()
            .ok_or_else(|| CoreError::InvalidConfig("endpoint URL is missing host".to_owned()))?;

        let port_suffix = match parsed.port() {
            Some(port) if !is_default_port(scheme, port) => format!(":{port}"),
            _ => String::new(),
        };

        let host_header = match config.addressing_style {
            AddressingStyle::PathStyle => format!("{base_host}{port_suffix}"),
            AddressingStyle::VirtualHosted => format!("{bucket}.{base_host}{port_suffix}"),
        };

        let mut raw_segments: Vec<&str> = parsed
            .path()
            .split('/')
            .filter(|seg| !seg.is_empty())
            .collect();

        if config.addressing_style == AddressingStyle::PathStyle {
            raw_segments.push(&bucket);
        }

        let trimmed_key = key.trim_start_matches('/');
        let key_has_trailing_slash = !trimmed_key.is_empty() && trimmed_key.ends_with('/');
        if !trimmed_key.is_empty() {
            for seg in trimmed_key.split('/') {
                if !seg.is_empty() {
                    raw_segments.push(seg);
                }
            }
        }

        let (canonical_path, encoded_path) = if raw_segments.is_empty() {
            ("/".to_owned(), "/".to_owned())
        } else {
            let mut raw_path = String::new();
            let mut enc_path = String::new();
            for seg in &raw_segments {
                raw_path.push('/');
                raw_path.push_str(seg);
                enc_path.push('/');
                enc_path.push_str(&uri_encode(seg, true));
            }
            if key_has_trailing_slash {
                raw_path.push('/');
                enc_path.push('/');
            }
            (raw_path, enc_path)
        };

        let query_string = canonical_query_string(query_params);
        let full_url = if query_string.is_empty() {
            format!("{scheme}://{host_header}{encoded_path}")
        } else {
            format!("{scheme}://{host_header}{encoded_path}?{query_string}")
        };

        Ok(BuiltS3Url {
            full_url,
            host_header,
            canonical_path,
        })
    }
}

fn validate_bucket_name(bucket_name: &str) -> Result<String, CoreError> {
    let trimmed = bucket_name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(CoreError::InvalidConfig(
            "bucket name must be non-empty and must not contain '/', '?', '#', or whitespace"
                .to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn parse_and_validate_endpoint(endpoint_url: &str) -> Result<Url, CoreError> {
    let trimmed = endpoint_url.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidConfig(
            "endpoint URL must be non-empty".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| CoreError::InvalidConfig(format!("invalid endpoint URL: {err}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(CoreError::InvalidConfig(format!(
                "unsupported endpoint scheme '{other}': expected http or https"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(CoreError::InvalidConfig(
            "endpoint URL must include a host".to_owned(),
        ));
    }
    Ok(parsed)
}

fn normalize_endpoint_string(endpoint_url: &str) -> String {
    endpoint_url.trim().trim_end_matches('/').to_owned()
}

fn is_default_port(scheme: &str, port: u16) -> bool {
    (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
}

fn extract_b2_region(host: &str) -> Option<String> {
    let lower = host.to_ascii_lowercase();
    let region = lower
        .strip_prefix("s3.")
        .and_then(|rest| rest.strip_suffix(".backblazeb2.com"))?;
    if region.is_empty() || region.contains('.') {
        None
    } else {
        Some(region.to_owned())
    }
}
