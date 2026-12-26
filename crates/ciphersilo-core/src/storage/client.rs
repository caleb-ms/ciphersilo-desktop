//! Pure Rust S3-compatible HTTP storage client backed by `reqwest` (`rustls-tls`)
//! and AWS Signature Version 4.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::Stream;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Response};
use uuid::Uuid;

use crate::constants::VAULT_METADATA_KEY;
use crate::error::CoreError;
use crate::models::{
    BucketConfig, ByteRange, CompletedPart, ConnectionProbeResult, ObjectListPage, ObjectMetadata,
    OperationClass, StorageOpType, UsageLedgerEvent,
};
use crate::storage::presets::{parse_and_validate_endpoint, S3UrlBuilder};
use crate::storage::sigv4::{
    md5_base64, sha256_hex, sign_request, EMPTY_PAYLOAD_SHA256, FORBIDDEN_SIGNED_HEADERS,
    SERVICE_S3, UNSIGNED_PAYLOAD,
};
use crate::storage::xml::{normalize_etag, S3XmlParser};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const DELETE_OBJECTS_MAX_BATCH: usize = 1000;

/// Streaming byte sequence returned by object download operations.
pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, CoreError>> + Send>>;

/// Callback receiving a [`UsageLedgerEvent`] for every storage operation.
pub type UsageLedgerSink = Arc<dyn Fn(UsageLedgerEvent) + Send + Sync>;

/// Snapshot of an outgoing HTTP request observed before dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// Optional observer hook invoked after header guardrails and before wire dispatch.
pub type RequestObserver = Arc<dyn Fn(&ObservedRequest) + Send + Sync>;

/// Injectable UTC clock function for deterministic signing and usage timestamps.
pub type ClockFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Abstract S3-compatible object storage provider.
#[async_trait]
pub trait StorageProvider: Send + Sync {
    async fn probe_bucket(&self) -> Result<ConnectionProbeResult, CoreError>;
    async fn head_object(&self, key: &str) -> Result<Option<ObjectMetadata>, CoreError>;
    async fn list_objects(
        &self,
        prefix: &str,
        max_keys: u32,
        continuation_token: Option<&str>,
    ) -> Result<ObjectListPage, CoreError>;
    async fn get_object(&self, key: &str) -> Result<Vec<u8>, CoreError>;
    async fn get_object_stream(&self, key: &str) -> Result<ByteStream, CoreError>;
    async fn get_object_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, CoreError>;
    async fn get_object_range_stream(
        &self,
        key: &str,
        range: ByteRange,
    ) -> Result<ByteStream, CoreError>;
    async fn put_object(
        &self,
        key: &str,
        content_type: &str,
        body: Bytes,
    ) -> Result<ObjectMetadata, CoreError>;
    async fn initiate_multipart_upload(
        &self,
        key: &str,
        content_type: &str,
    ) -> Result<String, CoreError>;
    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<CompletedPart, CoreError>;
    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<ObjectMetadata, CoreError>;
    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), CoreError>;
    async fn delete_object(&self, key: &str) -> Result<(), CoreError>;
    async fn delete_objects(&self, keys: &[String]) -> Result<Vec<String>, CoreError>;
}

/// Concrete `reqwest` (`rustls-tls`) + AWS SigV4 implementation of [`StorageProvider`].
pub struct S3StorageProvider {
    config: BucketConfig,
    client: Client,
    usage_sink: Option<UsageLedgerSink>,
    observer: Option<RequestObserver>,
    clock: ClockFn,
    source_tag: String,
}

impl S3StorageProvider {
    /// Creates a new S3 storage provider using `rustls-tls` (zero OpenSSL dependencies).
    pub fn new(config: BucketConfig) -> Result<Self, CoreError> {
        let _ = parse_and_validate_endpoint(&config.endpoint_url)?;
        let client = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|err| {
                CoreError::InvalidConfig(format!("failed to build HTTP client: {err}"))
            })?;

        Ok(Self {
            config,
            client,
            usage_sink: None,
            observer: None,
            clock: Arc::new(Utc::now),
            source_tag: "storage".to_owned(),
        })
    }

    pub fn with_usage_sink(mut self, sink: UsageLedgerSink) -> Self {
        self.usage_sink = Some(sink);
        self
    }

    pub fn with_observer(mut self, observer: RequestObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_source_tag(mut self, source_tag: impl Into<String>) -> Self {
        self.source_tag = source_tag.into();
        self
    }

    pub fn config(&self) -> &BucketConfig {
        &self.config
    }

    fn emit_usage(&self, op_type: StorageOpType, bytes_up: u64, bytes_down: u64) {
        if let Some(sink) = &self.usage_sink {
            sink(UsageLedgerEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_epoch_ms: (self.clock)().timestamp_millis(),
                op_type,
                op_class: operation_class(op_type),
                bytes_up,
                bytes_down,
                source_tag: self.source_tag.clone(),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed(
        &self,
        method: Method,
        key: &str,
        query_params: &[(String, String)],
        signed_extra_headers: Vec<(String, String)>,
        unsigned_headers: Vec<(String, String)>,
        payload_hash: &str,
        body: Option<Bytes>,
    ) -> Result<Response, CoreError> {
        let built = S3UrlBuilder::build_url(&self.config, key, query_params)?;

        let mut headers_to_sign = Vec::with_capacity(signed_extra_headers.len() + 1);
        headers_to_sign.push(("host".to_owned(), built.host_header.clone()));
        headers_to_sign.extend(signed_extra_headers);

        let now = (self.clock)();
        let signed = sign_request(
            method.as_str(),
            &built.canonical_path,
            query_params,
            &headers_to_sign,
            payload_hash,
            &self.config.credentials,
            &self.config.region,
            SERVICE_S3,
            now,
        );

        let mut wire_headers = headers_to_sign;
        wire_headers.push(("x-amz-date".to_owned(), signed.amz_date));
        wire_headers.push(("x-amz-content-sha256".to_owned(), signed.content_sha256));
        if let Some(token) = self.config.credentials.session_token.as_deref() {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                wire_headers.push(("x-amz-security-token".to_owned(), trimmed.to_owned()));
            }
        }
        wire_headers.push(("authorization".to_owned(), signed.authorization));
        wire_headers.extend(unsigned_headers);

        enforce_wire_guardrails(&wire_headers)?;

        if let Some(observer) = &self.observer {
            observer(&ObservedRequest {
                method: method.as_str().to_owned(),
                url: built.full_url.clone(),
                headers: wire_headers.clone(),
            });
        }

        let mut header_map = HeaderMap::new();
        for (name, value) in &wire_headers {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                CoreError::InvalidConfig(format!("invalid header name '{name}': {err}"))
            })?;
            let header_value = HeaderValue::from_str(value).map_err(|err| {
                CoreError::InvalidConfig(format!("invalid header value for '{name}': {err}"))
            })?;
            header_map.insert(header_name, header_value);
        }

        let mut request = self
            .client
            .request(method, &built.full_url)
            .headers(header_map);
        if let Some(payload) = body {
            request = request.body(payload);
        }

        request.send().await.map_err(map_reqwest_error)
    }

    async fn read_body_bytes(response: Response) -> Result<Bytes, CoreError> {
        response.bytes().await.map_err(map_reqwest_error)
    }

    fn wrap_stream(&self, response: Response, op_type: StorageOpType) -> ByteStream {
        let timestamp_epoch_ms = (self.clock)().timestamp_millis();
        Box::pin(CountingByteStream {
            inner: Box::pin(response.bytes_stream()),
            bytes_down: 0,
            emitted: false,
            sink: self.usage_sink.clone(),
            op_type,
            timestamp_epoch_ms,
            source_tag: self.source_tag.clone(),
        })
    }
}

#[async_trait]
impl StorageProvider for S3StorageProvider {
    async fn probe_bucket(&self) -> Result<ConnectionProbeResult, CoreError> {
        if self.head_object(VAULT_METADATA_KEY).await?.is_some() {
            return Ok(ConnectionProbeResult {
                bucket_reachable: true,
                existing_vault_detected: true,
            });
        }
        // `HEAD` on a missing bucket returns 404 without XML; confirm bucket existence via ListObjectsV2.
        let _ = self.list_objects("", 1, None).await?;
        Ok(ConnectionProbeResult {
            bucket_reachable: true,
            existing_vault_detected: false,
        })
    }

    async fn head_object(&self, key: &str) -> Result<Option<ObjectMetadata>, CoreError> {
        let response = self
            .send_signed(
                Method::HEAD,
                key,
                &[],
                Vec::new(),
                Vec::new(),
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        self.emit_usage(StorageOpType::HeadObject, 0, 0);

        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(map_http_error(status, "", "HeadObject"));
        }

        let headers = response.headers();
        let content_length = headers
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let etag = headers
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_etag);
        let last_modified_epoch_ms = headers
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| DateTime::parse_from_rfc2822(s).ok())
            .map(|dt| dt.timestamp_millis());

        Ok(Some(ObjectMetadata {
            key: key.to_owned(),
            content_length,
            etag,
            last_modified_epoch_ms,
        }))
    }

    async fn list_objects(
        &self,
        prefix: &str,
        max_keys: u32,
        continuation_token: Option<&str>,
    ) -> Result<ObjectListPage, CoreError> {
        let mut query = vec![
            ("list-type".to_owned(), "2".to_owned()),
            ("max-keys".to_owned(), max_keys.to_string()),
        ];
        if !prefix.is_empty() {
            query.push(("prefix".to_owned(), prefix.to_owned()));
        }
        if let Some(token) = continuation_token {
            query.push(("continuation-token".to_owned(), token.to_owned()));
        }

        let response = self
            .send_signed(
                Method::GET,
                "",
                &query,
                Vec::new(),
                Vec::new(),
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        let bytes = Self::read_body_bytes(response).await?;
        self.emit_usage(StorageOpType::ListObjectsV2, 0, bytes.len() as u64);

        let text = String::from_utf8_lossy(&bytes);
        if !(200..300).contains(&status) {
            return Err(map_http_error(status, &text, "ListObjectsV2"));
        }

        S3XmlParser::parse_list_objects_v2(&text)
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, CoreError> {
        let response = self
            .send_signed(
                Method::GET,
                key,
                &[],
                Vec::new(),
                Vec::new(),
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        let bytes = Self::read_body_bytes(response).await?;
        self.emit_usage(StorageOpType::GetObject, 0, bytes.len() as u64);

        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&bytes);
            return Err(map_http_error(status, &text, "GetObject"));
        }

        Ok(bytes.to_vec())
    }

    async fn get_object_stream(&self, key: &str) -> Result<ByteStream, CoreError> {
        let response = self
            .send_signed(
                Method::GET,
                key,
                &[],
                Vec::new(),
                Vec::new(),
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let bytes = Self::read_body_bytes(response).await?;
            self.emit_usage(StorageOpType::GetObject, 0, bytes.len() as u64);
            let text = String::from_utf8_lossy(&bytes);
            return Err(map_http_error(status, &text, "GetObject"));
        }

        Ok(self.wrap_stream(response, StorageOpType::GetObject))
    }

    async fn get_object_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, CoreError> {
        let unsigned_headers = vec![
            ("range".to_owned(), range.to_header_value()),
            ("accept-encoding".to_owned(), "identity".to_owned()),
        ];
        let response = self
            .send_signed(
                Method::GET,
                key,
                &[],
                Vec::new(),
                unsigned_headers,
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        let bytes = Self::read_body_bytes(response).await?;
        self.emit_usage(StorageOpType::GetRange, 0, bytes.len() as u64);

        if status == 206 {
            return Ok(bytes.to_vec());
        }
        if status == 200 || status == 416 {
            return Err(CoreError::HttpFailure {
                status_code: status,
                provider_code: Some("RangeNotSupported".to_owned()),
                message: format!("expected HTTP 206 for ranged GET on '{key}', got HTTP {status}"),
            });
        }
        let text = String::from_utf8_lossy(&bytes);
        Err(map_http_error(status, &text, "GetRange"))
    }

    async fn get_object_range_stream(
        &self,
        key: &str,
        range: ByteRange,
    ) -> Result<ByteStream, CoreError> {
        let unsigned_headers = vec![
            ("range".to_owned(), range.to_header_value()),
            ("accept-encoding".to_owned(), "identity".to_owned()),
        ];
        let response = self
            .send_signed(
                Method::GET,
                key,
                &[],
                Vec::new(),
                unsigned_headers,
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        if status == 206 {
            return Ok(self.wrap_stream(response, StorageOpType::GetRange));
        }
        let bytes = Self::read_body_bytes(response).await?;
        self.emit_usage(StorageOpType::GetRange, 0, bytes.len() as u64);
        if status == 200 || status == 416 {
            return Err(CoreError::HttpFailure {
                status_code: status,
                provider_code: Some("RangeNotSupported".to_owned()),
                message: format!(
                    "expected HTTP 206 for ranged GET stream on '{key}', got HTTP {status}"
                ),
            });
        }
        let text = String::from_utf8_lossy(&bytes);
        Err(map_http_error(status, &text, "GetRange"))
    }

    async fn put_object(
        &self,
        key: &str,
        content_type: &str,
        body: Bytes,
    ) -> Result<ObjectMetadata, CoreError> {
        let content_length = body.len() as u64;
        let headers = vec![
            ("content-type".to_owned(), content_type.to_owned()),
            ("content-length".to_owned(), content_length.to_string()),
        ];
        let response = self
            .send_signed(
                Method::PUT,
                key,
                &[],
                headers,
                Vec::new(),
                UNSIGNED_PAYLOAD,
                Some(body),
            )
            .await?;
        let status = response.status().as_u16();
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_etag);

        if !(200..300).contains(&status) {
            let err_bytes = Self::read_body_bytes(response).await?;
            self.emit_usage(
                StorageOpType::PutObject,
                content_length,
                err_bytes.len() as u64,
            );
            let text = String::from_utf8_lossy(&err_bytes);
            return Err(map_http_error(status, &text, "PutObject"));
        }

        self.emit_usage(StorageOpType::PutObject, content_length, 0);
        Ok(ObjectMetadata {
            key: key.to_owned(),
            content_length,
            etag,
            last_modified_epoch_ms: None,
        })
    }

    async fn initiate_multipart_upload(
        &self,
        key: &str,
        content_type: &str,
    ) -> Result<String, CoreError> {
        let query = vec![("uploads".to_owned(), String::new())];
        let headers = vec![("content-type".to_owned(), content_type.to_owned())];
        let response = self
            .send_signed(
                Method::POST,
                key,
                &query,
                headers,
                Vec::new(),
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        let bytes = Self::read_body_bytes(response).await?;
        self.emit_usage(StorageOpType::InitMultipart, 0, bytes.len() as u64);

        let text = String::from_utf8_lossy(&bytes);
        if !(200..300).contains(&status) {
            return Err(map_http_error(status, &text, "InitiateMultipartUpload"));
        }

        S3XmlParser::parse_initiate_multipart_upload(&text)
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<CompletedPart, CoreError> {
        if !(1..=10_000).contains(&part_number) {
            return Err(CoreError::InvalidConfig(format!(
                "invalid multipart part number {part_number}: must be 1..=10000"
            )));
        }
        let content_length = body.len() as u64;
        let query = vec![
            ("partNumber".to_owned(), part_number.to_string()),
            ("uploadId".to_owned(), upload_id.to_owned()),
        ];
        let headers = vec![("content-length".to_owned(), content_length.to_string())];
        let response = self
            .send_signed(
                Method::PUT,
                key,
                &query,
                headers,
                Vec::new(),
                UNSIGNED_PAYLOAD,
                Some(body),
            )
            .await?;
        let status = response.status().as_u16();
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_etag);

        if !(200..300).contains(&status) {
            let err_bytes = Self::read_body_bytes(response).await?;
            self.emit_usage(
                StorageOpType::UploadPart,
                content_length,
                err_bytes.len() as u64,
            );
            let text = String::from_utf8_lossy(&err_bytes);
            return Err(map_http_error(status, &text, "UploadPart"));
        }

        self.emit_usage(StorageOpType::UploadPart, content_length, 0);
        let etag = etag.ok_or_else(|| CoreError::HttpFailure {
            status_code: status,
            provider_code: None,
            message: format!("UploadPart {part_number} succeeded without ETag header"),
        })?;
        Ok(CompletedPart { part_number, etag })
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<ObjectMetadata, CoreError> {
        let xml_body = S3XmlParser::build_complete_multipart_upload_xml(parts);
        let payload_hash = sha256_hex(&xml_body);
        let bytes_up = xml_body.len() as u64;
        let query = vec![("uploadId".to_owned(), upload_id.to_owned())];
        let headers = vec![
            ("content-type".to_owned(), "application/xml".to_owned()),
            ("content-length".to_owned(), bytes_up.to_string()),
        ];

        let response = self
            .send_signed(
                Method::POST,
                key,
                &query,
                headers,
                Vec::new(),
                &payload_hash,
                Some(Bytes::from(xml_body)),
            )
            .await?;
        let status = response.status().as_u16();
        let bytes = Self::read_body_bytes(response).await?;
        self.emit_usage(
            StorageOpType::CompleteMultipart,
            bytes_up,
            bytes.len() as u64,
        );

        let text = String::from_utf8_lossy(&bytes);
        if !(200..300).contains(&status) {
            return Err(map_http_error(status, &text, "CompleteMultipartUpload"));
        }

        // S3 may return HTTP 200 with an embedded `<Error>` XML body.
        let (embedded_code, _) = S3XmlParser::parse_error(&text);
        if embedded_code.is_some() {
            return Err(map_http_error(status, &text, "CompleteMultipartUpload"));
        }

        let etag = S3XmlParser::parse_complete_multipart_upload(&text);
        Ok(ObjectMetadata {
            key: key.to_owned(),
            content_length: 0,
            etag,
            last_modified_epoch_ms: None,
        })
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), CoreError> {
        let query = vec![("uploadId".to_owned(), upload_id.to_owned())];
        let response = self
            .send_signed(
                Method::DELETE,
                key,
                &query,
                Vec::new(),
                Vec::new(),
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        self.emit_usage(StorageOpType::AbortMultipart, 0, 0);

        if (200..300).contains(&status) || status == 404 {
            return Ok(());
        }
        let bytes = Self::read_body_bytes(response).await?;
        let text = String::from_utf8_lossy(&bytes);
        Err(map_http_error(status, &text, "AbortMultipartUpload"))
    }

    async fn delete_object(&self, key: &str) -> Result<(), CoreError> {
        let response = self
            .send_signed(
                Method::DELETE,
                key,
                &[],
                Vec::new(),
                Vec::new(),
                EMPTY_PAYLOAD_SHA256,
                None,
            )
            .await?;
        let status = response.status().as_u16();
        self.emit_usage(StorageOpType::DeleteObject, 0, 0);

        if (200..300).contains(&status) || status == 404 {
            return Ok(());
        }
        let bytes = Self::read_body_bytes(response).await?;
        let text = String::from_utf8_lossy(&bytes);
        Err(map_http_error(status, &text, "DeleteObject"))
    }

    async fn delete_objects(&self, keys: &[String]) -> Result<Vec<String>, CoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }

        let mut deleted_all = Vec::with_capacity(keys.len());
        let query = vec![("delete".to_owned(), String::new())];

        for chunk in keys.chunks(DELETE_OBJECTS_MAX_BATCH) {
            let xml_body = S3XmlParser::build_delete_objects_xml(chunk);
            let content_md5 = md5_base64(&xml_body);
            let payload_hash = sha256_hex(&xml_body);
            let bytes_up = xml_body.len() as u64;
            let headers = vec![
                ("content-type".to_owned(), "application/xml".to_owned()),
                ("content-md5".to_owned(), content_md5),
                ("content-length".to_owned(), bytes_up.to_string()),
            ];

            let response = self
                .send_signed(
                    Method::POST,
                    "",
                    &query,
                    headers,
                    Vec::new(),
                    &payload_hash,
                    Some(Bytes::from(xml_body)),
                )
                .await?;
            let status = response.status().as_u16();
            let bytes = Self::read_body_bytes(response).await?;
            self.emit_usage(
                StorageOpType::DeleteObjectsBatch,
                bytes_up,
                bytes.len() as u64,
            );

            let text = String::from_utf8_lossy(&bytes);
            if (200..300).contains(&status) {
                let batch_deleted = S3XmlParser::parse_delete_result(&text)?;
                deleted_all.extend(batch_deleted);
                continue;
            }

            let (provider_code, _) = S3XmlParser::parse_error(&text);
            let should_fallback = matches!(status, 400 | 405 | 501)
                || matches!(
                    provider_code.as_deref(),
                    Some("NotImplemented") | Some("InvalidRequest")
                );
            if should_fallback {
                for key in chunk {
                    self.delete_object(key).await?;
                    deleted_all.push(key.clone());
                }
                continue;
            }

            return Err(map_http_error(status, &text, "DeleteObjects"));
        }

        Ok(deleted_all)
    }
}

struct CountingByteStream {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    bytes_down: u64,
    emitted: bool,
    sink: Option<UsageLedgerSink>,
    op_type: StorageOpType,
    timestamp_epoch_ms: i64,
    source_tag: String,
}

impl CountingByteStream {
    fn emit_once(&mut self) {
        if self.emitted {
            return;
        }
        self.emitted = true;
        if let Some(sink) = &self.sink {
            sink(UsageLedgerEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_epoch_ms: self.timestamp_epoch_ms,
                op_type: self.op_type,
                op_class: operation_class(self.op_type),
                bytes_up: 0,
                bytes_down: self.bytes_down,
                source_tag: self.source_tag.clone(),
            });
        }
    }
}

impl Stream for CountingByteStream {
    type Item = Result<Bytes, CoreError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                self.bytes_down = self.bytes_down.saturating_add(chunk.len() as u64);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.emit_once();
                Poll::Ready(Some(Err(map_reqwest_error(err))))
            }
            Poll::Ready(None) => {
                self.emit_once();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for CountingByteStream {
    fn drop(&mut self) {
        self.emit_once();
    }
}

fn operation_class(op_type: StorageOpType) -> OperationClass {
    match op_type {
        StorageOpType::ListObjectsV2
        | StorageOpType::PutObject
        | StorageOpType::InitMultipart
        | StorageOpType::UploadPart
        | StorageOpType::CompleteMultipart => OperationClass::ClassA,
        StorageOpType::HeadObject | StorageOpType::GetObject | StorageOpType::GetRange => {
            OperationClass::ClassB
        }
        StorageOpType::AbortMultipart
        | StorageOpType::DeleteObject
        | StorageOpType::DeleteObjectsBatch => OperationClass::Free,
    }
}

fn enforce_wire_guardrails(headers: &[(String, String)]) -> Result<(), CoreError> {
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "if-match" || lower == "if-none-match" {
            return Err(CoreError::ForbiddenHeader(format!(
                "conditional write header '{lower}' is forbidden on S3 requests"
            )));
        }
        if lower == "authorization" {
            if let Some(signed_part) = value.split("SignedHeaders=").nth(1) {
                let signed_list = signed_part.split(',').next().unwrap_or_default();
                for signed_name in signed_list.split(';') {
                    let s = signed_name.trim().to_ascii_lowercase();
                    if FORBIDDEN_SIGNED_HEADERS.contains(&s.as_str()) {
                        return Err(CoreError::ForbiddenHeader(format!(
                            "forbidden header '{s}' found in SigV4 SignedHeaders"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn map_reqwest_error(err: reqwest::Error) -> CoreError {
    if err.is_timeout() {
        return CoreError::Timeout(err.to_string());
    }
    let detail = format!("{err:#}");
    let lower = detail.to_ascii_lowercase();
    if lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("webpki")
    {
        return CoreError::TlsHandshakeFailure(detail);
    }
    if err.is_connect() {
        return CoreError::Offline(detail);
    }
    CoreError::Io(detail)
}

fn map_http_error(status: u16, body: &str, operation: &str) -> CoreError {
    let (provider_code, provider_message) = S3XmlParser::parse_error(body);
    let message =
        provider_message.unwrap_or_else(|| format!("{operation} failed with HTTP {status}"));

    match provider_code.as_deref() {
        Some("RequestTimeTooSkewed") => CoreError::ClockSkew {
            diagnostic_code: "RequestTimeTooSkewed".to_owned(),
        },
        Some("AuthorizationHeaderMalformed") => CoreError::RegionMismatch {
            message,
            diagnostic_code: "AuthorizationHeaderMalformed".to_owned(),
        },
        Some("InvalidAccessKeyId") => CoreError::InvalidCredentials {
            message,
            diagnostic_code: "InvalidAccessKeyId".to_owned(),
        },
        Some("SignatureDoesNotMatch") => CoreError::InvalidCredentials {
            message,
            diagnostic_code: "SignatureDoesNotMatch".to_owned(),
        },
        Some("NoSuchBucket") => CoreError::BucketNotFound {
            message,
            diagnostic_code: "NoSuchBucket".to_owned(),
        },
        Some("EntityTooSmall") => CoreError::MultipartPartTooSmall(message),
        Some("AccessDenied") => CoreError::AccessDenied {
            message,
            diagnostic_code: "AccessDenied".to_owned(),
        },
        Some("NoSuchKey") if status == 404 => CoreError::ObjectNotFound(message),
        _ => match status {
            403 => CoreError::AccessDenied {
                message,
                diagnostic_code: provider_code.unwrap_or_else(|| "HTTP_403".to_owned()),
            },
            404 => CoreError::ObjectNotFound(message),
            _ => CoreError::HttpFailure {
                status_code: status,
                provider_code,
                message,
            },
        },
    }
}
