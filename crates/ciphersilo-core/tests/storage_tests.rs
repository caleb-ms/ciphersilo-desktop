//! Unit and local mock HTTP server tests for `ciphersilo_core::storage` (Milestone D2).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use ciphersilo_core::constants::{
    ENCRYPTED_CHUNK_STRIDE_BYTES, S3_MULTIPART_MIN_PART_BYTES, SINGLE_PUT_MAX_ENCRYPTED_BYTES,
};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::models::{
    AddressingStyle, ByteRange, CompletedPart, OperationClass, ProviderPreset, StorageCredentials,
    StorageOpType, UsageLedgerEvent,
};
use ciphersilo_core::storage::{
    md5_base64, sign_request, uri_encode, ObservedRequest, ProviderPresets,
    ResumableMultipartUploader, S3StorageProvider, S3UrlBuilder, S3XmlParser, StorageProvider,
    EMPTY_PAYLOAD_SHA256, FIRST_PART_MAX_BYTES, NEXT_PART_MAX_BYTES, SERVICE_S3,
};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn aws_test_credentials() -> StorageCredentials {
    StorageCredentials {
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        session_token: None,
    }
}

fn aws_test_timestamp() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2013-05-24T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

#[test]
fn aws_sigv4_vector_list_objects() {
    let signed = sign_request(
        "GET",
        "/",
        &[
            ("max-keys".to_owned(), "2".to_owned()),
            ("prefix".to_owned(), "J".to_owned()),
        ],
        &[(
            "host".to_owned(),
            "examplebucket.s3.amazonaws.com".to_owned(),
        )],
        EMPTY_PAYLOAD_SHA256,
        &aws_test_credentials(),
        "us-east-1",
        SERVICE_S3,
        aws_test_timestamp(),
    );
    assert_eq!(
        signed.signature,
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    );
    assert_eq!(signed.amz_date, "20130524T000000Z");
    assert_eq!(
        signed.signed_headers,
        "host;x-amz-content-sha256;x-amz-date"
    );
}

#[test]
fn aws_sigv4_vector_put_object() {
    let payload = b"Welcome to Amazon S3.";
    let payload_hash = ciphersilo_core::storage::sha256_hex(payload);
    let signed = sign_request(
        "PUT",
        "/test$file.text",
        &[],
        &[
            (
                "host".to_owned(),
                "examplebucket.s3.amazonaws.com".to_owned(),
            ),
            (
                "date".to_owned(),
                "Fri, 24 May 2013 00:00:00 GMT".to_owned(),
            ),
            (
                "x-amz-storage-class".to_owned(),
                "REDUCED_REDUNDANCY".to_owned(),
            ),
        ],
        &payload_hash,
        &aws_test_credentials(),
        "us-east-1",
        SERVICE_S3,
        aws_test_timestamp(),
    );
    assert_eq!(
        signed.signature,
        "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
    );
    assert!(signed.canonical_request.contains("/test%24file.text\n"));
}

#[test]
fn aws_sigv4_vector_get_bucket_lifecycle() {
    let signed = sign_request(
        "GET",
        "/",
        &[("lifecycle".to_owned(), String::new())],
        &[(
            "host".to_owned(),
            "examplebucket.s3.amazonaws.com".to_owned(),
        )],
        EMPTY_PAYLOAD_SHA256,
        &aws_test_credentials(),
        "us-east-1",
        SERVICE_S3,
        aws_test_timestamp(),
    );
    assert_eq!(
        signed.signature,
        "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
    );
}

#[test]
fn sigv4_excludes_forbidden_headers_and_redacts_debug() {
    let mut creds = aws_test_credentials();
    creds.session_token = Some("SECRET_SESSION_TOKEN_VALUE".to_owned());

    let signed = sign_request(
        "GET",
        "/blobs/aa/obj.enc",
        &[],
        &[
            ("Host".to_owned(), "bucket.example.com".to_owned()),
            ("Range".to_owned(), "bytes=0-100".to_owned()),
            ("If-Match".to_owned(), "\"abc\"".to_owned()),
            ("IF-NONE-MATCH".to_owned(), "*".to_owned()),
            ("x-custom".to_owned(), "  foo   \t  bar  ".to_owned()),
        ],
        EMPTY_PAYLOAD_SHA256,
        &creds,
        "auto",
        SERVICE_S3,
        aws_test_timestamp(),
    );

    let signed_set: Vec<&str> = signed.signed_headers.split(';').collect();
    assert!(!signed_set.contains(&"range"));
    assert!(!signed_set.contains(&"if-match"));
    assert!(!signed_set.contains(&"if-none-match"));
    assert!(signed_set.contains(&"x-amz-security-token"));
    assert!(signed.canonical_request.contains("x-custom:foo bar\n"));

    let dbg = format!("{signed:?}");
    assert!(!dbg.contains(&signed.signature));
    assert!(!dbg.contains(&signed.authorization));
    assert!(!dbg.contains("SECRET_SESSION_TOKEN_VALUE"));
    assert!(!dbg.contains("AKIAIOSFODNN7EXAMPLE"));
}

#[test]
fn uri_encode_handles_slashes_and_reserved_bytes() {
    assert_eq!(uri_encode("a/b c$d~e-f_g.h", false), "a/b%20c%24d~e-f_g.h");
    assert_eq!(uri_encode("a/b+c=d", true), "a%2Fb%2Bc%3Dd");
}

#[test]
fn byte_range_helpers_work() {
    let range = ByteRange {
        start_inclusive: 32,
        end_inclusive: 4_194_351,
    };
    assert_eq!(range.length(), ENCRYPTED_CHUNK_STRIDE_BYTES);
    assert_eq!(range.to_header_value(), "bytes=32-4194351");
}

#[test]
fn provider_presets_and_url_builder() {
    let creds = aws_test_credentials();

    let r2 = ProviderPresets::cloudflare_r2("acct123", "my-vault", creds.clone()).unwrap();
    assert_eq!(r2.preset, ProviderPreset::CloudflareR2);
    assert_eq!(r2.region, "auto");
    assert_eq!(r2.addressing_style, AddressingStyle::PathStyle);
    let r2_url = S3UrlBuilder::build_url(&r2, "blobs/01/abc.enc", &[]).unwrap();
    assert_eq!(
        r2_url.full_url,
        "https://acct123.r2.cloudflarestorage.com/my-vault/blobs/01/abc.enc"
    );
    assert_eq!(r2_url.host_header, "acct123.r2.cloudflarestorage.com");
    assert_eq!(r2_url.canonical_path, "/my-vault/blobs/01/abc.enc");

    let s3 = ProviderPresets::aws_s3("eu-central-1", "my-vault", creds.clone()).unwrap();
    assert_eq!(s3.preset, ProviderPreset::AwsS3);
    assert_eq!(s3.addressing_style, AddressingStyle::VirtualHosted);
    let s3_url = S3UrlBuilder::build_url(&s3, "test$file.text", &[]).unwrap();
    assert_eq!(
        s3_url.full_url,
        "https://my-vault.s3.eu-central-1.amazonaws.com/test%24file.text"
    );
    assert_eq!(s3_url.host_header, "my-vault.s3.eu-central-1.amazonaws.com");
    assert_eq!(s3_url.canonical_path, "/test$file.text");

    let b2 = ProviderPresets::backblaze_b2(
        "https://S3.EU-CENTRAL-003.BackblazeB2.com:443/",
        "b2-bucket",
        creds.clone(),
        AddressingStyle::VirtualHosted,
    )
    .unwrap();
    assert_eq!(b2.region, "eu-central-003");
    let b2_url = S3UrlBuilder::build_url(&b2, "vault.json", &[]).unwrap();
    assert_eq!(
        b2_url.host_header,
        "b2-bucket.s3.eu-central-003.backblazeb2.com"
    );

    let b2_fallback = ProviderPresets::backblaze_b2(
        "https://custom-proxy.example.com",
        "b2-bucket",
        creds.clone(),
        AddressingStyle::PathStyle,
    )
    .unwrap();
    assert_eq!(b2_fallback.region, "us-west-004");

    let minio = ProviderPresets::custom_s3(
        "http://127.0.0.1:9000/s3-prefix/",
        "local-vault",
        "",
        AddressingStyle::PathStyle,
        creds,
    )
    .unwrap();
    assert_eq!(minio.region, "us-east-1");
    let minio_url = S3UrlBuilder::build_url(
        &minio,
        "manifests/journals/dev/000000000001.enc",
        &[
            ("prefix".to_owned(), "manifests/".to_owned()),
            ("list-type".to_owned(), "2".to_owned()),
        ],
    )
    .unwrap();
    assert_eq!(minio_url.host_header, "127.0.0.1:9000");
    assert_eq!(
        minio_url.canonical_path,
        "/s3-prefix/local-vault/manifests/journals/dev/000000000001.enc"
    );
    assert_eq!(
        minio_url.full_url,
        "http://127.0.0.1:9000/s3-prefix/local-vault/manifests/journals/dev/000000000001.enc?list-type=2&prefix=manifests%2F"
    );

    let http_80 = ProviderPresets::custom_s3(
        "http://storage.local:80",
        "bkt",
        "us-west-2",
        AddressingStyle::PathStyle,
        aws_test_credentials(),
    )
    .unwrap();
    let url_80 = S3UrlBuilder::build_url(&http_80, "", &[]).unwrap();
    assert_eq!(url_80.host_header, "storage.local");
    assert_eq!(url_80.full_url, "http://storage.local/bkt");
}

#[test]
fn xml_parser_handles_s3_payloads_escaping_and_xxe() {
    let list_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok+1/2=3</NextContinuationToken>
  <Contents>
    <Key>blobs/01/a&amp;b&lt;c&gt;.enc</Key>
    <LastModified>2026-01-02T03:04:05.000Z</LastModified>
    <ETag>"deadbeef"</ETag>
    <Size>4096</Size>
  </Contents>
</ListBucketResult>"#;
    let page = S3XmlParser::parse_list_objects_v2(list_xml).unwrap();
    assert!(page.is_truncated);
    assert_eq!(page.next_continuation_token.as_deref(), Some("tok+1/2=3"));
    assert_eq!(page.objects.len(), 1);
    assert_eq!(page.objects[0].key, "blobs/01/a&b<c>.enc");
    assert_eq!(page.objects[0].content_length, 4096);
    assert_eq!(page.objects[0].etag.as_deref(), Some("deadbeef"));
    assert!(page.objects[0].last_modified_epoch_ms.is_some());

    let init_xml = "<InitiateMultipartUploadResult><UploadId>up-123</UploadId></InitiateMultipartUploadResult>";
    assert_eq!(
        S3XmlParser::parse_initiate_multipart_upload(init_xml).unwrap(),
        "up-123"
    );

    let complete_xml = "<CompleteMultipartUploadResult><ETag>\"etag-final-2\"</ETag></CompleteMultipartUploadResult>";
    assert_eq!(
        S3XmlParser::parse_complete_multipart_upload(complete_xml).as_deref(),
        Some("etag-final-2")
    );

    let built_complete = String::from_utf8(S3XmlParser::build_complete_multipart_upload_xml(&[
        CompletedPart {
            part_number: 2,
            etag: "  \"bbb\"  ".to_owned(),
        },
        CompletedPart {
            part_number: 1,
            etag: "a&a".to_owned(),
        },
    ]))
    .unwrap();
    assert_eq!(
        built_complete,
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"a&amp;a\"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>\"bbb\"</ETag></Part></CompleteMultipartUpload>"
    );

    let built_delete = String::from_utf8(S3XmlParser::build_delete_objects_xml(&[
        "k1".to_owned(),
        "a<b&\"c\"'d'".to_owned(),
    ]))
    .unwrap();
    assert_eq!(
        built_delete,
        "<Delete><Quiet>false</Quiet><Object><Key>k1</Key></Object><Object><Key>a&lt;b&amp;&quot;c&quot;&apos;d&apos;</Key></Object></Delete>"
    );

    let delete_result = "<DeleteResult><Deleted><Key>k1</Key></Deleted><Deleted><Key>k2</Key></Deleted></DeleteResult>";
    assert_eq!(
        S3XmlParser::parse_delete_result(delete_result).unwrap(),
        vec!["k1", "k2"]
    );

    let err_xml = "<Error><Code>NoSuchBucket</Code><Message>Missing bucket</Message></Error>";
    assert_eq!(
        S3XmlParser::parse_error(err_xml),
        (
            Some("NoSuchBucket".to_owned()),
            Some("Missing bucket".to_owned())
        )
    );

    for bad in [
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><ListBucketResult/>",
        "<!doctype html><UploadId>x</UploadId>",
        "<x><!ENTITY a \"b\"></x>",
    ] {
        assert!(matches!(
            S3XmlParser::parse_list_objects_v2(bad),
            Err(CoreError::XmlParse(_))
        ));
        assert!(matches!(
            S3XmlParser::parse_initiate_multipart_upload(bad),
            Err(CoreError::XmlParse(_))
        ));
        assert_eq!(S3XmlParser::parse_complete_multipart_upload(bad), None);
        assert!(matches!(
            S3XmlParser::parse_delete_result(bad),
            Err(CoreError::XmlParse(_))
        ));
        assert_eq!(S3XmlParser::parse_error(bad), (None, None));
    }
}

#[test]
fn multipart_compute_part_sizes_respects_s3_minimum() {
    assert!(matches!(
        ResumableMultipartUploader::compute_part_sizes(SINGLE_PUT_MAX_ENCRYPTED_BYTES),
        Err(CoreError::InvalidEncryptedSize(_))
    ));

    let ten_mib = 10 * 1024 * 1024;
    let sizes = ResumableMultipartUploader::compute_part_sizes(ten_mib).unwrap();
    assert_eq!(
        sizes,
        vec![FIRST_PART_MAX_BYTES, ten_mib - FIRST_PART_MAX_BYTES]
    );

    let twenty_mib = 20 * 1024 * 1024;
    let sizes = ResumableMultipartUploader::compute_part_sizes(twenty_mib).unwrap();
    assert_eq!(
        sizes,
        vec![
            FIRST_PART_MAX_BYTES,
            NEXT_PART_MAX_BYTES,
            twenty_mib - FIRST_PART_MAX_BYTES - NEXT_PART_MAX_BYTES,
        ]
    );
    for &non_final in &sizes[..sizes.len() - 1] {
        assert!(non_final >= S3_MULTIPART_MIN_PART_BYTES);
    }
    assert_eq!(sizes.iter().sum::<u64>(), twenty_mib);
}

struct MockRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct MockResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn spawn_mock_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(MockRequest) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end;
                loop {
                    let n = match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }

                let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let request_line = lines.next().unwrap_or_default();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let target = parts.next().unwrap_or_default().to_owned();

                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }

                let content_length = headers
                    .get("content-length")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);

                while raw.len() < header_end + content_length {
                    let n = match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                }

                let body = raw[header_end..header_end + content_length].to_vec();
                let resp = handler(MockRequest {
                    method,
                    target,
                    headers,
                    body,
                });

                let mut resp_bytes = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.reason,
                    resp.body.len()
                )
                .into_bytes();
                for (k, v) in resp.headers {
                    resp_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
                }
                resp_bytes.extend_from_slice(b"\r\n");
                resp_bytes.extend_from_slice(&resp.body);
                let _ = socket.write_all(&resp_bytes).await;
            });
        }
    });

    (format!("http://{addr}"), task)
}

#[tokio::test]
async fn mock_ranged_get_enforces_unsigned_range_identity_and_206() {
    let observed = Arc::new(Mutex::new(Vec::<ObservedRequest>::new()));
    let ledger = Arc::new(Mutex::new(Vec::<UsageLedgerEvent>::new()));

    let (endpoint, server) = spawn_mock_server(|req| {
        if req.target.ends_with("/ok.enc") {
            MockResponse {
                status: 206,
                reason: "Partial Content",
                headers: vec![("Content-Range".to_owned(), "bytes 0-3/10".to_owned())],
                body: b"abcd".to_vec(),
            }
        } else if req.target.ends_with("/bad200.enc") {
            MockResponse {
                status: 200,
                reason: "OK",
                headers: Vec::new(),
                body: b"fullbody".to_vec(),
            }
        } else {
            MockResponse {
                status: 416,
                reason: "Range Not Satisfiable",
                headers: Vec::new(),
                body: Vec::new(),
            }
        }
    })
    .await;

    let cfg = ProviderPresets::custom_s3(
        &endpoint,
        "test-bucket",
        "us-east-1",
        AddressingStyle::PathStyle,
        aws_test_credentials(),
    )
    .unwrap();
    let observed_clone = Arc::clone(&observed);
    let ledger_clone = Arc::clone(&ledger);
    let provider = S3StorageProvider::new(cfg)
        .unwrap()
        .with_observer(Arc::new(move |req| {
            observed_clone.lock().unwrap().push(req.clone());
        }))
        .with_usage_sink(Arc::new(move |evt| {
            ledger_clone.lock().unwrap().push(evt);
        }))
        .with_source_tag("unit-test");

    let range = ByteRange {
        start_inclusive: 0,
        end_inclusive: 3,
    };
    let data = provider.get_object_range("ok.enc", range).await.unwrap();
    assert_eq!(data, b"abcd");

    let err200 = provider
        .get_object_range("bad200.enc", range)
        .await
        .unwrap_err();
    assert_eq!(
        err200,
        CoreError::HttpFailure {
            status_code: 200,
            provider_code: Some("RangeNotSupported".to_owned()),
            message: "expected HTTP 206 for ranged GET on 'bad200.enc', got HTTP 200".to_owned(),
        }
    );

    let err416 = provider
        .get_object_range("bad416.enc", range)
        .await
        .unwrap_err();
    assert!(matches!(
        err416,
        CoreError::HttpFailure {
            status_code: 416,
            provider_code: Some(ref code),
            ..
        } if code == "RangeNotSupported"
    ));

    let reqs = observed.lock().unwrap();
    for req in reqs.iter() {
        let range_hdr = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("range"))
            .map(|(_, v)| v.as_str());
        assert_eq!(range_hdr, Some("bytes=0-3"));

        let ae_hdr = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.as_str());
        assert_eq!(ae_hdr, Some("identity"));

        let auth = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .unwrap()
            .1
            .to_ascii_lowercase();
        assert!(!auth.contains("range"));
        assert!(!auth.contains("if-match"));
        assert!(!auth.contains("if-none-match"));
    }

    let events = ledger.lock().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].op_type, StorageOpType::GetRange);
    assert_eq!(events[0].op_class, OperationClass::ClassB);
    assert_eq!(events[0].bytes_down, 4);
    assert_eq!(events[0].source_tag, "unit-test");

    server.abort();
}

#[tokio::test]
async fn mock_complete_multipart_200_with_embedded_error_fails() {
    let (endpoint, server) = spawn_mock_server(|_req| MockResponse {
        status: 200,
        reason: "OK",
        headers: Vec::new(),
        body: b"<Error><Code>InternalError</Code><Message>assembly failed</Message></Error>"
            .to_vec(),
    })
    .await;

    let cfg = ProviderPresets::custom_s3(
        &endpoint,
        "test-bucket",
        "us-east-1",
        AddressingStyle::PathStyle,
        aws_test_credentials(),
    )
    .unwrap();
    let provider = S3StorageProvider::new(cfg).unwrap();

    let err = provider
        .complete_multipart_upload(
            "blob.enc",
            "up-1",
            &[CompletedPart {
                part_number: 1,
                etag: "abc".to_owned(),
            }],
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CoreError::HttpFailure {
            status_code: 200,
            provider_code: Some(ref code),
            ref message,
        } if code == "InternalError" && message == "assembly failed"
    ));

    server.abort();
}

#[tokio::test]
async fn mock_delete_objects_sends_content_md5_and_falls_back_on_501() {
    let seen = Arc::new(Mutex::new(
        Vec::<(String, String, Option<String>, Vec<u8>)>::new(),
    ));
    let seen_clone = Arc::clone(&seen);
    let (endpoint, server) = spawn_mock_server(move |req| {
        seen_clone.lock().unwrap().push((
            req.method.clone(),
            req.target.clone(),
            req.headers.get("content-md5").cloned(),
            req.body.clone(),
        ));
        if req.method == "POST" {
            MockResponse {
                status: 501,
                reason: "Not Implemented",
                headers: Vec::new(),
                body: b"<Error><Code>NotImplemented</Code><Message>batch unsupported</Message></Error>"
                    .to_vec(),
            }
        } else {
            MockResponse {
                status: 204,
                reason: "No Content",
                headers: Vec::new(),
                body: Vec::new(),
            }
        }
    })
    .await;

    let ledger = Arc::new(Mutex::new(Vec::<UsageLedgerEvent>::new()));
    let ledger_clone = Arc::clone(&ledger);
    let cfg = ProviderPresets::custom_s3(
        &endpoint,
        "test-bucket",
        "us-east-1",
        AddressingStyle::PathStyle,
        aws_test_credentials(),
    )
    .unwrap();
    let provider = S3StorageProvider::new(cfg)
        .unwrap()
        .with_usage_sink(Arc::new(move |evt| {
            ledger_clone.lock().unwrap().push(evt);
        }));

    let keys = vec!["a.enc".to_owned(), "b.enc".to_owned()];
    let deleted = provider.delete_objects(&keys).await.unwrap();
    assert_eq!(deleted, keys);

    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].0, "POST");
    assert_eq!(
        recorded[0].2.as_deref(),
        Some(md5_base64(&recorded[0].3).as_str())
    );
    assert_eq!(recorded[1].0, "DELETE");
    assert_eq!(recorded[1].1, "/test-bucket/a.enc");
    assert_eq!(recorded[2].0, "DELETE");
    assert_eq!(recorded[2].1, "/test-bucket/b.enc");

    let events = ledger.lock().unwrap();
    assert!(events.iter().all(|e| e.op_class == OperationClass::Free));
    assert_eq!(events[0].op_type, StorageOpType::DeleteObjectsBatch);
    assert_eq!(events[1].op_type, StorageOpType::DeleteObject);
    assert_eq!(events[2].op_type, StorageOpType::DeleteObject);

    server.abort();
}

#[tokio::test]
async fn mock_error_mapping_and_streaming_usage_ledger() {
    let (endpoint, server) = spawn_mock_server(|req| match req.target.as_str() {
        "/b/skew" => MockResponse {
            status: 403,
            reason: "Forbidden",
            headers: Vec::new(),
            body: b"<Error><Code>RequestTimeTooSkewed</Code><Message>skewed</Message></Error>"
                .to_vec(),
        },
        "/b/region" => MockResponse {
            status: 400,
            reason: "Bad Request",
            headers: Vec::new(),
            body: b"<Error><Code>AuthorizationHeaderMalformed</Code><Message>wrong region</Message></Error>".to_vec(),
        },
        "/b/badkey" => MockResponse {
            status: 403,
            reason: "Forbidden",
            headers: Vec::new(),
            body: b"<Error><Code>InvalidAccessKeyId</Code><Message>bad key</Message></Error>"
                .to_vec(),
        },
        "/b/badsig" => MockResponse {
            status: 403,
            reason: "Forbidden",
            headers: Vec::new(),
            body: b"<Error><Code>SignatureDoesNotMatch</Code><Message>bad sig</Message></Error>"
                .to_vec(),
        },
        "/b/denied" => MockResponse {
            status: 403,
            reason: "Forbidden",
            headers: Vec::new(),
            body: Vec::new(),
        },
        "/b/nobucket" => MockResponse {
            status: 404,
            reason: "Not Found",
            headers: Vec::new(),
            body: b"<Error><Code>NoSuchBucket</Code><Message>no bucket</Message></Error>".to_vec(),
        },
        "/b/missing" => MockResponse {
            status: 404,
            reason: "Not Found",
            headers: Vec::new(),
            body: Vec::new(),
        },
        "/b/small" => MockResponse {
            status: 400,
            reason: "Bad Request",
            headers: Vec::new(),
            body: b"<Error><Code>EntityTooSmall</Code><Message>too small</Message></Error>".to_vec(),
        },
        "/b/stream" => MockResponse {
            status: 200,
            reason: "OK",
            headers: Vec::new(),
            body: vec![42u8; 1024],
        },
        _ => MockResponse {
            status: 200,
            reason: "OK",
            headers: vec![("ETag".to_owned(), "\"put-etag\"".to_owned())],
            body: Vec::new(),
        },
    })
    .await;

    let ledger = Arc::new(Mutex::new(Vec::<UsageLedgerEvent>::new()));
    let ledger_clone = Arc::clone(&ledger);
    let cfg = ProviderPresets::custom_s3(
        &endpoint,
        "b",
        "us-east-1",
        AddressingStyle::PathStyle,
        aws_test_credentials(),
    )
    .unwrap();
    let provider = S3StorageProvider::new(cfg)
        .unwrap()
        .with_usage_sink(Arc::new(move |evt| {
            ledger_clone.lock().unwrap().push(evt);
        }));

    assert!(matches!(
        provider.get_object("skew").await,
        Err(CoreError::ClockSkew { .. })
    ));
    assert!(matches!(
        provider.get_object("region").await,
        Err(CoreError::RegionMismatch { .. })
    ));
    assert!(matches!(
        provider.get_object("badkey").await,
        Err(CoreError::InvalidCredentials { .. })
    ));
    assert!(matches!(
        provider.get_object("badsig").await,
        Err(CoreError::InvalidCredentials { .. })
    ));
    assert!(matches!(
        provider.get_object("denied").await,
        Err(CoreError::AccessDenied { .. })
    ));
    assert!(matches!(
        provider.get_object("nobucket").await,
        Err(CoreError::BucketNotFound { .. })
    ));
    assert!(matches!(
        provider.get_object("missing").await,
        Err(CoreError::ObjectNotFound(_))
    ));
    assert!(matches!(
        provider.get_object("small").await,
        Err(CoreError::MultipartPartTooSmall(_))
    ));

    // Streaming GET counts bytes and emits once at EOF.
    let before = ledger.lock().unwrap().len();
    let mut stream = provider.get_object_stream("stream").await.unwrap();
    assert_eq!(ledger.lock().unwrap().len(), before);
    let mut received = Vec::new();
    while let Some(chunk) = stream.next().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    drop(stream);
    assert_eq!(received.len(), 1024);
    {
        let events = ledger.lock().unwrap();
        assert_eq!(events.len(), before + 1);
        assert_eq!(events.last().unwrap().op_type, StorageOpType::GetObject);
        assert_eq!(events.last().unwrap().bytes_down, 1024);
    }

    // PUT emits ClassA bytes_up.
    let meta = provider
        .put_object(
            "upload.bin",
            "application/octet-stream",
            Bytes::from_static(b"hello"),
        )
        .await
        .unwrap();
    assert_eq!(meta.etag.as_deref(), Some("put-etag"));
    assert_eq!(
        ledger.lock().unwrap().last().unwrap().op_class,
        OperationClass::ClassA
    );
    assert_eq!(ledger.lock().unwrap().last().unwrap().bytes_up, 5);

    server.abort();
}
