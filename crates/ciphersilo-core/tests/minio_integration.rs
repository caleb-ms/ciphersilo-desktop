//! Live MinIO integration tests mirroring Android's `MinioStorageIntegrationTest.kt`.
//!
//! Configured via environment variables:
//! - `CIPHERSILO_MINIO_ENDPOINT` (default: `http://127.0.0.1:9000`)
//! - `CIPHERSILO_MINIO_ACCESS_KEY` (default: `minioadmin`)
//! - `CIPHERSILO_MINIO_SECRET_KEY` (default: `minioadmin`)
//! - `CIPHERSILO_REQUIRE_MINIO` (`true` / `1` fails if MinIO is unreachable; otherwise skips)

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use ciphersilo_core::crypto::MasterKey;
use ciphersilo_core::db::{SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::models::{
    current_desktop_platform, AddressingStyle, ByteRange, DeviceProfile, LocalPresenceState,
    OperationClass, StorageCredentials, UsageLedgerEvent, VaultFile, VaultFolder,
};
use ciphersilo_core::storage::{
    sign_request, MultipartCheckpoint, MultipartCheckpointListener, ObservedRequest,
    ProviderPresets, ResumableMultipartUploader, S3StorageProvider, S3UrlBuilder, StorageProvider,
    EMPTY_PAYLOAD_SHA256, SERVICE_S3,
};
use ciphersilo_core::sync::JournalSyncEngine;
use tokio::sync::Notify;
use uuid::Uuid;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn require_minio() -> bool {
    matches!(
        std::env::var("CIPHERSILO_REQUIRE_MINIO")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "true" | "1" | "yes"
    )
}

async fn signed_bucket_admin_request(
    client: &reqwest::Client,
    endpoint: &str,
    bucket: &str,
    credentials: &StorageCredentials,
    method: reqwest::Method,
) -> Result<reqwest::Response, reqwest::Error> {
    let config = ProviderPresets::custom_s3(
        endpoint,
        bucket,
        "us-east-1",
        AddressingStyle::PathStyle,
        credentials.clone(),
    )
    .expect("valid MinIO bucket config");
    let built = S3UrlBuilder::build_url(&config, "", &[]).expect("valid bucket URL");
    let signed = sign_request(
        method.as_str(),
        &built.canonical_path,
        &[],
        &[("host".to_owned(), built.host_header.clone())],
        EMPTY_PAYLOAD_SHA256,
        credentials,
        &config.region,
        SERVICE_S3,
        Utc::now(),
    );

    client
        .request(method, &built.full_url)
        .header("host", built.host_header)
        .header("x-amz-date", signed.amz_date)
        .header("x-amz-content-sha256", signed.content_sha256)
        .header("authorization", signed.authorization)
        .send()
        .await
}

struct RecordingCheckpointListener {
    upload_id: Mutex<String>,
    uploaded_parts: Mutex<BTreeMap<u32, String>>,
    part_order: Mutex<Vec<u32>>,
    notify_after_part: Option<(u32, Arc<Notify>)>,
}

impl RecordingCheckpointListener {
    fn new(notify_after_part: Option<(u32, Arc<Notify>)>) -> Self {
        Self {
            upload_id: Mutex::new(String::new()),
            uploaded_parts: Mutex::new(BTreeMap::new()),
            part_order: Mutex::new(Vec::new()),
            notify_after_part,
        }
    }

    fn checkpoint(&self) -> MultipartCheckpoint {
        MultipartCheckpoint {
            upload_id: self.upload_id.lock().unwrap().clone(),
            completed_parts: self.uploaded_parts.lock().unwrap().clone(),
        }
    }
}

#[async_trait]
impl MultipartCheckpointListener for RecordingCheckpointListener {
    async fn on_upload_initiated(&self, upload_id: &str) {
        *self.upload_id.lock().unwrap() = upload_id.to_owned();
    }

    async fn on_part_uploaded(&self, part_number: u32, etag: &str) {
        self.uploaded_parts
            .lock()
            .unwrap()
            .insert(part_number, etag.to_owned());
        self.part_order.lock().unwrap().push(part_number);
        if let Some((target, notify)) = &self.notify_after_part {
            if part_number == *target {
                notify.notify_waiters();
            }
        }
    }
}

fn check_wire_violations(requests: &[ObservedRequest]) -> Vec<String> {
    let mut violations = Vec::new();
    for req in requests {
        let mut has_range = false;
        let mut accept_encoding = None;
        for (k, v) in &req.headers {
            let lower = k.to_ascii_lowercase();
            if lower == "if-match" || lower == "if-none-match" {
                violations.push(format!(
                    "{} {} sent forbidden header {lower}",
                    req.method, req.url
                ));
            }
            if lower == "range" {
                has_range = true;
            }
            if lower == "accept-encoding" {
                accept_encoding = Some(v.as_str());
            }
            if lower == "authorization" {
                if let Some(signed_part) = v.split("SignedHeaders=").nth(1) {
                    let signed_list = signed_part.split(',').next().unwrap_or_default();
                    for header in signed_list.split(';') {
                        let h = header.trim().to_ascii_lowercase();
                        if matches!(h.as_str(), "range" | "if-match" | "if-none-match") {
                            violations.push(format!(
                                "{} {} signed forbidden header '{h}'",
                                req.method, req.url
                            ));
                        }
                    }
                }
            }
        }
        if has_range && accept_encoding != Some("identity") {
            violations.push(format!(
                "{} {} sent Range without Accept-Encoding: identity",
                req.method, req.url
            ));
        }
    }
    violations
}

#[tokio::test]
async fn minio_end_to_end_storage_parity() {
    let endpoint = env_or("CIPHERSILO_MINIO_ENDPOINT", "http://127.0.0.1:9000");
    let credentials = StorageCredentials {
        access_key_id: env_or("CIPHERSILO_MINIO_ACCESS_KEY", "minioadmin"),
        secret_access_key: env_or("CIPHERSILO_MINIO_SECRET_KEY", "minioadmin"),
        session_token: None,
    };

    let admin_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let bucket = format!("ciphersilo-d2-test-{}", Uuid::new_v4().simple());
    let create_resp = signed_bucket_admin_request(
        &admin_client,
        &endpoint,
        &bucket,
        &credentials,
        reqwest::Method::PUT,
    )
    .await;

    match create_resp {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            panic!("failed to create disposable MinIO bucket '{bucket}': HTTP {status} {body}");
        }
        Err(err) => {
            if require_minio() {
                panic!(
                    "CIPHERSILO_REQUIRE_MINIO=true but MinIO at {endpoint} is unreachable: {err}"
                );
            }
            eprintln!(
                "Skipping minio_end_to_end_storage_parity: MinIO unreachable at {endpoint} ({err})"
            );
            return;
        }
    }

    let observed = Arc::new(Mutex::new(Vec::<ObservedRequest>::new()));
    let ledger = Arc::new(Mutex::new(Vec::<UsageLedgerEvent>::new()));

    let config = ProviderPresets::custom_s3(
        &endpoint,
        &bucket,
        "us-east-1",
        AddressingStyle::PathStyle,
        credentials.clone(),
    )
    .unwrap();
    let observed_clone = Arc::clone(&observed);
    let ledger_clone = Arc::clone(&ledger);
    let provider = S3StorageProvider::new(config)
        .unwrap()
        .with_observer(Arc::new(move |req| {
            observed_clone.lock().unwrap().push(req.clone());
        }))
        .with_usage_sink(Arc::new(move |evt| {
            ledger_clone.lock().unwrap().push(evt);
        }))
        .with_source_tag("minio-integration");

    // 1. Probe empty bucket.
    let empty_probe = provider.probe_bucket().await.unwrap();
    assert!(empty_probe.bucket_reachable);
    assert!(!empty_probe.existing_vault_detected);

    // 2. Upload & download vault.json, then re-probe.
    let vault_payload = br#"{"version":1,"vaultId":"test-vault"}"#.to_vec();
    provider
        .put_object(
            "vault.json",
            "application/json",
            Bytes::from(vault_payload.clone()),
        )
        .await
        .unwrap();
    let vault_probe = provider.probe_bucket().await.unwrap();
    assert!(vault_probe.bucket_reachable);
    assert!(vault_probe.existing_vault_detected);
    let downloaded_vault = provider.get_object("vault.json").await.unwrap();
    assert_eq!(downloaded_vault, vault_payload);

    // 3. 10 MiB resumable multipart upload (abort after part 1, resume with checkpoint).
    let total_size: usize = 10 * 1024 * 1024;
    let blob_data: Vec<u8> = (0..total_size)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8)
        .collect();
    let blob_key = "blobs/aa/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.enc";

    let abort_notify = Arc::new(Notify::new());
    let first_listener = RecordingCheckpointListener::new(Some((1, Arc::clone(&abort_notify))));
    let uploader = ResumableMultipartUploader;
    let mut reader1 = Cursor::new(blob_data.as_slice());

    tokio::select! {
        res = uploader.upload_encrypted_blob(
            &provider,
            blob_key,
            total_size as u64,
            &mut reader1,
            None,
            Some(&first_listener),
        ) => {
            panic!("expected first upload attempt to abort after part 1, got {res:?}");
        }
        _ = abort_notify.notified() => {}
    }

    let checkpoint = first_listener.checkpoint();
    assert!(!checkpoint.upload_id.is_empty());
    assert!(checkpoint.completed_parts.contains_key(&1));
    assert!(!checkpoint.completed_parts.contains_key(&2));

    let resume_listener = RecordingCheckpointListener::new(None);
    let mut reader2 = Cursor::new(blob_data.as_slice());
    let completed = uploader
        .upload_encrypted_blob(
            &provider,
            blob_key,
            total_size as u64,
            &mut reader2,
            Some(&checkpoint),
            Some(&resume_listener),
        )
        .await
        .unwrap();
    assert!(completed.etag.is_some());
    assert_eq!(*resume_listener.part_order.lock().unwrap(), vec![2]);

    // Verify full download, ranged chunk 0, and tail 256-byte slice.
    let full_downloaded = provider.get_object(blob_key).await.unwrap();
    assert_eq!(full_downloaded, blob_data);

    let chunk0_range = ByteRange {
        start_inclusive: 32,
        end_inclusive: 4_194_351,
    };
    let chunk0 = provider
        .get_object_range(blob_key, chunk0_range)
        .await
        .unwrap();
    assert_eq!(chunk0, &blob_data[32..=4_194_351]);

    let tail_range = ByteRange {
        start_inclusive: (total_size - 256) as u64,
        end_inclusive: (total_size - 1) as u64,
    };
    let tail = provider
        .get_object_range(blob_key, tail_range)
        .await
        .unwrap();
    assert_eq!(tail, &blob_data[total_size - 256..]);

    // 4. Pagination over 5 objects with max_keys = 2.
    let page_keys: Vec<String> = (0..5).map(|i| format!("page/item-{i}.bin")).collect();
    for key in &page_keys {
        provider
            .put_object(key, "application/octet-stream", Bytes::from_static(b"ok"))
            .await
            .unwrap();
    }

    let mut listed = Vec::new();
    let mut pages = 0;
    let mut token: Option<String> = None;
    loop {
        let page = provider
            .list_objects("page/", 2, token.as_deref())
            .await
            .unwrap();
        pages += 1;
        for obj in page.objects {
            listed.push(obj.key);
        }
        if page.is_truncated {
            token = page.next_continuation_token;
            assert!(token.is_some());
        } else {
            break;
        }
    }
    listed.sort();
    assert_eq!(listed, page_keys);
    assert!(pages >= 3);

    // 5. Batch delete with Content-MD5.
    let deleted = provider.delete_objects(&page_keys).await.unwrap();
    assert_eq!(deleted.len(), page_keys.len());

    // Confirm Content-MD5 was sent and signed on batch delete.
    let saw_signed_content_md5 = observed.lock().unwrap().iter().any(|req| {
        req.method == "POST"
            && req.url.contains("delete=")
            && req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-md5"))
            && req.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("authorization")
                    && v.to_ascii_lowercase().contains("content-md5")
            })
    });
    assert!(
        saw_signed_content_md5,
        "expected signed Content-MD5 on DeleteObjects"
    );

    // 6. Verify usage ledger totals and classes.
    let events = ledger.lock().unwrap().clone();
    assert!(events.iter().any(|e| e.op_class == OperationClass::ClassA));
    assert!(events.iter().any(|e| e.op_class == OperationClass::ClassB));
    assert!(events.iter().any(|e| e.op_class == OperationClass::Free));
    let bytes_up: u64 = events.iter().map(|e| e.bytes_up).sum();
    let bytes_down: u64 = events.iter().map(|e| e.bytes_down).sum();
    assert!(bytes_up >= total_size as u64);
    assert!(bytes_down >= total_size as u64);

    // 7. Zero wire violations across all requests.
    let violations = check_wire_violations(&observed.lock().unwrap());
    assert!(
        violations.is_empty(),
        "wire policy violations: {violations:?}"
    );

    // 8. Cleanup disposable objects and bucket.
    let _ = provider
        .delete_objects(&["vault.json".to_owned(), blob_key.to_owned()])
        .await;
    let _ = signed_bucket_admin_request(
        &admin_client,
        &endpoint,
        &bucket,
        &credentials,
        reqwest::Method::DELETE,
    )
    .await;
}

#[tokio::test]
async fn minio_dual_device_sync_and_profiles() {
    let endpoint = env_or("CIPHERSILO_MINIO_ENDPOINT", "http://127.0.0.1:9000");
    let credentials = StorageCredentials {
        access_key_id: env_or("CIPHERSILO_MINIO_ACCESS_KEY", "minioadmin"),
        secret_access_key: env_or("CIPHERSILO_MINIO_SECRET_KEY", "minioadmin"),
        session_token: None,
    };

    let admin_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let bucket = format!("ciphersilo-d3-sync-{}", Uuid::new_v4().simple());
    let create_resp = signed_bucket_admin_request(
        &admin_client,
        &endpoint,
        &bucket,
        &credentials,
        reqwest::Method::PUT,
    )
    .await;

    match create_resp {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            panic!("failed to create disposable MinIO bucket '{bucket}': HTTP {status} {body}");
        }
        Err(err) => {
            if require_minio() {
                panic!(
                    "CIPHERSILO_REQUIRE_MINIO=true but MinIO at {endpoint} is unreachable: {err}"
                );
            }
            eprintln!(
                "Skipping minio_dual_device_sync_and_profiles: MinIO unreachable at {endpoint} ({err})"
            );
            return;
        }
    }

    let observed = Arc::new(Mutex::new(Vec::<ObservedRequest>::new()));
    let config = ProviderPresets::custom_s3(
        &endpoint,
        &bucket,
        "us-east-1",
        AddressingStyle::PathStyle,
        credentials.clone(),
    )
    .unwrap();
    let observed_clone = Arc::clone(&observed);
    let provider = Arc::new(
        S3StorageProvider::new(config)
            .unwrap()
            .with_observer(Arc::new(move |req| {
                observed_clone.lock().unwrap().push(req.clone());
            }))
            .with_source_tag("minio-d3-sync"),
    );

    let mk = MasterKey::generate();
    let linux_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let android_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());

    let linux = JournalSyncEngine::new(
        Arc::clone(&provider) as Arc<dyn StorageProvider>,
        Arc::clone(&linux_store) as Arc<dyn VaultLocalStore>,
        "device-linux",
    )
    .with_compaction_threshold(2);

    let android = JournalSyncEngine::new(
        Arc::clone(&provider) as Arc<dyn StorageProvider>,
        Arc::clone(&android_store) as Arc<dyn VaultLocalStore>,
        "device-android",
    );

    // Linux creates root + folder + file and publishes Linux device profile.
    linux
        .record_local_folder_mutation(VaultFolder {
            folder_id: "root".to_owned(),
            parent_id: None,
            name: "Main".to_owned(),
            is_main_root: true,
            created_at_epoch_ms: 1_000,
            updated_at_epoch_ms: 1_000,
            is_deleted: false,
            modified_by_device_id: "device-linux".to_owned(),
        })
        .unwrap();
    linux
        .record_local_file_mutation(VaultFile {
            file_id: "f-minio-1".to_owned(),
            folder_id: "root".to_owned(),
            blob_id: "0123456789abcdef0123456789abcdef".to_owned(),
            encrypted_dek_base64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            display_name: "minio-sync-secret.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            plain_size_bytes: 512,
            encrypted_size_bytes: 560,
            chunk_size_bytes: ciphersilo_core::constants::PLAINTEXT_CHUNK_SIZE_BYTES,
            content_hash_hex: "abcd".to_owned(),
            original_created_at_epoch_ms: 1_000,
            updated_at_epoch_ms: 2_000,
            is_deleted: false,
            local_uri: Some("/home/caleb/minio-sync-secret.pdf".to_owned()),
            local_presence_state: LocalPresenceState::LocalAndBackedUp,
            local_last_checked_at_epoch_ms: Some(2_000),
            has_thumbnail: false,
            thumb_encrypted_size_bytes: None,
        })
        .unwrap();
    linux.sync_cycle(&mk).await.unwrap();
    linux
        .publish_device_profile(
            &mk,
            DeviceProfile {
                device_id: "device-linux".to_owned(),
                friendly_name: "Fedora Workstation".to_owned(),
                app_version: "0.1.0".to_owned(),
                last_sync_epoch_ms: 2_000,
                total_class_a_ops: 2,
                total_class_b_ops: 4,
                total_bytes_up: 1_024,
                total_bytes_down: 512,
                platform: String::new(),
                first_connected_at_epoch_ms: 0,
            },
        )
        .await
        .unwrap();

    // Android pulls, writes a rename + Android device profile, and Linux writes a snapshot.
    android.pull_remote_changes(&mk).await.unwrap();
    assert_eq!(android_store.get_all_active_files().unwrap().len(), 1);
    assert_eq!(
        android_store
            .get_file_record_by_id("f-minio-1")
            .unwrap()
            .unwrap()
            .file
            .local_presence_state,
        LocalPresenceState::CloudOnly
    );

    android
        .record_local_file_mutation(VaultFile {
            display_name: "renamed-on-android.pdf".to_owned(),
            updated_at_epoch_ms: 9_999_999_999_999,
            ..android_store
                .get_file_record_by_id("f-minio-1")
                .unwrap()
                .unwrap()
                .file
        })
        .unwrap();
    android.sync_cycle(&mk).await.unwrap();
    android
        .publish_device_profile(
            &mk,
            DeviceProfile {
                device_id: "device-android".to_owned(),
                friendly_name: "Pixel".to_owned(),
                app_version: "1.0.1".to_owned(),
                last_sync_epoch_ms: 3_000,
                total_class_a_ops: 1,
                total_class_b_ops: 2,
                total_bytes_up: 512,
                total_bytes_down: 512,
                platform: "Android".to_owned(),
                first_connected_at_epoch_ms: 3_000,
            },
        )
        .await
        .unwrap();

    // Linux pulls (now 2 uncompacted journals -> triggers snapshot) and pulls device profiles.
    let linux_sync = linux.sync_cycle(&mk).await.unwrap();
    assert!(linux_sync.created_snapshot_id.is_some());
    assert_eq!(
        linux_store
            .get_file_record_by_id("f-minio-1")
            .unwrap()
            .unwrap()
            .file
            .display_name,
        "renamed-on-android.pdf"
    );
    assert_eq!(
        linux_store
            .get_file_record_by_id("f-minio-1")
            .unwrap()
            .unwrap()
            .file
            .local_uri
            .as_deref(),
        Some("/home/caleb/minio-sync-secret.pdf")
    );

    let profiles = android.pull_device_profiles(&mk).await.unwrap();
    assert_eq!(profiles.len(), 2);
    let linux_profile = profiles
        .iter()
        .find(|p| p.device_id == "device-linux")
        .unwrap();
    assert_eq!(linux_profile.platform, current_desktop_platform());

    // Zero wire violations (no If-Match / If-None-Match).
    let violations = check_wire_violations(&observed.lock().unwrap());
    assert!(
        violations.is_empty(),
        "wire policy violations: {violations:?}"
    );

    // Cleanup all bucket objects and bucket itself.
    let mut keys_to_delete = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let page = provider
            .list_objects("", 1000, token.as_deref())
            .await
            .unwrap();
        for obj in page.objects {
            keys_to_delete.push(obj.key);
        }
        if page.is_truncated {
            token = page.next_continuation_token;
        } else {
            break;
        }
    }
    if !keys_to_delete.is_empty() {
        let _ = provider.delete_objects(&keys_to_delete).await;
    }
    let _ = signed_bucket_admin_request(
        &admin_client,
        &endpoint,
        &bucket,
        &credentials,
        reqwest::Method::DELETE,
    )
    .await;
}
