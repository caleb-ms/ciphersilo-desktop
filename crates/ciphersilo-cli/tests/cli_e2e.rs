//! End-to-end Android ↔ Linux CLI parity test against live MinIO.
//!
//! Configured via environment variables:
//! - `CIPHERSILO_MINIO_ENDPOINT` (default: `http://127.0.0.1:9000`)
//! - `CIPHERSILO_MINIO_ACCESS_KEY` (default: `minioadmin`)
//! - `CIPHERSILO_MINIO_SECRET_KEY` (default: `minioadmin`)
//! - `CIPHERSILO_REQUIRE_MINIO` (`true` / `1` fails if MinIO is unreachable; otherwise skips)

use std::io::Cursor;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ciphersilo_core::constants::{
    blob_object_key, device_profile_object_key, journal_object_key, PLAINTEXT_CHUNK_SIZE_BYTES,
    VAULT_FORMAT_VERSION, VAULT_METADATA_KEY,
};
use ciphersilo_core::crypto::{
    create_vault_envelope, decrypt_blob_stream, encrypt_blob_stream, encrypt_manifest_record,
    generate_blob_id, unwrap_file_dek, wrap_file_dek, FileDek,
};
use ciphersilo_core::db::{SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::models::{
    current_desktop_platform, AddressingStyle, DeviceProfile, DeviceProfileDto, JournalBatchDto,
    JournalOpDto, ManifestRecordType, StorageCredentials, UpsertFileDto, UpsertFolderDto,
};
use ciphersilo_core::storage::{
    sign_request, ProviderPresets, S3StorageProvider, S3UrlBuilder, StorageProvider,
    EMPTY_PAYLOAD_SHA256, SERVICE_S3,
};
use ciphersilo_core::sync::JournalSyncEngine;
use ciphersilo_core::vault::MAIN_ROOT_FOLDER_ID;
use serde_json::Value;
use tempfile::TempDir;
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

async fn signed_bucket_admin(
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
        chrono::Utc::now(),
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

fn deterministic_pattern(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x: u64 = 0xD1B5_4A32_D192_ED03;
    for byte in &mut out {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = (x & 0xFF) as u8;
    }
    out
}

fn run_cli(
    data_dir: &std::path::Path,
    access_key: &str,
    secret_key: &str,
    passphrase: &str,
    args: &[&str],
) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_ciphersilo-cli"))
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--no-keyring")
        .arg("--json")
        .args(args)
        .env("CIPHERSILO_ACCESS_KEY_ID", access_key)
        .env("CIPHERSILO_SECRET_ACCESS_KEY", secret_key)
        .env("CIPHERSILO_PASSPHRASE", passphrase)
        .output()
        .expect("spawn ciphersilo-cli");

    if !output.status.success() {
        panic!(
            "ciphersilo-cli {:?} failed ({}):\nstdout: {}\nstderr: {}",
            args,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    String::from_utf8(output.stdout).expect("CLI stdout is valid UTF-8")
}

async fn cleanup_bucket(
    provider: &S3StorageProvider,
    admin_client: &reqwest::Client,
    endpoint: &str,
    bucket: &str,
    credentials: &StorageCredentials,
) {
    let mut token: Option<String> = None;
    while let Ok(page) = provider.list_objects("", 1000, token.as_deref()).await {
        let keys: Vec<String> = page.objects.into_iter().map(|o| o.key).collect();
        if !keys.is_empty() {
            let _ = provider.delete_objects(&keys).await;
        }
        if page.is_truncated {
            token = page.next_continuation_token;
        } else {
            break;
        }
    }
    let _ = signed_bucket_admin(
        admin_client,
        endpoint,
        bucket,
        credentials,
        reqwest::Method::DELETE,
    )
    .await;
}

#[tokio::test]
async fn android_to_linux_cli_end_to_end_parity() {
    let endpoint = env_or("CIPHERSILO_MINIO_ENDPOINT", "http://127.0.0.1:9000");
    let access_key = env_or("CIPHERSILO_MINIO_ACCESS_KEY", "minioadmin");
    let secret_key = env_or("CIPHERSILO_MINIO_SECRET_KEY", "minioadmin");
    let bucket = format!("ciphersilo-cli-e2e-{}", Uuid::new_v4().simple());
    let passphrase = "Android-Linux-Parity-Passphrase-2026!";

    let credentials = StorageCredentials {
        access_key_id: access_key.clone(),
        secret_access_key: secret_key.clone(),
        session_token: None,
    };

    let admin_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("HTTP client");

    let create_res = signed_bucket_admin(
        &admin_client,
        &endpoint,
        &bucket,
        &credentials,
        reqwest::Method::PUT,
    )
    .await;
    match create_res {
        Ok(resp) if resp.status().is_success() || resp.status().as_u16() == 409 => {}
        Ok(resp) => {
            if require_minio() {
                panic!("MinIO bucket creation failed: HTTP {}", resp.status());
            }
            eprintln!(
                "SKIPPED cli_e2e: MinIO bucket creation returned HTTP {}",
                resp.status()
            );
            return;
        }
        Err(err) => {
            if require_minio() {
                panic!("CIPHERSILO_REQUIRE_MINIO=true but MinIO unreachable at {endpoint}: {err}");
            }
            eprintln!("SKIPPED cli_e2e: MinIO unreachable at {endpoint}: {err}");
            return;
        }
    }

    let bucket_cfg = ProviderPresets::custom_s3(
        &endpoint,
        &bucket,
        "us-east-1",
        AddressingStyle::PathStyle,
        credentials.clone(),
    )
    .unwrap();
    let provider = Arc::new(S3StorageProvider::new(bucket_cfg).unwrap());

    // Wrap the main test logic so cleanup ALWAYS runs.
    let result = tokio::spawn({
        let provider = provider.clone();
        let endpoint = endpoint.clone();
        let access_key = access_key.clone();
        let secret_key = secret_key.clone();
        let bucket = bucket.clone();
        let passphrase = passphrase.to_owned();
        async move {
            let temp = TempDir::new().unwrap();
            let cli_data_dir = temp.path().join("cli-profile");

            // 1. Seed disposable bucket pretending to be CipherSilo Android (v1.0.1).
            let vault_id = Uuid::new_v4().to_string();
            let android_device_id = "android-pixel-9-pro";
            let now = 1_798_000_000_000_i64;
            let init = create_vault_envelope(&vault_id, &passphrase, now).unwrap();

            provider
                .put_object(
                    VAULT_METADATA_KEY,
                    "application/json",
                    Bytes::from(init.vault_json_utf8.into_bytes()),
                )
                .await
                .unwrap();

            let android_profile = DeviceProfileDto {
                device_id: android_device_id.to_owned(),
                friendly_name: "Pixel 9 Pro".to_owned(),
                app_version: "1.0.1".to_owned(),
                last_sync_epoch_ms: now,
                total_class_a_ops: 12,
                total_class_b_ops: 8,
                total_bytes_up: 4096,
                total_bytes_down: 0,
                platform: "Android".to_owned(),
                first_connected_at_epoch_ms: now - 86_400_000,
            };
            let dev_key = device_profile_object_key(android_device_id).unwrap();
            let dev_enc = encrypt_manifest_record(
                &init.master_key,
                ManifestRecordType::DeviceProfile,
                &dev_key,
                &serde_json::to_string(&android_profile).unwrap(),
                true,
            )
            .unwrap();
            provider
                .put_object(&dev_key, "application/octet-stream", Bytes::from(dev_enc))
                .await
                .unwrap();

            // Android-encrypted CSL1 blob inside `Photos`.
            let android_payload = deterministic_pattern(512 * 1024 + 37);
            let android_blob_id = generate_blob_id().unwrap();
            let android_dek = FileDek::generate();
            let mut android_enc_blob = Vec::new();
            let enc_meta = encrypt_blob_stream(
                &android_blob_id,
                &android_dek,
                &mut Cursor::new(&android_payload),
                &mut android_enc_blob,
            )
            .unwrap();
            let android_blob_key = blob_object_key(&android_blob_id).unwrap();
            provider
                .put_object(
                    &android_blob_key,
                    "application/octet-stream",
                    Bytes::from(android_enc_blob),
                )
                .await
                .unwrap();

            let android_file_id = "android-file-001".to_owned();
            let photos_folder_id = "android-folder-photos".to_owned();
            let wrapped_dek = wrap_file_dek(
                &init.master_key,
                &android_file_id,
                &android_blob_id,
                &android_dek,
            )
            .unwrap();

            let journal_key = journal_object_key(android_device_id, 1).unwrap();
            let batch = JournalBatchDto {
                version: VAULT_FORMAT_VERSION,
                device_id: android_device_id.to_owned(),
                seq: 1,
                created_at_epoch_ms: now,
                ops: vec![
                    JournalOpDto::UpsertFolder(UpsertFolderDto {
                        entity_id: MAIN_ROOT_FOLDER_ID.to_owned(),
                        parent_id: None,
                        name: "Main".to_owned(),
                        is_main_root: true,
                        created_at_epoch_ms: now,
                        updated_at_epoch_ms: now,
                        is_deleted: false,
                        modified_by_device_id: android_device_id.to_owned(),
                        has_thumbnail: false,
                        thumb_encrypted_size_bytes: None,
                    }),
                    JournalOpDto::UpsertFolder(UpsertFolderDto {
                        entity_id: photos_folder_id.clone(),
                        parent_id: Some(MAIN_ROOT_FOLDER_ID.to_owned()),
                        name: "Photos".to_owned(),
                        is_main_root: false,
                        created_at_epoch_ms: now,
                        updated_at_epoch_ms: now,
                        is_deleted: false,
                        modified_by_device_id: android_device_id.to_owned(),
                        has_thumbnail: false,
                        thumb_encrypted_size_bytes: None,
                    }),
                    JournalOpDto::UpsertFile(UpsertFileDto {
                        entity_id: android_file_id.clone(),
                        folder_id: photos_folder_id.clone(),
                        blob_id: android_blob_id.clone(),
                        encrypted_dek_base64: wrapped_dek,
                        display_name: "pixel-photo.jpg".to_owned(),
                        mime_type: "image/jpeg".to_owned(),
                        plain_size_bytes: enc_meta.plain_size_bytes as i64,
                        encrypted_size_bytes: enc_meta.encrypted_size_bytes as i64,
                        chunk_size_bytes: PLAINTEXT_CHUNK_SIZE_BYTES,
                        content_hash_hex: enc_meta.blake3_hash_hex.clone(),
                        original_created_at_epoch_ms: now,
                        updated_at_epoch_ms: now,
                        is_deleted: false,
                        modified_by_device_id: android_device_id.to_owned(),
                        has_thumbnail: false,
                        thumb_encrypted_size_bytes: None,
                    }),
                ],
            };
            let journal_enc = encrypt_manifest_record(
                &init.master_key,
                ManifestRecordType::Journal,
                &journal_key,
                &serde_json::to_string(&batch).unwrap(),
                true,
            )
            .unwrap();
            provider
                .put_object(
                    &journal_key,
                    "application/octet-stream",
                    Bytes::from(journal_enc),
                )
                .await
                .unwrap();

            // 2. Run actual compiled `ciphersilo-cli` binary.
            let connect_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &[
                    "connect",
                    "--preset",
                    "custom",
                    "--endpoint",
                    &endpoint,
                    "--bucket",
                    &bucket,
                    "--region",
                    "us-east-1",
                    "--addressing",
                    "path",
                    "--device-name",
                    "Linux E2E Box",
                ],
            ))
            .unwrap();
            assert_eq!(connect_json["bucket_reachable"], true);
            assert_eq!(connect_json["existing_vault_detected"], true);
            assert_eq!(connect_json["vault_id"], vault_id);

            let unlock_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &["unlock"],
            ))
            .unwrap();
            assert_eq!(unlock_json["vault_id"], vault_id);
            assert!(unlock_json["applied_journal_count"].as_u64().unwrap() >= 1);

            let folders_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &["ls", "--folders"],
            ))
            .unwrap();
            let folder_names: Vec<&str> = folders_json
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["name"].as_str().unwrap())
                .collect();
            assert!(folder_names.contains(&"Main"));
            assert!(folder_names.contains(&"Photos"));

            let files_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &["ls"],
            ))
            .unwrap();
            assert_eq!(files_json.as_array().unwrap().len(), 1);
            assert_eq!(files_json[0]["display_name"], "pixel-photo.jpg");

            let restored_android = temp.path().join("restored-pixel-photo.jpg");
            let dl_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &[
                    "download",
                    "pixel-photo.jpg",
                    restored_android.to_str().unwrap(),
                ],
            ))
            .unwrap();
            assert_eq!(std::fs::read(&restored_android).unwrap(), android_payload);
            assert_eq!(dl_json["blake3_hash_hex"], enc_meta.blake3_hash_hex);

            let verify_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &[
                    "verify",
                    &android_file_id,
                    restored_android.to_str().unwrap(),
                ],
            ))
            .unwrap();
            assert_eq!(verify_json["verified"], true);

            // Upload a 9 MiB multipart Linux file into `Photos`.
            let linux_payload = deterministic_pattern(9 * 1024 * 1024 + 123);
            let linux_src = temp.path().join("linux-9mib.bin");
            std::fs::write(&linux_src, &linux_payload).unwrap();

            let upload_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &["upload", linux_src.to_str().unwrap(), "--folder", "Photos"],
            ))
            .unwrap();
            let linux_file_id = upload_json["file_id"].as_str().unwrap().to_owned();
            assert_eq!(upload_json["folder_id"], photos_folder_id);
            assert_eq!(
                upload_json["content_hash_hex"],
                blake3::hash(&linux_payload).to_hex().to_string()
            );

            // Download the 9 MiB file back through the CLI and verify bit-identical restore.
            let linux_restored = temp.path().join("linux-9mib-restored.bin");
            let _ = run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &["download", &linux_file_id, linux_restored.to_str().unwrap()],
            );
            assert_eq!(std::fs::read(&linux_restored).unwrap(), linux_payload);

            // Devices command shows both Android and Linux profiles.
            let devices_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &["devices"],
            ))
            .unwrap();
            let platforms: Vec<&str> = devices_json
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d["platform"].as_str().unwrap())
                .collect();
            assert!(platforms.contains(&"Android"));
            assert!(platforms.contains(&current_desktop_platform()));

            // Status reports real Tier 1 usage metrics recorded via usage sink.
            let status_json: Value = serde_json::from_str(&run_cli(
                &cli_data_dir,
                &access_key,
                &secret_key,
                &passphrase,
                &["status"],
            ))
            .unwrap();
            assert_eq!(status_json["folder_count"], 2);
            assert_eq!(status_json["file_count"], 2);
            assert!(
                status_json["usage_all_time"]["class_a_ops"]
                    .as_i64()
                    .unwrap()
                    > 0
            );
            assert!(
                status_json["usage_all_time"]["bytes_uploaded"]
                    .as_i64()
                    .unwrap()
                    > 9 * 1024 * 1024
            );

            // 3. Simulated Android pulls Linux's journal and decrypts the 9 MiB multipart blob!
            let android_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
            let android_engine =
                JournalSyncEngine::new(provider.clone(), android_store.clone(), android_device_id);
            let pull_res = android_engine
                .pull_remote_changes(&init.master_key)
                .await
                .unwrap();
            assert!(pull_res.applied_journal_count >= 1);

            let seen_by_android = android_store
                .get_file_record_by_id(&linux_file_id)
                .unwrap()
                .expect("Android must see Linux's uploaded 9 MiB file");
            assert_eq!(seen_by_android.file.folder_id, photos_folder_id);
            assert_eq!(seen_by_android.file.display_name, "linux-9mib.bin");

            let linux_dek = unwrap_file_dek(
                &init.master_key,
                &seen_by_android.file.file_id,
                &seen_by_android.file.blob_id,
                &seen_by_android.file.encrypted_dek_base64,
            )
            .unwrap();
            let remote_blob_key = blob_object_key(&seen_by_android.file.blob_id).unwrap();
            let remote_enc_bytes = provider.get_object(&remote_blob_key).await.unwrap();
            let mut decrypted_by_android = Vec::new();
            let dec_len = decrypt_blob_stream(
                &seen_by_android.file.blob_id,
                &linux_dek,
                &mut Cursor::new(&remote_enc_bytes),
                &mut decrypted_by_android,
            )
            .unwrap();
            assert_eq!(dec_len as usize, linux_payload.len());
            assert_eq!(decrypted_by_android, linux_payload);

            // Also verify Android's device profile helper compiles cleanly against DeviceProfile.
            let _: Option<DeviceProfile> =
                android_store.get_device_profile(android_device_id).unwrap();
        }
    })
    .await;

    cleanup_bucket(&provider, &admin_client, &endpoint, &bucket, &credentials).await;
    result.unwrap();
}
