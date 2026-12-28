//! Unit and orchestration tests for `ciphersilo-core::vault` (`VaultService`, `DesktopConfig`).

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use ciphersilo_core::constants::{
    blob_object_key, device_profile_object_key, thumb_object_key, SINGLE_PUT_MAX_ENCRYPTED_BYTES,
    VAULT_METADATA_KEY,
};
use ciphersilo_core::crypto::{
    decrypt_manifest_record, encrypt_thumbnail, unwrap_file_dek, FileDek,
};
use ciphersilo_core::db::{SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::keyring::{load_master_key, master_key_secret_key, InMemorySecretStore};
use ciphersilo_core::models::{
    current_desktop_platform, AddressingStyle, BackupRule, BackupSourceType, ByteRange,
    CompletedPart, ConnectionProbeResult, DeviceProfile, DeviceProfileDto, LocalPresenceState,
    ManifestRecordType, ObjectListPage, ObjectMetadata, ProviderPreset, StoredFileRecord,
    UsageTimeframe,
};
use ciphersilo_core::storage::{ByteStream, StorageProvider};
use ciphersilo_core::vault::{
    wipe_preview_cache, DesktopConfig, PreviewProgress, RuleBackupSummary, VaultService,
    MAIN_ROOT_FOLDER_ID,
};
use futures_util::stream;
use tempfile::TempDir;

#[derive(Default)]
struct MemoryStorageState {
    objects: BTreeMap<String, Vec<u8>>,
    multiparts: BTreeMap<String, (String, BTreeMap<u32, Vec<u8>>)>,
    next_upload_id: u64,
    put_object_calls: Vec<(String, usize)>,
    multipart_init_calls: Vec<String>,
    multipart_part_sizes: Vec<usize>,
    deleted_keys: Vec<String>,
    get_object_calls: usize,
    head_object_calls: usize,
    list_object_calls: usize,
}

#[derive(Default)]
struct MemoryStorage {
    state: Mutex<MemoryStorageState>,
}

impl MemoryStorage {
    fn get_bytes(&self, key: &str) -> Option<Vec<u8>> {
        self.state.lock().unwrap().objects.get(key).cloned()
    }

    fn contains(&self, key: &str) -> bool {
        self.state.lock().unwrap().objects.contains_key(key)
    }

    fn corrupt_byte(&self, key: &str, offset: usize) {
        let mut guard = self.state.lock().unwrap();
        let data = guard.objects.get_mut(key).expect("object must exist");
        data[offset] ^= 0xFF;
    }

    fn put_raw(&self, key: &str, bytes: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .objects
            .insert(key.to_owned(), bytes);
    }

    fn snapshot_multipart_stats(&self) -> (Vec<String>, Vec<usize>, Vec<(String, usize)>) {
        let guard = self.state.lock().unwrap();
        (
            guard.multipart_init_calls.clone(),
            guard.multipart_part_sizes.clone(),
            guard.put_object_calls.clone(),
        )
    }

    fn deleted_keys(&self) -> Vec<String> {
        self.state.lock().unwrap().deleted_keys.clone()
    }

    fn read_op_counts(&self) -> (usize, usize, usize) {
        let guard = self.state.lock().unwrap();
        (
            guard.get_object_calls,
            guard.head_object_calls,
            guard.list_object_calls,
        )
    }

    fn reset_read_op_counts(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.get_object_calls = 0;
        guard.head_object_calls = 0;
        guard.list_object_calls = 0;
    }
}

#[async_trait]
impl StorageProvider for MemoryStorage {
    async fn probe_bucket(&self) -> Result<ConnectionProbeResult, CoreError> {
        let existing = self.contains(VAULT_METADATA_KEY);
        Ok(ConnectionProbeResult {
            bucket_reachable: true,
            existing_vault_detected: existing,
        })
    }

    async fn head_object(&self, key: &str) -> Result<Option<ObjectMetadata>, CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.head_object_calls += 1;
        Ok(guard.objects.get(key).map(|bytes| ObjectMetadata {
            key: key.to_owned(),
            content_length: bytes.len() as u64,
            etag: Some("etag-mem".to_owned()),
            last_modified_epoch_ms: Some(1_700_000_000_000),
        }))
    }

    async fn list_objects(
        &self,
        prefix: &str,
        max_keys: u32,
        continuation_token: Option<&str>,
    ) -> Result<ObjectListPage, CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.list_object_calls += 1;
        let keys: Vec<ObjectMetadata> = guard
            .objects
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| ObjectMetadata {
                key: k.clone(),
                content_length: v.len() as u64,
                etag: Some("etag-mem".to_owned()),
                last_modified_epoch_ms: Some(1_700_000_000_000),
            })
            .collect();

        let start = continuation_token
            .and_then(|t| t.parse::<usize>().ok())
            .unwrap_or(0);
        let limit = max_keys.max(1) as usize;
        let end = (start + limit).min(keys.len());
        let slice = keys.get(start..end).unwrap_or(&[]).to_vec();
        let is_truncated = end < keys.len();
        let next_continuation_token = is_truncated.then(|| end.to_string());

        Ok(ObjectListPage {
            objects: slice,
            next_continuation_token,
            is_truncated,
        })
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.get_object_calls += 1;
        guard
            .objects
            .get(key)
            .cloned()
            .ok_or_else(|| CoreError::ObjectNotFound(key.to_owned()))
    }

    async fn get_object_stream(&self, key: &str) -> Result<ByteStream, CoreError> {
        let bytes = self.get_object(key).await?;
        let chunks: Vec<Result<Bytes, CoreError>> = bytes
            .chunks(1024 * 1024)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        Ok(Box::pin(stream::iter(chunks)))
    }

    async fn get_object_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, CoreError> {
        let bytes = self.get_object(key).await?;
        let start = range.start_inclusive as usize;
        let end = (range.end_inclusive as usize + 1).min(bytes.len());
        if start >= bytes.len() {
            return Err(CoreError::HttpFailure {
                status_code: 416,
                provider_code: Some("InvalidRange".to_owned()),
                message: "range out of bounds".to_owned(),
            });
        }
        Ok(bytes[start..end].to_vec())
    }

    async fn get_object_range_stream(
        &self,
        key: &str,
        range: ByteRange,
    ) -> Result<ByteStream, CoreError> {
        let slice = self.get_object_range(key, range).await?;
        Ok(Box::pin(stream::iter(vec![Ok(Bytes::from(slice))])))
    }

    async fn put_object(
        &self,
        key: &str,
        _content_type: &str,
        body: Bytes,
    ) -> Result<ObjectMetadata, CoreError> {
        let mut guard = self.state.lock().unwrap();
        let len = body.len();
        guard.objects.insert(key.to_owned(), body.to_vec());
        guard.put_object_calls.push((key.to_owned(), len));
        Ok(ObjectMetadata {
            key: key.to_owned(),
            content_length: len as u64,
            etag: Some("etag-put".to_owned()),
            last_modified_epoch_ms: None,
        })
    }

    async fn initiate_multipart_upload(
        &self,
        key: &str,
        _content_type: &str,
    ) -> Result<String, CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.next_upload_id += 1;
        let upload_id = format!("mp-{}", guard.next_upload_id);
        guard
            .multiparts
            .insert(upload_id.clone(), (key.to_owned(), BTreeMap::new()));
        guard.multipart_init_calls.push(key.to_owned());
        Ok(upload_id)
    }

    async fn upload_part(
        &self,
        _key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<CompletedPart, CoreError> {
        let mut guard = self.state.lock().unwrap();
        let len = body.len();
        let (_, parts) = guard
            .multiparts
            .get_mut(upload_id)
            .ok_or_else(|| CoreError::ObjectNotFound(upload_id.to_owned()))?;
        parts.insert(part_number, body.to_vec());
        guard.multipart_part_sizes.push(len);
        Ok(CompletedPart {
            part_number,
            etag: format!("etag-part-{part_number}"),
        })
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<ObjectMetadata, CoreError> {
        let mut guard = self.state.lock().unwrap();
        let (_, stored_parts) = guard
            .multiparts
            .remove(upload_id)
            .ok_or_else(|| CoreError::ObjectNotFound(upload_id.to_owned()))?;
        let mut combined = Vec::new();
        for cp in parts {
            let chunk = stored_parts
                .get(&cp.part_number)
                .ok_or_else(|| CoreError::ObjectNotFound(format!("part {}", cp.part_number)))?;
            combined.extend_from_slice(chunk);
        }
        let len = combined.len() as u64;
        guard.objects.insert(key.to_owned(), combined);
        Ok(ObjectMetadata {
            key: key.to_owned(),
            content_length: len,
            etag: Some("etag-complete".to_owned()),
            last_modified_epoch_ms: None,
        })
    }

    async fn abort_multipart_upload(&self, _key: &str, upload_id: &str) -> Result<(), CoreError> {
        self.state.lock().unwrap().multiparts.remove(upload_id);
        Ok(())
    }

    async fn delete_object(&self, key: &str) -> Result<(), CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.objects.remove(key);
        guard.deleted_keys.push(key.to_owned());
        Ok(())
    }

    async fn delete_objects(&self, keys: &[String]) -> Result<Vec<String>, CoreError> {
        let mut guard = self.state.lock().unwrap();
        for k in keys {
            guard.objects.remove(k);
            guard.deleted_keys.push(k.clone());
        }
        Ok(keys.to_vec())
    }
}

fn deterministic_pattern(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for byte in &mut out {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = (x & 0xFF) as u8;
    }
    out
}

fn make_service(
    storage: Arc<MemoryStorage>,
    store: Arc<SqliteVaultStore>,
    secrets: Arc<InMemorySecretStore>,
    device_id: &str,
) -> VaultService {
    VaultService::new(storage, store, secrets, device_id, "0.1.0")
        .with_clock(Arc::new(|| 1_798_000_000_000))
}

#[test]
fn desktop_config_save_load_round_trip() {
    let temp = TempDir::new().unwrap();
    let cfg_path = temp.path().join("nested").join("config.json");
    let cfg = DesktopConfig {
        preset: ProviderPreset::CustomS3,
        endpoint_url: "http://127.0.0.1:9000".to_owned(),
        bucket_name: "ciphersilo-test".to_owned(),
        region: "us-east-1".to_owned(),
        addressing_style: AddressingStyle::PathStyle,
        device_id: "linux-dev-1".to_owned(),
        friendly_name: "Workstation".to_owned(),
        vault_id: Some("vault-123".to_owned()),
        download_dir: temp.path().join("downloads"),
        theme_mode: "dark".to_owned(),
        minimize_to_tray: false,
        notifications_enabled: false,
        sync_interval_hours: 1,
    };
    cfg.save(&cfg_path).unwrap();
    let loaded = DesktopConfig::load(&cfg_path).unwrap();
    assert_eq!(loaded, cfg);

    let raw = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(!raw.contains("secret_access_key"));
    assert!(!raw.contains("access_key_id"));
    assert!(!raw.contains("master_key"));
}

#[test]
fn desktop_config_defaults_tray_and_notifications_for_older_json() {
    let temp = TempDir::new().unwrap();
    let cfg_path = temp.path().join("config.json");
    let legacy_json = r#"{
        "preset": "CustomS3",
        "endpoint_url": "http://127.0.0.1:9000",
        "bucket_name": "ciphersilo-legacy",
        "region": "us-east-1",
        "addressing_style": "PathStyle",
        "device_id": "linux-legacy-1",
        "friendly_name": "Legacy Workstation",
        "vault_id": "vault-legacy",
        "download_dir": "/tmp/downloads",
        "theme_mode": "system"
    }"#;
    std::fs::write(&cfg_path, legacy_json).unwrap();

    let loaded = DesktopConfig::load(&cfg_path).unwrap();
    assert!(loaded.minimize_to_tray);
    assert!(loaded.notifications_enabled);
    assert_eq!(loaded.sync_interval_hours, 6);
    assert_eq!(loaded.bucket_name, "ciphersilo-legacy");
}

#[tokio::test]
async fn init_refuses_overwrite_seeds_main_root_and_device_profile() {
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets.clone(),
        "linux-dev-init",
    );

    let init = service
        .init_new_vault("correct horse battery staple", "My Linux Box", true)
        .await
        .unwrap();

    assert_eq!(init.main_root_folder.folder_id, MAIN_ROOT_FOLDER_ID);
    assert!(init.main_root_folder.is_main_root);
    assert_eq!(init.recovery_mnemonic_words.len(), 24);
    assert!(storage.contains(VAULT_METADATA_KEY));

    // Debug output must never leak secrets (exact format check avoids BIP39 substring collisions).
    let dbg = format!("{init:?}");
    let expected_dbg = format!(
        "VaultInitOutcome {{ summary: {:?}, master_key: \"<redacted>\", recovery_mnemonic_words: \"<redacted>\", main_root_folder: {:?} }}",
        init.summary, init.main_root_folder
    );
    assert_eq!(dbg, expected_dbg);

    // MasterKey cached in secret store.
    let cached = load_master_key(
        secrets.as_ref(),
        &master_key_secret_key(&init.summary.vault_id),
    )
    .unwrap();
    assert_eq!(cached.as_ref(), Some(&init.master_key));

    // Device profile written with current desktop platform.
    let dev_key = device_profile_object_key("linux-dev-init").unwrap();
    let raw_dev = storage.get_bytes(&dev_key).expect("device profile exists");
    let dev_json = decrypt_manifest_record(
        &init.master_key,
        ManifestRecordType::DeviceProfile,
        &dev_key,
        &raw_dev,
    )
    .unwrap();
    let dto: DeviceProfileDto = serde_json::from_str(&dev_json).unwrap();
    assert_eq!(dto.platform, current_desktop_platform());
    assert_eq!(dto.friendly_name, "My Linux Box");

    // Hard safety guard: second init MUST fail with VaultAlreadyExists!
    let err = service
        .init_new_vault("another-passphrase-123", "Other", false)
        .await
        .unwrap_err();
    assert_eq!(err, CoreError::VaultAlreadyExists);

    // Probe detects existing vault summary.
    let probe = service.probe_bucket().await.unwrap();
    assert!(probe.bucket_reachable);
    assert!(probe.existing_vault_detected);
    assert_eq!(
        probe.summary.as_ref().map(|s| s.vault_id.as_str()),
        Some(init.summary.vault_id.as_str())
    );
}

#[tokio::test]
async fn upload_small_and_9mib_multipart_download_and_verify() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets.clone(),
        "linux-dev-upload",
    );

    let init = service
        .init_new_vault("strong-passphrase-42!", "Linux Dev", false)
        .await
        .unwrap();

    // Small file (single PUT).
    let small_data = b"hello CipherSilo single-PUT payload".to_vec();
    let small_path = temp.path().join("note.txt");
    std::fs::write(&small_path, &small_data).unwrap();
    let small_file = service
        .upload_file(
            &init.master_key,
            &small_path,
            MAIN_ROOT_FOLDER_ID,
            None,
            &staging_dir,
        )
        .await
        .unwrap();
    assert_eq!(
        small_file.content_hash_hex,
        blake3::hash(&small_data).to_hex().to_string()
    );
    assert!(small_file.encrypted_size_bytes as u64 <= SINGLE_PUT_MAX_ENCRYPTED_BYTES);

    // 9 MiB file (multipart upload!).
    let large_data = deterministic_pattern(9 * 1024 * 1024);
    let large_path = temp.path().join("archive.bin");
    std::fs::write(&large_path, &large_data).unwrap();
    let large_file = service
        .upload_file(
            &init.master_key,
            &large_path,
            MAIN_ROOT_FOLDER_ID,
            Some("application/octet-stream"),
            &staging_dir,
        )
        .await
        .unwrap();
    assert_eq!(
        large_file.content_hash_hex,
        blake3::hash(&large_data).to_hex().to_string()
    );

    let (mp_inits, mp_part_sizes, put_calls) = storage.snapshot_multipart_stats();
    let small_key = blob_object_key(&small_file.blob_id).unwrap();
    let large_key = blob_object_key(&large_file.blob_id).unwrap();
    assert!(put_calls.iter().any(|(k, _)| k == &small_key));
    assert_eq!(mp_inits, vec![large_key]);
    assert_eq!(mp_part_sizes.len(), 2);
    assert!(mp_part_sizes[0] >= 5 * 1024 * 1024);

    // Download both and verify bit-for-bit equality and zero leftover staging files.
    let small_dl = temp.path().join("restored").join("note.txt");
    let small_out = service
        .download_file(
            &init.master_key,
            &small_file.file_id,
            &small_dl,
            &staging_dir,
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(&small_dl).unwrap(), small_data);
    assert_eq!(small_out.blake3_hash_hex, small_file.content_hash_hex);

    let large_dl = temp.path().join("restored").join("archive.bin");
    let large_out = service
        .download_file(
            &init.master_key,
            &large_file.file_id,
            &large_dl,
            &staging_dir,
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(&large_dl).unwrap(), large_data);
    assert_eq!(large_out.blake3_hash_hex, large_file.content_hash_hex);

    assert_eq!(std::fs::read_dir(&staging_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn corrupted_blob_fails_with_authentication_failed_and_leaves_no_files() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(storage.clone(), local_store, secrets, "linux-dev-corrupt");

    let init = service
        .init_new_vault("tamper-test-passphrase!", "Linux", false)
        .await
        .unwrap();
    let src = temp.path().join("secret.bin");
    std::fs::write(&src, b"authenticated payload bytes").unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            None,
            &staging_dir,
        )
        .await
        .unwrap();

    let key = blob_object_key(&uploaded.blob_id).unwrap();
    storage.corrupt_byte(&key, 40);

    let dest = temp.path().join("should-not-exist.bin");
    let err = service
        .download_file(&init.master_key, &uploaded.file_id, &dest, &staging_dir)
        .await
        .unwrap_err();
    assert_eq!(err, CoreError::AuthenticationFailed);
    assert!(!dest.exists());
    assert_eq!(std::fs::read_dir(&staging_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn rotate_passphrase_preserves_devices_and_blobs_remain_decryptable() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(storage.clone(), local_store, secrets, "linux-dev-rotate");

    let init = service
        .init_new_vault("initial-passphrase-1", "Linux Rotator", false)
        .await
        .unwrap();
    let src = temp.path().join("doc.txt");
    let content = b"still decryptable after passphrase rotation".to_vec();
    std::fs::write(&src, &content).unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            None,
            &staging_dir,
        )
        .await
        .unwrap();

    let dev_key = device_profile_object_key("linux-dev-rotate").unwrap();
    let dev_before = storage.get_bytes(&dev_key).unwrap();
    let blob_key = blob_object_key(&uploaded.blob_id).unwrap();
    let blob_before = storage.get_bytes(&blob_key).unwrap();

    let rotated = service
        .rotate_passphrase(&init.master_key, "rotated-passphrase-2!")
        .await
        .unwrap();
    assert_eq!(rotated.vault_id, init.summary.vault_id);
    assert_eq!(
        rotated.created_at_epoch_ms,
        init.summary.created_at_epoch_ms
    );

    // devices/ and blobs/ untouched.
    assert_eq!(storage.get_bytes(&dev_key).unwrap(), dev_before);
    assert_eq!(storage.get_bytes(&blob_key).unwrap(), blob_before);

    // Old passphrase fails; new passphrase unlocks and decrypts existing blob.
    let old_err = service
        .unlock_with_passphrase("initial-passphrase-1", "Linux Rotator", false, false)
        .await
        .unwrap_err();
    assert_eq!(old_err, CoreError::WrongPassphraseOrKey);

    let unlocked = service
        .unlock_with_passphrase("rotated-passphrase-2!", "Linux Rotator", false, false)
        .await
        .unwrap();
    assert_eq!(unlocked.master_key, init.master_key);

    let dl = temp.path().join("after-rotate.txt");
    service
        .download_file(&unlocked.master_key, &uploaded.file_id, &dl, &staging_dir)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&dl).unwrap(), content);
}

#[tokio::test]
async fn delete_file_tombstones_and_garbage_collects_blob_and_thumbnail() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-del",
    );

    let init = service
        .init_new_vault("delete-gc-passphrase!", "Linux GC", false)
        .await
        .unwrap();
    let src = temp.path().join("photo.webp");
    std::fs::write(&src, b"fake webp image payload").unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            None,
            &staging_dir,
        )
        .await
        .unwrap();

    // Put a synthetic encrypted thumbnail alongside the blob to verify thumb GC too.
    let thumb_key = thumb_object_key(&uploaded.blob_id).unwrap();
    let thumb_bytes = encrypt_thumbnail(&uploaded.blob_id, &FileDek::generate(), b"thumb").unwrap();
    storage.put_raw(&thumb_key, thumb_bytes);
    let blob_key = blob_object_key(&uploaded.blob_id).unwrap();
    assert!(storage.contains(&blob_key));
    assert!(storage.contains(&thumb_key));

    service
        .delete_file(&init.master_key, &uploaded.file_id)
        .await
        .unwrap();

    assert!(!storage.contains(&blob_key));
    assert!(!storage.contains(&thumb_key));
    assert!(storage.deleted_keys().contains(&blob_key));
    assert!(storage.deleted_keys().contains(&thumb_key));
    assert!(service.list_files(None).unwrap().is_empty());

    let stored = local_store
        .get_file_record_by_id(&uploaded.file_id)
        .unwrap()
        .unwrap();
    assert!(stored.file.is_deleted);

    let _ = Cursor::new(Vec::<u8>::new());
    assert_eq!(
        service
            .usage_summary(UsageTimeframe::AllTime)
            .unwrap()
            .total_files,
        0
    );
}

#[tokio::test]
async fn rename_folder_and_delete_folder_guard_main_root() {
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(storage, local_store.clone(), secrets, "linux-dev-folders");

    let init = service
        .init_new_vault("folder-ops-passphrase!", "Linux Folders", false)
        .await
        .unwrap();

    let created = service
        .create_folder(&init.master_key, Some(MAIN_ROOT_FOLDER_ID), "Photos")
        .await
        .unwrap();
    let renamed = service
        .rename_folder(&init.master_key, &created.folder_id, "  Family Photos  ")
        .await
        .unwrap();
    assert_eq!(renamed.name, "Family Photos");

    // Blank name rejected.
    let err = service
        .rename_folder(&init.master_key, &created.folder_id, "   ")
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidConfig(_)));

    // Missing folder rejected.
    let err = service
        .rename_folder(&init.master_key, "missing-id", "Nope")
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ObjectNotFound(_)));

    // Main root deletion rejected.
    let err = service
        .delete_folder(&init.master_key, MAIN_ROOT_FOLDER_ID)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidConfig(_)));

    // Non-root deletion tombstones and removes from active list.
    service
        .delete_folder(&init.master_key, &created.folder_id)
        .await
        .unwrap();
    let active = service.list_all_folders().unwrap();
    assert!(!active.iter().any(|f| f.folder_id == created.folder_id));
    assert!(
        local_store
            .get_folder_by_id(&created.folder_id)
            .unwrap()
            .unwrap()
            .is_deleted
    );

    // Renaming a deleted folder is rejected.
    let err = service
        .rename_folder(&init.master_key, &created.folder_id, "Resurrect")
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ObjectNotFound(_)));
}

#[tokio::test]
async fn remove_device_removes_remote_and_guards_current_device() {
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(storage.clone(), local_store.clone(), secrets, "linux-local");

    let init = service
        .init_new_vault("device-rm-passphrase!", "Local Linux", false)
        .await
        .unwrap();

    // Cannot remove current device.
    let err = service.remove_device("linux-local").await.unwrap_err();
    assert_eq!(err, CoreError::CannotRemoveCurrentDevice);

    // Seed a remote Android device profile.
    let remote = DeviceProfile {
        device_id: "android-phone-1".to_owned(),
        friendly_name: "Pixel".to_owned(),
        app_version: "1.0.1".to_owned(),
        last_sync_epoch_ms: 1_798_000_000_000,
        total_class_a_ops: 5,
        total_class_b_ops: 10,
        total_bytes_up: 1024,
        total_bytes_down: 512,
        platform: "Android".to_owned(),
        first_connected_at_epoch_ms: 1_797_000_000_000,
    };
    service
        .journal_engine()
        .publish_device_profile(&init.master_key, remote)
        .await
        .unwrap();
    let remote_key = device_profile_object_key("android-phone-1").unwrap();
    assert!(storage.contains(&remote_key));

    service.remove_device("android-phone-1").await.unwrap();
    assert!(!storage.contains(&remote_key));
    assert!(local_store
        .get_device_profile("android-phone-1")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn decrypt_thumbnail_roundtrip_missing_and_invalid_webp() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-thumb",
    );

    let init = service
        .init_new_vault("thumb-test-passphrase!", "Linux Thumb", false)
        .await
        .unwrap();
    let src = temp.path().join("pic.jpg");
    std::fs::write(&src, b"jpeg payload").unwrap();
    let mut uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            None,
            &staging_dir,
        )
        .await
        .unwrap();

    // Without has_thumbnail -> Ok(None).
    assert_eq!(
        service
            .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
            .await
            .unwrap(),
        None
    );

    // Mark has_thumbnail = true without remote object -> Ok(None).
    uploaded.has_thumbnail = true;
    local_store
        .upsert_file_record(&StoredFileRecord {
            file: uploaded.clone(),
            modified_by_device_id: "linux-dev-thumb".to_owned(),
        })
        .unwrap();
    assert_eq!(
        service
            .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
            .await
            .unwrap(),
        None
    );

    // Valid CST1-encrypted WebP payload -> Ok(Some(bytes)).
    let valid_webp = b"RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00".to_vec();
    let file_dek = unwrap_file_dek(
        &init.master_key,
        &uploaded.file_id,
        &uploaded.blob_id,
        &uploaded.encrypted_dek_base64,
    )
    .unwrap();
    let thumb_key = thumb_object_key(&uploaded.blob_id).unwrap();
    let enc_valid = encrypt_thumbnail(&uploaded.blob_id, &file_dek, &valid_webp).unwrap();
    storage.put_raw(&thumb_key, enc_valid);

    let decrypted = service
        .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
        .await
        .unwrap();
    assert_eq!(decrypted.as_deref(), Some(valid_webp.as_slice()));

    // Non-WebP payload -> IntegrityCheckFailed.
    let enc_invalid = encrypt_thumbnail(&uploaded.blob_id, &file_dek, b"<html>bad</html>").unwrap();
    storage.put_raw(&thumb_key, enc_invalid);
    let err = service
        .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::IntegrityCheckFailed(_)));
}

#[tokio::test]
async fn sync_backup_rules_deduplicates_and_respects_include_videos() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let watched = temp.path().join("watched");
    std::fs::create_dir_all(&watched).unwrap();
    std::fs::write(watched.join("a.txt"), b"unique file a").unwrap();
    std::fs::write(watched.join("b.mp4"), b"video bytes").unwrap();

    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(storage, local_store.clone(), secrets, "linux-dev-rules");

    let init = service
        .init_new_vault("rules-test-passphrase!", "Linux Rules", false)
        .await
        .unwrap();

    let mut rule = BackupRule {
        rule_id: "rule-1".to_owned(),
        source_type: BackupSourceType::FsPath,
        source_identifier: watched.to_string_lossy().into_owned(),
        source_label: "Watched".to_owned(),
        target_folder_id: MAIN_ROOT_FOLDER_ID.to_owned(),
        enabled: true,
        include_videos: false,
        created_at_epoch_ms: 1_798_000_000_000,
        last_scan_cursor: None,
    };
    local_store.upsert_backup_rule(&rule).unwrap();

    // First pass: skips video, uploads a.txt.
    let first = service
        .sync_backup_rules(&init.master_key, &staging_dir)
        .await
        .unwrap();
    assert_eq!(
        first,
        RuleBackupSummary {
            scanned_count: 1,
            deduplicated_count: 0,
            uploaded_count: 1,
            failed_count: 0,
        }
    );

    // Second pass with same rule: deduplicates a.txt.
    let second = service
        .sync_backup_rules(&init.master_key, &staging_dir)
        .await
        .unwrap();
    assert_eq!(
        second,
        RuleBackupSummary {
            scanned_count: 1,
            deduplicated_count: 1,
            uploaded_count: 0,
            failed_count: 0,
        }
    );

    // Enable include_videos: deduplicates a.txt, uploads b.mp4.
    rule.include_videos = true;
    local_store.upsert_backup_rule(&rule).unwrap();
    let third = service
        .sync_backup_rules(&init.master_key, &staging_dir)
        .await
        .unwrap();
    assert_eq!(
        third,
        RuleBackupSummary {
            scanned_count: 2,
            deduplicated_count: 1,
            uploaded_count: 1,
            failed_count: 0,
        }
    );
}

#[test]
fn wipe_preview_cache_clears_contents_and_ignores_missing() {
    let temp = TempDir::new().unwrap();
    let missing = temp.path().join("does-not-exist");
    wipe_preview_cache(&missing).unwrap();

    let cache = temp.path().join("media_preview");
    std::fs::create_dir_all(cache.join("nested")).unwrap();
    std::fs::write(cache.join("thumb.webp"), b"RIFF").unwrap();
    std::fs::write(cache.join("nested").join("part.tmp"), b"temp").unwrap();

    wipe_preview_cache(&cache).unwrap();
    assert!(cache.exists());
    assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
}

#[tokio::test]
async fn download_persists_local_presence_without_journal_and_verifies_existence_and_size() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-presence",
    );

    let init = service
        .init_new_vault("presence-passphrase-123!", "Linux Presence", false)
        .await
        .unwrap();

    let src = temp.path().join("passport.pdf");
    let payload = b"0123456789abcdef0123456789abcdef".to_vec();
    std::fs::write(&src, &payload).unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            Some("application/pdf"),
            &staging_dir,
        )
        .await
        .unwrap();

    // Simulate another device or fresh cloud-only state.
    local_store
        .update_file_local_presence(&uploaded.file_id, None, LocalPresenceState::CloudOnly, 100)
        .unwrap();
    assert_eq!(local_store.pending_journal_op_count().unwrap(), 0);

    let dl_path = temp.path().join("downloads").join("passport.pdf");
    service
        .download_file(&init.master_key, &uploaded.file_id, &dl_path, &staging_dir)
        .await
        .unwrap();

    // Download persists local_uri + LocalAndBackedUp without enqueuing a journal op.
    assert_eq!(local_store.pending_journal_op_count().unwrap(), 0);
    let stored = local_store
        .get_file_record_by_id(&uploaded.file_id)
        .unwrap()
        .unwrap()
        .file;
    assert_eq!(
        stored.local_presence_state,
        LocalPresenceState::LocalAndBackedUp
    );
    assert_eq!(
        stored.local_uri.as_deref(),
        Some(dl_path.to_string_lossy().as_ref())
    );

    // list_files returns LocalAndBackedUp while file exists with matching size.
    let listed = service.list_files(Some(MAIN_ROOT_FOLDER_ID)).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].local_presence_state,
        LocalPresenceState::LocalAndBackedUp
    );

    // Deleting the downloaded file downgrades on next list_files call.
    std::fs::remove_file(&dl_path).unwrap();
    let after_delete = service.list_files(Some(MAIN_ROOT_FOLDER_ID)).unwrap();
    assert_eq!(
        after_delete[0].local_presence_state,
        LocalPresenceState::CloudOnly
    );
    assert_eq!(after_delete[0].local_uri, None);
    let persisted_after_delete = local_store
        .get_file_record_by_id(&uploaded.file_id)
        .unwrap()
        .unwrap()
        .file;
    assert_eq!(
        persisted_after_delete.local_presence_state,
        LocalPresenceState::CloudOnly
    );
    assert_eq!(persisted_after_delete.local_uri, None);

    // Re-download, then corrupt size on disk -> search_vault downgrades to CloudOnly.
    service
        .download_file(&init.master_key, &uploaded.file_id, &dl_path, &staging_dir)
        .await
        .unwrap();
    assert_eq!(
        service.list_files(Some(MAIN_ROOT_FOLDER_ID)).unwrap()[0].local_presence_state,
        LocalPresenceState::LocalAndBackedUp
    );
    std::fs::write(&dl_path, b"truncated").unwrap();
    let (_, matched_files) = service.search_vault("passport").unwrap();
    assert_eq!(matched_files.len(), 1);
    assert_eq!(
        matched_files[0].local_presence_state,
        LocalPresenceState::CloudOnly
    );
    assert_eq!(matched_files[0].local_uri, None);
    assert_eq!(
        local_store
            .get_file_record_by_id(&uploaded.file_id)
            .unwrap()
            .unwrap()
            .file
            .local_uri,
        None
    );
}

#[tokio::test]
async fn search_vault_finds_nested_matches_and_handles_blank_query() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(storage, local_store.clone(), secrets, "linux-dev-search");

    let init = service
        .init_new_vault("search-passphrase-123!", "Linux Search", false)
        .await
        .unwrap();

    let docs = service
        .create_folder(&init.master_key, Some(MAIN_ROOT_FOLDER_ID), "Documents")
        .await
        .unwrap();
    let taxes = service
        .create_folder(&init.master_key, Some(&docs.folder_id), "Taxes 2026")
        .await
        .unwrap();

    let file_path = temp.path().join("tax-return-2026.pdf");
    std::fs::write(&file_path, b"tax data payload").unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &file_path,
            &taxes.folder_id,
            Some("application/pdf"),
            &staging_dir,
        )
        .await
        .unwrap();

    // Blank query returns empty.
    let (empty_folders, empty_files) = service.search_vault("   ").unwrap();
    assert!(empty_folders.is_empty());
    assert!(empty_files.is_empty());

    // Remove local source file so search_vault proves it runs verify_local_presence.
    std::fs::remove_file(&file_path).unwrap();

    let (folders, files) = service.search_vault("2026").unwrap();
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].folder_id, taxes.folder_id);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].file_id, uploaded.file_id);
    assert_eq!(files[0].local_presence_state, LocalPresenceState::CloudOnly);
    assert_eq!(files[0].local_uri, None);
}

fn write_test_png(path: &std::path::Path, width: u32, height: u32) {
    let mut img = image::RgbaImage::new(width, height);
    for (x, y, px) in img.enumerate_pixels_mut() {
        *px = image::Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255]);
    }
    img.save(path).unwrap();
}

#[tokio::test]
async fn upload_photo_uploads_encrypted_thumbnail_before_journal_and_isolates_corrupt_files() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-thumb",
    );

    let init = service
        .init_new_vault("thumb-passphrase-123!", "Linux Thumb", false)
        .await
        .unwrap();

    let before_calls = storage.snapshot_multipart_stats().2.len();

    let photo_path = temp.path().join("sunset.png");
    write_test_png(&photo_path, 400, 300);

    let uploaded = service
        .upload_file(
            &init.master_key,
            &photo_path,
            MAIN_ROOT_FOLDER_ID,
            Some("image/png"),
            &staging_dir,
        )
        .await
        .unwrap();

    assert!(uploaded.has_thumbnail);
    assert!(uploaded.thumb_encrypted_size_bytes.is_some());

    let thumb_key = thumb_object_key(&uploaded.blob_id).unwrap();
    assert!(storage.contains(&thumb_key));

    let calls = storage.snapshot_multipart_stats().2;
    let new_calls = &calls[before_calls..];
    let thumb_idx = new_calls
        .iter()
        .position(|(k, _)| k == &thumb_key)
        .expect("thumbnail PUT must be recorded");
    let journal_idx = new_calls
        .iter()
        .position(|(k, _)| k.starts_with(ciphersilo_core::constants::JOURNALS_PREFIX))
        .expect("journal PUT must be recorded");
    assert!(
        thumb_idx < journal_idx,
        "thumbnail must be uploaded BEFORE journal flush"
    );

    let decrypted_webp = service
        .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
        .await
        .unwrap()
        .expect("thumbnail should decrypt");
    assert_eq!(&decrypted_webp[0..4], b"RIFF");
    assert_eq!(&decrypted_webp[8..12], b"WEBP");

    // Corrupt PNG isolates thumbnail failure and still uploads blob cleanly.
    let corrupt_path = temp.path().join("corrupt.png");
    std::fs::write(&corrupt_path, b"not-a-real-png-at-all").unwrap();
    let corrupt_uploaded = service
        .upload_file(
            &init.master_key,
            &corrupt_path,
            MAIN_ROOT_FOLDER_ID,
            Some("image/png"),
            &staging_dir,
        )
        .await
        .unwrap();
    assert!(!corrupt_uploaded.has_thumbnail);
    assert_eq!(corrupt_uploaded.thumb_encrypted_size_bytes, None);
    let corrupt_thumb_key = thumb_object_key(&corrupt_uploaded.blob_id).unwrap();
    assert!(!storage.contains(&corrupt_thumb_key));
}

#[tokio::test]
async fn generate_missing_thumbnails_backfills_and_respects_cancel() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-backfill",
    );

    let init = service
        .init_new_vault("backfill-passphrase-123!", "Linux Backfill", false)
        .await
        .unwrap();

    let photo_path = temp.path().join("legacy-photo.png");
    write_test_png(&photo_path, 320, 240);
    let mut uploaded = service
        .upload_file(
            &init.master_key,
            &photo_path,
            MAIN_ROOT_FOLDER_ID,
            Some("image/png"),
            &staging_dir,
        )
        .await
        .unwrap();

    // Simulate a legacy photo row uploaded before desktop thumbnail generation existed.
    let old_thumb_key = thumb_object_key(&uploaded.blob_id).unwrap();
    storage.state.lock().unwrap().objects.remove(&old_thumb_key);
    uploaded.has_thumbnail = false;
    uploaded.thumb_encrypted_size_bytes = None;
    local_store
        .upsert_file_record(&StoredFileRecord {
            file: uploaded.clone(),
            modified_by_device_id: "linux-dev-backfill".to_owned(),
        })
        .unwrap();

    // Cancel immediately -> 0 generated, cancelled == true
    let cancel_now = Arc::new(AtomicBool::new(true));
    let cancelled_progress = service
        .generate_missing_thumbnails(&init.master_key, cancel_now, |_| {})
        .await
        .unwrap();
    assert_eq!(cancelled_progress.total, 1);
    assert_eq!(cancelled_progress.generated, 0);
    assert!(cancelled_progress.cancelled);
    assert!(!storage.contains(&old_thumb_key));

    // Run without cancel -> backfills SQLite + storage + journal
    let mut events = Vec::new();
    let progress = service
        .generate_missing_thumbnails(&init.master_key, Arc::new(AtomicBool::new(false)), |p| {
            events.push(p.clone());
        })
        .await
        .unwrap();
    assert_eq!(progress.total, 1);
    assert_eq!(progress.processed, 1);
    assert_eq!(progress.generated, 1);
    assert_eq!(progress.failed, 0);
    assert!(!progress.cancelled);
    assert!(events.len() >= 2);
    assert!(storage.contains(&old_thumb_key));

    let refreshed = local_store
        .get_file_record_by_id(&uploaded.file_id)
        .unwrap()
        .unwrap()
        .file;
    assert!(refreshed.has_thumbnail);
    assert!(refreshed.thumb_encrypted_size_bytes.is_some());

    let webp = service
        .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
        .await
        .unwrap()
        .expect("backfilled thumbnail should decrypt");
    assert_eq!(&webp[0..4], b"RIFF");
    assert_eq!(&webp[8..12], b"WEBP");
}

#[tokio::test]
async fn rotate_passphrase_verified_checks_current_passphrase() {
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(storage, local_store, secrets, "linux-dev-rotate");

    let init = service
        .init_new_vault("old-passphrase-123!", "Linux Rotate", false)
        .await
        .unwrap();

    // Wrong current passphrase fails cleanly
    let err = service
        .rotate_passphrase_verified("wrong-passphrase", &init.master_key, "new-passphrase-456!")
        .await
        .unwrap_err();
    assert_eq!(err, CoreError::WrongPassphraseOrKey);

    // Right current passphrase succeeds
    let summary = service
        .rotate_passphrase_verified(
            "old-passphrase-123!",
            &init.master_key,
            "new-passphrase-456!",
        )
        .await
        .unwrap();
    assert_eq!(summary.vault_id, init.summary.vault_id);

    // Old passphrase rejected, new passphrase unlocks
    let old_err = service
        .unlock_with_passphrase("old-passphrase-123!", "Linux Rotate", false, false)
        .await
        .unwrap_err();
    assert_eq!(old_err, CoreError::WrongPassphraseOrKey);

    let unlocked = service
        .unlock_with_passphrase("new-passphrase-456!", "Linux Rotate", false, false)
        .await
        .unwrap();
    assert_eq!(unlocked.master_key.as_bytes(), init.master_key.as_bytes());
}

#[tokio::test]
async fn prepare_file_preview_local_first_performs_zero_s3_ops() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let preview_dir = temp.path().join("preview");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-preview-local",
    );

    let init = service
        .init_new_vault("preview-local-passphrase!", "Linux Preview", false)
        .await
        .unwrap();

    let src = temp.path().join("local-song.mp3");
    let payload = b"ID3-local-audio-bytes-for-preview".to_vec();
    std::fs::write(&src, &payload).unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            Some("audio/mpeg"),
            &staging_dir,
        )
        .await
        .unwrap();

    storage.reset_read_op_counts();
    let events = Arc::new(Mutex::new(Vec::<PreviewProgress>::new()));
    let events_cb = events.clone();

    let prepared = service
        .prepare_file_preview(
            &init.master_key,
            &uploaded.file_id,
            &preview_dir,
            &staging_dir,
            Arc::new(AtomicBool::new(false)),
            move |p| events_cb.lock().unwrap().push(p),
        )
        .await
        .unwrap();

    assert!(!prepared.is_ephemeral);
    assert_eq!(prepared.path, src);
    assert_eq!(prepared.plain_size_bytes, payload.len() as u64);
    assert_eq!(storage.read_op_counts(), (0, 0, 0));
    assert!(!preview_dir.exists());
    let recorded = events.lock().unwrap();
    assert_eq!(
        recorded.last().copied(),
        Some(PreviewProgress {
            bytes_decrypted: payload.len() as u64,
            total_bytes: payload.len() as u64,
        })
    );
}

#[tokio::test]
async fn prepare_file_preview_cloud_only_writes_to_preview_dir_and_emits_progress() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let preview_dir = temp.path().join("preview");
    let download_dir = temp.path().join("downloads");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-preview-cloud",
    );

    let init = service
        .init_new_vault("preview-cloud-passphrase!", "Linux Preview", false)
        .await
        .unwrap();

    let src = temp.path().join("clip.mp4");
    let payload = deterministic_pattern(4 * 1024 * 1024 + 200_000);
    std::fs::write(&src, &payload).unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            Some("video/mp4"),
            &staging_dir,
        )
        .await
        .unwrap();

    // Mark CloudOnly and remove source file.
    std::fs::remove_file(&src).unwrap();
    local_store
        .update_file_local_presence(&uploaded.file_id, None, LocalPresenceState::CloudOnly, 100)
        .unwrap();

    let events = Arc::new(Mutex::new(Vec::<PreviewProgress>::new()));
    let events_cb = events.clone();

    let prepared = service
        .prepare_file_preview(
            &init.master_key,
            &uploaded.file_id,
            &preview_dir,
            &staging_dir,
            Arc::new(AtomicBool::new(false)),
            move |p| events_cb.lock().unwrap().push(p),
        )
        .await
        .unwrap();

    assert!(prepared.is_ephemeral);
    assert!(prepared.path.starts_with(&preview_dir));
    assert!(!download_dir.exists());
    assert_eq!(
        prepared.path.extension().and_then(|e| e.to_str()),
        Some("mp4")
    );
    assert_eq!(std::fs::read(&prepared.path).unwrap(), payload);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&preview_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&prepared.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let recorded = events.lock().unwrap();
    assert!(recorded.len() >= 2);
    assert_eq!(
        recorded.last().copied(),
        Some(PreviewProgress {
            bytes_decrypted: payload.len() as u64,
            total_bytes: payload.len() as u64,
        })
    );

    // Local presence state must stay CloudOnly.
    let stored = local_store
        .get_file_record_by_id(&uploaded.file_id)
        .unwrap()
        .unwrap()
        .file;
    assert_eq!(stored.local_presence_state, LocalPresenceState::CloudOnly);
    assert_eq!(stored.local_uri, None);

    // Zero .tmp files in staging_dir or preview_dir.
    assert_eq!(std::fs::read_dir(&staging_dir).unwrap().count(), 0);
    let preview_entries: Vec<_> = std::fs::read_dir(&preview_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(preview_entries, vec![prepared.path]);
}

#[tokio::test]
async fn prepare_file_preview_cancelled_returns_cancelled_and_leaves_no_files() {
    let temp = TempDir::new().unwrap();
    let staging_dir = temp.path().join("staging");
    let preview_dir = temp.path().join("preview");
    let storage = Arc::new(MemoryStorage::default());
    let local_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let secrets = Arc::new(InMemorySecretStore::new());
    let service = make_service(
        storage.clone(),
        local_store.clone(),
        secrets,
        "linux-dev-preview-cancel",
    );

    let init = service
        .init_new_vault("preview-cancel-passphrase!", "Linux Preview", false)
        .await
        .unwrap();

    let src = temp.path().join("video.webm");
    std::fs::write(&src, b"webm payload").unwrap();
    let uploaded = service
        .upload_file(
            &init.master_key,
            &src,
            MAIN_ROOT_FOLDER_ID,
            Some("video/webm"),
            &staging_dir,
        )
        .await
        .unwrap();
    std::fs::remove_file(&src).unwrap();
    local_store
        .update_file_local_presence(&uploaded.file_id, None, LocalPresenceState::CloudOnly, 100)
        .unwrap();

    storage.reset_read_op_counts();
    let err = service
        .prepare_file_preview(
            &init.master_key,
            &uploaded.file_id,
            &preview_dir,
            &staging_dir,
            Arc::new(AtomicBool::new(true)),
            |_| {},
        )
        .await
        .unwrap_err();

    assert_eq!(err, CoreError::Cancelled);
    assert_eq!(storage.read_op_counts(), (0, 0, 0));
    assert!(!preview_dir.exists());
    assert_eq!(std::fs::read_dir(&staging_dir).unwrap().count(), 0);
}
