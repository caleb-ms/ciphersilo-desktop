//! Unit and orchestration tests for `ciphersilo-core::vault` (`VaultService`, `DesktopConfig`).

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use ciphersilo_core::constants::{
    blob_object_key, device_profile_object_key, thumb_object_key, SINGLE_PUT_MAX_ENCRYPTED_BYTES,
    VAULT_METADATA_KEY,
};
use ciphersilo_core::crypto::{decrypt_manifest_record, encrypt_thumbnail, FileDek};
use ciphersilo_core::db::{SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::keyring::{load_master_key, master_key_secret_key, InMemorySecretStore};
use ciphersilo_core::models::{
    current_desktop_platform, AddressingStyle, ByteRange, CompletedPart, ConnectionProbeResult,
    DeviceProfileDto, ManifestRecordType, ObjectListPage, ObjectMetadata, ProviderPreset,
    UsageTimeframe,
};
use ciphersilo_core::storage::{ByteStream, StorageProvider};
use ciphersilo_core::vault::{DesktopConfig, VaultService, MAIN_ROOT_FOLDER_ID};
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
        let guard = self.state.lock().unwrap();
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
        let guard = self.state.lock().unwrap();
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
        let guard = self.state.lock().unwrap();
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
    };
    cfg.save(&cfg_path).unwrap();
    let loaded = DesktopConfig::load(&cfg_path).unwrap();
    assert_eq!(loaded, cfg);

    let raw = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(!raw.contains("secret_access_key"));
    assert!(!raw.contains("access_key_id"));
    assert!(!raw.contains("master_key"));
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

    // Debug output must never leak secrets.
    let dbg = format!("{init:?}");
    assert!(!dbg.contains(&init.recovery_mnemonic_words[0]));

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
