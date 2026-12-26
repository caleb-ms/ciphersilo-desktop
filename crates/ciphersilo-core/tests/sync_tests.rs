//! Sync engine, LWW convergence, snapshot compaction, device profiles,
//! read-only BLAKE3 reconciliation, and folder watcher tests.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ciphersilo_core::constants::{
    device_profile_object_key, DEVICES_PREFIX, JOURNALS_PREFIX, PLAINTEXT_CHUNK_SIZE_BYTES,
    SNAPSHOTS_PREFIX,
};
use ciphersilo_core::crypto::{
    create_vault_envelope, encrypt_manifest_record, rotate_passphrase, unlock_with_passphrase,
    MasterKey,
};
use ciphersilo_core::db::{SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::models::{
    current_desktop_platform, ByteRange, CompletedPart, ConnectionProbeResult, DeviceProfile,
    LocalPresenceState, ManifestRecordType, ObjectListPage, ObjectMetadata, VaultFile, VaultFolder,
};
use ciphersilo_core::storage::{ByteStream, StorageProvider};
use ciphersilo_core::sync::{FolderWatcher, JournalSyncEngine, LocalReconciliationEngine};

#[derive(Default)]
struct InMemoryStorageProvider {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    get_count: AtomicUsize,
    put_count: AtomicUsize,
}

impl InMemoryStorageProvider {
    fn new() -> Self {
        Self::default()
    }

    fn reset_counters(&self) {
        self.get_count.store(0, Ordering::SeqCst);
        self.put_count.store(0, Ordering::SeqCst);
    }

    fn gets(&self) -> usize {
        self.get_count.load(Ordering::SeqCst)
    }

    fn keys_with_prefix(&self, prefix: &str) -> Vec<String> {
        self.objects
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }

    fn insert_raw(&self, key: &str, bytes: Vec<u8>) {
        self.objects.lock().unwrap().insert(key.to_owned(), bytes);
    }

    fn all_raw_bytes(&self) -> Vec<u8> {
        let mut combined = Vec::new();
        for bytes in self.objects.lock().unwrap().values() {
            combined.extend_from_slice(bytes);
        }
        combined
    }
}

#[async_trait]
impl StorageProvider for InMemoryStorageProvider {
    async fn probe_bucket(&self) -> Result<ConnectionProbeResult, CoreError> {
        Ok(ConnectionProbeResult {
            bucket_reachable: true,
            existing_vault_detected: self.objects.lock().unwrap().contains_key("vault.json"),
        })
    }

    async fn head_object(&self, key: &str) -> Result<Option<ObjectMetadata>, CoreError> {
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .map(|bytes| ObjectMetadata {
                key: key.to_owned(),
                content_length: bytes.len() as u64,
                etag: Some("etag".to_owned()),
                last_modified_epoch_ms: Some(0),
            }))
    }

    async fn list_objects(
        &self,
        prefix: &str,
        max_keys: u32,
        continuation_token: Option<&str>,
    ) -> Result<ObjectListPage, CoreError> {
        let keys: Vec<(String, u64)> = self
            .objects
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.len() as u64))
            .collect();
        let start = continuation_token
            .and_then(|t| t.parse::<usize>().ok())
            .unwrap_or(0);
        let limit = max_keys.max(1) as usize;
        let end = (start + limit).min(keys.len());
        let is_truncated = end < keys.len();
        let objects = keys[start..end]
            .iter()
            .map(|(k, len)| ObjectMetadata {
                key: k.clone(),
                content_length: *len,
                etag: Some("etag".to_owned()),
                last_modified_epoch_ms: Some(0),
            })
            .collect();
        Ok(ObjectListPage {
            objects,
            next_continuation_token: if is_truncated {
                Some(end.to_string())
            } else {
                None
            },
            is_truncated,
        })
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, CoreError> {
        self.get_count.fetch_add(1, Ordering::SeqCst);
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| CoreError::ObjectNotFound(key.to_owned()))
    }

    async fn get_object_stream(&self, _key: &str) -> Result<ByteStream, CoreError> {
        Err(CoreError::Internal("unused in sync tests".to_owned()))
    }

    async fn get_object_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, CoreError> {
        let full = self.get_object(key).await?;
        Ok(full[range.start_inclusive as usize..=range.end_inclusive as usize].to_vec())
    }

    async fn get_object_range_stream(
        &self,
        _key: &str,
        _range: ByteRange,
    ) -> Result<ByteStream, CoreError> {
        Err(CoreError::Internal("unused in sync tests".to_owned()))
    }

    async fn put_object(
        &self,
        key: &str,
        _content_type: &str,
        body: Bytes,
    ) -> Result<ObjectMetadata, CoreError> {
        self.put_count.fetch_add(1, Ordering::SeqCst);
        let len = body.len() as u64;
        self.objects
            .lock()
            .unwrap()
            .insert(key.to_owned(), body.to_vec());
        Ok(ObjectMetadata {
            key: key.to_owned(),
            content_length: len,
            etag: Some("etag".to_owned()),
            last_modified_epoch_ms: Some(0),
        })
    }

    async fn initiate_multipart_upload(
        &self,
        _key: &str,
        _content_type: &str,
    ) -> Result<String, CoreError> {
        Err(CoreError::Internal("unused in sync tests".to_owned()))
    }

    async fn upload_part(
        &self,
        _key: &str,
        _upload_id: &str,
        _part_number: u32,
        _body: Bytes,
    ) -> Result<CompletedPart, CoreError> {
        Err(CoreError::Internal("unused in sync tests".to_owned()))
    }

    async fn complete_multipart_upload(
        &self,
        _key: &str,
        _upload_id: &str,
        _parts: &[CompletedPart],
    ) -> Result<ObjectMetadata, CoreError> {
        Err(CoreError::Internal("unused in sync tests".to_owned()))
    }

    async fn abort_multipart_upload(&self, _key: &str, _upload_id: &str) -> Result<(), CoreError> {
        Ok(())
    }

    async fn delete_object(&self, key: &str) -> Result<(), CoreError> {
        self.objects.lock().unwrap().remove(key);
        Ok(())
    }

    async fn delete_objects(&self, keys: &[String]) -> Result<Vec<String>, CoreError> {
        let mut guard = self.objects.lock().unwrap();
        for key in keys {
            guard.remove(key);
        }
        Ok(keys.to_vec())
    }
}

fn make_folder(id: &str, name: &str, is_main_root: bool, ts: i64, is_deleted: bool) -> VaultFolder {
    VaultFolder {
        folder_id: id.to_owned(),
        parent_id: if is_main_root {
            None
        } else {
            Some("root".to_owned())
        },
        name: name.to_owned(),
        is_main_root,
        created_at_epoch_ms: 1_000,
        updated_at_epoch_ms: ts,
        is_deleted,
        modified_by_device_id: "ignored-overridden".to_owned(),
    }
}

fn make_file(
    id: &str,
    name: &str,
    ts: i64,
    is_deleted: bool,
    local_uri: Option<&str>,
) -> VaultFile {
    VaultFile {
        file_id: id.to_owned(),
        folder_id: "root".to_owned(),
        blob_id: "0123456789abcdef0123456789abcdef".to_owned(),
        encrypted_dek_base64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        display_name: name.to_owned(),
        mime_type: "image/png".to_owned(),
        plain_size_bytes: 123,
        encrypted_size_bytes: 171,
        chunk_size_bytes: PLAINTEXT_CHUNK_SIZE_BYTES,
        content_hash_hex: "deadbeef".to_owned(),
        original_created_at_epoch_ms: 1_000,
        updated_at_epoch_ms: ts,
        is_deleted,
        local_uri: local_uri.map(str::to_owned),
        local_presence_state: if local_uri.is_some() {
            LocalPresenceState::LocalAndBackedUp
        } else {
            LocalPresenceState::CloudOnly
        },
        local_last_checked_at_epoch_ms: local_uri.map(|_| ts),
        has_thumbnail: false,
        thumb_encrypted_size_bytes: None,
    }
}

#[tokio::test]
async fn dual_device_lww_convergence_batching_tombstones_and_zero_plaintext() {
    let storage = Arc::new(InMemoryStorageProvider::new());
    let mk = MasterKey::generate();

    let linux_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let android_store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());

    let linux_clock = Arc::new(AtomicI64::new(10_000));
    let android_clock = Arc::new(AtomicI64::new(10_000));

    let lc = Arc::clone(&linux_clock);
    let ac = Arc::clone(&android_clock);

    let linux = JournalSyncEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageProvider>,
        Arc::clone(&linux_store) as Arc<dyn VaultLocalStore>,
        "device-linux",
    )
    .with_clock(Arc::new(move || lc.load(Ordering::SeqCst)));

    let android = JournalSyncEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageProvider>,
        Arc::clone(&android_store) as Arc<dyn VaultLocalStore>,
        "device-android",
    )
    .with_clock(Arc::new(move || ac.load(Ordering::SeqCst)));

    // 1. Batching check: 4 mutations on Linux flush into ONE journal object.
    linux
        .record_local_folder_mutation(make_folder("root", "Main", true, 10_000, false))
        .unwrap();
    linux
        .record_local_folder_mutation(make_folder(
            "f-photos",
            "SecretTaxDocs",
            false,
            10_000,
            false,
        ))
        .unwrap();
    linux
        .record_local_file_mutation(make_file(
            "file-win",
            "passport_scan.png",
            10_000,
            false,
            Some("/home/caleb/passport_scan.png"),
        ))
        .unwrap();
    linux
        .record_local_file_mutation(make_file(
            "file-tomb",
            "delete_me_forever.png",
            10_000,
            false,
            None,
        ))
        .unwrap();

    assert_eq!(linux_store.pending_journal_op_count().unwrap(), 4);
    let seq = linux.flush_pending_journal(&mk).await.unwrap();
    assert_eq!(seq, Some(1));
    assert_eq!(linux_store.pending_journal_op_count().unwrap(), 0);
    assert_eq!(storage.keys_with_prefix(JOURNALS_PREFIX).len(), 1);

    // Zero plaintext filenames or folder names in raw bucket bytes.
    let raw_bucket = String::from_utf8_lossy(&storage.all_raw_bytes()).into_owned();
    for secret in [
        "SecretTaxDocs",
        "passport_scan.png",
        "delete_me_forever.png",
    ] {
        assert!(
            !raw_bucket.contains(secret),
            "plaintext leak detected: {secret}"
        );
    }

    // Android pulls initial state.
    android.pull_remote_changes(&mk).await.unwrap();
    assert_eq!(
        android_store
            .get_file_record_by_id("file-win")
            .unwrap()
            .unwrap()
            .file
            .local_presence_state,
        LocalPresenceState::CloudOnly
    );

    // 2. Concurrent offline edits:
    // - Same timestamp tie-breaker on `file-win`: "device-linux" > "device-android" lexicographically.
    linux_clock.store(20_000, Ordering::SeqCst);
    android_clock.store(20_000, Ordering::SeqCst);
    linux
        .record_local_file_mutation(make_file(
            "file-win",
            "linux-tie-winner.png",
            20_000,
            false,
            None,
        ))
        .unwrap();
    android
        .record_local_file_mutation(make_file(
            "file-win",
            "android-tie-loser.png",
            20_000,
            false,
            None,
        ))
        .unwrap();

    // - Newer timestamp wins on `f-photos`.
    android_clock.store(25_000, Ordering::SeqCst);
    android
        .record_local_folder_mutation(make_folder(
            "f-photos",
            "RenamedByAndroid",
            false,
            25_000,
            false,
        ))
        .unwrap();

    // - Permanent delete tombstone on `file-tomb` at ts=15_000 beats later edit at ts=30_000.
    android_clock.store(15_000, Ordering::SeqCst);
    android
        .record_local_file_mutation(make_file(
            "file-tomb",
            "delete_me_forever.png",
            15_000,
            true,
            None,
        ))
        .unwrap();
    linux_clock.store(30_000, Ordering::SeqCst);
    linux
        .record_local_file_mutation(make_file(
            "file-tomb",
            "try-resurrect.png",
            30_000,
            false,
            None,
        ))
        .unwrap();

    // - Attempt to tombstone Main root must be rejected by LWW policy.
    android_clock.store(40_000, Ordering::SeqCst);
    android
        .record_local_folder_mutation(make_folder("root", "Main", true, 40_000, true))
        .unwrap();

    // Both devices flush then pull each other's journals.
    linux.sync_cycle(&mk).await.unwrap();
    android.sync_cycle(&mk).await.unwrap();
    linux.pull_remote_changes(&mk).await.unwrap();

    // Verify exact convergence across both SQLite stores.
    let linux_win = linux_store
        .get_file_record_by_id("file-win")
        .unwrap()
        .unwrap();
    let android_win = android_store
        .get_file_record_by_id("file-win")
        .unwrap()
        .unwrap();
    assert_eq!(linux_win.file.display_name, "linux-tie-winner.png");
    assert_eq!(android_win.file.display_name, "linux-tie-winner.png");
    // Device-local presence preserved on Linux across remote sync!
    assert_eq!(
        linux_win.file.local_uri.as_deref(),
        Some("/home/caleb/passport_scan.png")
    );
    assert_eq!(
        linux_win.file.local_presence_state,
        LocalPresenceState::LocalAndBackedUp
    );
    assert_eq!(android_win.file.local_uri, None);

    let linux_photos = linux_store.get_folder_by_id("f-photos").unwrap().unwrap();
    let android_photos = android_store.get_folder_by_id("f-photos").unwrap().unwrap();
    assert_eq!(linux_photos.name, "RenamedByAndroid");
    assert_eq!(android_photos.name, "RenamedByAndroid");

    assert!(
        linux_store
            .get_file_record_by_id("file-tomb")
            .unwrap()
            .unwrap()
            .file
            .is_deleted
    );
    assert!(
        android_store
            .get_file_record_by_id("file-tomb")
            .unwrap()
            .unwrap()
            .file
            .is_deleted
    );

    let linux_root = linux_store.get_main_root_folder().unwrap().unwrap();
    let android_root = android_store.get_main_root_folder().unwrap().unwrap();
    assert!(!linux_root.is_deleted);
    assert!(!android_root.is_deleted);
    assert!(linux_root.is_main_root);
    assert!(android_root.is_main_root);
}

#[tokio::test]
async fn snapshot_compaction_and_brand_new_device_c_hydration() {
    let storage = Arc::new(InMemoryStorageProvider::new());
    let mk = MasterKey::generate();
    let clock = Arc::new(AtomicI64::new(1_000));

    let store_a = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let c_a = Arc::clone(&clock);
    let device_a = JournalSyncEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageProvider>,
        Arc::clone(&store_a) as Arc<dyn VaultLocalStore>,
        "device-a",
    )
    .with_compaction_threshold(3)
    .with_clock(Arc::new(move || c_a.load(Ordering::SeqCst)));

    // 3 sync cycles -> threshold reached -> snapshot created covering seq 1..=3.
    for i in 1..=3 {
        clock.store(1_000 * i, Ordering::SeqCst);
        device_a
            .record_local_folder_mutation(make_folder(
                &format!("f-{i}"),
                &format!("Folder {i}"),
                false,
                1_000 * i,
                false,
            ))
            .unwrap();
        let res = device_a.sync_cycle(&mk).await.unwrap();
        if i < 3 {
            assert!(res.created_snapshot_id.is_none());
        } else {
            assert!(res.created_snapshot_id.is_some());
        }
    }
    assert_eq!(storage.keys_with_prefix(SNAPSHOTS_PREFIX).len(), 1);

    // 4th mutation after snapshot (seq 4).
    clock.store(4_000, Ordering::SeqCst);
    device_a
        .record_local_folder_mutation(make_folder("f-4", "Folder 4", false, 4_000, false))
        .unwrap();
    let seq4 = device_a.flush_pending_journal(&mk).await.unwrap();
    assert_eq!(seq4, Some(4));

    // Brand-new Device C must perform ONLY 2 GETs: 1 snapshot + 1 journal (seq 4).
    let store_c = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let device_c = JournalSyncEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageProvider>,
        Arc::clone(&store_c) as Arc<dyn VaultLocalStore>,
        "device-c",
    );

    storage.reset_counters();
    let summary = device_c.pull_remote_changes(&mk).await.unwrap();
    assert_eq!(storage.gets(), 2);
    assert!(summary.applied_snapshot_id.is_some());
    assert_eq!(summary.applied_journal_count, 1);
    assert_eq!(summary.uncompacted_journal_count, 1);
    assert_eq!(store_c.get_all_active_folders().unwrap().len(), 4);

    // Device C recorded snapshot ID on its OWN watermark even though snapshot had no ops for C.
    let c_wm = store_c.get_watermark("device-c").unwrap().unwrap();
    assert_eq!(c_wm.last_snapshot_id, summary.applied_snapshot_id);

    // Re-pulling is a no-op with 0 GETs.
    storage.reset_counters();
    let second = device_c.pull_remote_changes(&mk).await.unwrap();
    assert_eq!(storage.gets(), 0);
    assert!(second.applied_snapshot_id.is_none());
    assert_eq!(second.applied_journal_count, 0);
}

#[tokio::test]
async fn device_profiles_platform_defaults_pruning_and_rotation_safety() {
    let storage = Arc::new(InMemoryStorageProvider::new());
    let init =
        create_vault_envelope("vault-d3-test", "correct horse battery staple", 1_000).unwrap();
    let mk = init.master_key;

    let store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let engine = JournalSyncEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageProvider>,
        Arc::clone(&store) as Arc<dyn VaultLocalStore>,
        "device-linux",
    );

    // Publish desktop profile with blank platform -> defaults to current_desktop_platform() ("Linux").
    engine
        .publish_device_profile(
            &mk,
            DeviceProfile {
                device_id: "device-linux".to_owned(),
                friendly_name: "Linux Laptop".to_owned(),
                app_version: "0.1.0".to_owned(),
                last_sync_epoch_ms: 5_000,
                total_class_a_ops: 10,
                total_class_b_ops: 20,
                total_bytes_up: 1000,
                total_bytes_down: 2000,
                platform: String::new(),
                first_connected_at_epoch_ms: 0,
            },
        )
        .await
        .unwrap();

    // Update profile with first_connected = 0 -> must preserve 5_000.
    engine
        .publish_device_profile(
            &mk,
            DeviceProfile {
                device_id: "device-linux".to_owned(),
                friendly_name: "Linux Laptop".to_owned(),
                app_version: "0.1.1".to_owned(),
                last_sync_epoch_ms: 9_000,
                total_class_a_ops: 12,
                total_class_b_ops: 25,
                total_bytes_up: 1200,
                total_bytes_down: 2500,
                platform: current_desktop_platform().to_owned(),
                first_connected_at_epoch_ms: 0,
            },
        )
        .await
        .unwrap();

    // Inject legacy Android v1.0.0 profile (omits platform & firstConnectedAtEpochMs).
    let legacy_key = device_profile_object_key("android-legacy").unwrap();
    let legacy_json = r#"{"deviceId":"android-legacy","friendlyName":"Pixel 7","appVersion":"1.0.0","lastSyncEpochMs":4000}"#;
    let legacy_enc = encrypt_manifest_record(
        &mk,
        ManifestRecordType::DeviceProfile,
        &legacy_key,
        legacy_json,
        true,
    )
    .unwrap();
    storage.insert_raw(&legacy_key, legacy_enc);

    // Inject a stray non-.enc file and a corrupt .enc file under devices/.
    storage.insert_raw(
        &format!("{DEVICES_PREFIX}README.txt"),
        b"ignore me".to_vec(),
    );
    storage.insert_raw(
        &format!("{DEVICES_PREFIX}corrupt.enc"),
        b"bad-bytes".to_vec(),
    );

    let pulled = engine.pull_device_profiles(&mk).await.unwrap();
    assert_eq!(pulled.len(), 2);

    let linux_prof = pulled
        .iter()
        .find(|p| p.device_id == "device-linux")
        .unwrap();
    assert_eq!(linux_prof.platform, current_desktop_platform());
    assert_eq!(linux_prof.first_connected_at_epoch_ms, 5_000);

    let android_prof = pulled
        .iter()
        .find(|p| p.device_id == "android-legacy")
        .unwrap();
    assert_eq!(android_prof.platform, "Android");

    // Removing self must return CannotRemoveCurrentDevice.
    assert_eq!(
        engine.remove_device_profile("device-linux").await,
        Err(CoreError::CannotRemoveCurrentDevice)
    );

    // Removing remote device succeeds even if already deleted remotely (404).
    engine
        .remove_device_profile("android-legacy")
        .await
        .unwrap();
    assert!(store
        .get_device_profile("android-legacy")
        .unwrap()
        .is_none());
    engine
        .remove_device_profile("nonexistent-404")
        .await
        .unwrap();

    // Stale cached non-current device is pruned on pull when missing remotely.
    store
        .upsert_device_profile(&DeviceProfile {
            device_id: "stale-remote".to_owned(),
            friendly_name: "Old Tablet".to_owned(),
            app_version: "1.0.0".to_owned(),
            last_sync_epoch_ms: 1_000,
            total_class_a_ops: 0,
            total_class_b_ops: 0,
            total_bytes_up: 0,
            total_bytes_down: 0,
            platform: "Android".to_owned(),
            first_connected_at_epoch_ms: 1_000,
        })
        .unwrap();
    let after_prune = engine.pull_device_profiles(&mk).await.unwrap();
    assert_eq!(after_prune.len(), 1);
    assert_eq!(after_prune[0].device_id, "device-linux");

    // Passphrase rotation leaves devices/ intact and decryptable with the unlocked MK.
    let rotated =
        rotate_passphrase(&init.vault_json_utf8, &mk, "new stronger passphrase!").unwrap();
    let unlocked_mk = unlock_with_passphrase(&rotated, "new stronger passphrase!").unwrap();
    assert_eq!(
        engine
            .pull_device_profiles(&unlocked_mk)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn read_only_local_reconciliation_blake3_and_downgrade() {
    let dir = tempfile::tempdir().unwrap();
    let content_match = b"exact matching content for blake3 test!";
    let content_collision = b"same length content with different byte";
    assert_eq!(content_match.len(), content_collision.len());

    let renamed_path = dir.path().join("renamed_locally.bin");
    let collision_path = dir.path().join("wrong_content.bin");
    std::fs::write(&renamed_path, content_match).unwrap();
    std::fs::write(&collision_path, content_collision).unwrap();

    let match_hash = blake3::hash(content_match).to_hex().to_string();
    let other_hash = blake3::hash(b"completely different").to_hex().to_string();

    let store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    // File 1: CloudOnly, renamed on disk, matching size + BLAKE3.
    let mut f1 = make_file("f1", "original_name.bin", 1_000, false, None);
    f1.plain_size_bytes = content_match.len() as i64;
    f1.content_hash_hex = match_hash.clone();
    store
        .upsert_file_record(&ciphersilo_core::models::StoredFileRecord {
            file: f1,
            modified_by_device_id: "device-android".to_owned(),
        })
        .unwrap();

    // File 2: CloudOnly, same size as collision_path but different BLAKE3.
    let mut f2 = make_file("f2", "no_match.bin", 1_000, false, None);
    f2.plain_size_bytes = content_collision.len() as i64;
    f2.content_hash_hex = other_hash;
    store
        .upsert_file_record(&ciphersilo_core::models::StoredFileRecord {
            file: f2,
            modified_by_device_id: "device-android".to_owned(),
        })
        .unwrap();

    // File 3: LocalAndBackedUp pointing to a deleted local path -> downgraded to CloudOnly.
    let missing_path = dir.path().join("deleted.bin");
    let mut f3 = make_file(
        "f3",
        "deleted.bin",
        1_000,
        false,
        Some(missing_path.to_str().unwrap()),
    );
    f3.plain_size_bytes = 999;
    f3.content_hash_hex = "9999".to_owned();
    store
        .upsert_file_record(&ciphersilo_core::models::StoredFileRecord {
            file: f3,
            modified_by_device_id: "device-linux".to_owned(),
        })
        .unwrap();

    let engine = LocalReconciliationEngine::new(Arc::clone(&store) as Arc<dyn VaultLocalStore>)
        .with_clock(Arc::new(|| 55_555));
    let summary = engine.reconcile(&[dir.path().to_path_buf()]).unwrap();

    assert_eq!(summary.matched_count, 1);
    assert_eq!(summary.downgraded_count, 1);
    assert_eq!(summary.remaining_cloud_only_count, 2);

    let r1 = store.get_file_record_by_id("f1").unwrap().unwrap().file;
    assert_eq!(
        r1.local_presence_state,
        LocalPresenceState::LocalAndBackedUp
    );
    assert_eq!(r1.local_uri.as_deref(), renamed_path.to_str());
    assert_eq!(r1.local_last_checked_at_epoch_ms, Some(55_555));

    let r2 = store.get_file_record_by_id("f2").unwrap().unwrap().file;
    assert_eq!(r2.local_presence_state, LocalPresenceState::CloudOnly);
    assert_eq!(r2.local_uri, None);

    let r3 = store.get_file_record_by_id("f3").unwrap().unwrap().file;
    assert_eq!(r3.local_presence_state, LocalPresenceState::CloudOnly);
    assert_eq!(r3.local_uri, None);

    // Strictly read-only: zero pending journal ops, local files untouched.
    assert_eq!(store.pending_journal_op_count().unwrap(), 0);
    assert_eq!(std::fs::read(&renamed_path).unwrap(), content_match);
    assert_eq!(std::fs::read(&collision_path).unwrap(), content_collision);

    // Single-file match helper also finds the renamed file.
    let single = engine
        .find_local_match_for_single_file(&r1, &[PathBuf::from(dir.path())])
        .unwrap();
    assert_eq!(single, Some(renamed_path));
}

#[tokio::test]
async fn folder_watcher_emits_created_file_event() {
    let dir = tempfile::tempdir().unwrap();
    let (_watcher, mut rx) = FolderWatcher::watch(&[dir.path().to_path_buf()]).unwrap();

    let created = dir.path().join("hello.txt");
    std::fs::write(&created, b"watch me").unwrap();

    let observed = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(path) = rx.recv().await {
            if path.file_name() == Some(std::ffi::OsStr::new("hello.txt")) {
                return Some(path);
            }
        }
        None
    })
    .await
    .expect("timed out waiting for notify event");

    assert!(observed.is_some());
}
