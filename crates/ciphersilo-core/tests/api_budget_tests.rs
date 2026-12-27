//! Automated API operation budget tests guarding against Class A/B op leaks.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use ciphersilo_core::constants::{device_profile_object_key, thumb_object_key, VAULT_METADATA_KEY};
use ciphersilo_core::crypto::{encrypt_thumbnail, unwrap_file_dek};
use ciphersilo_core::db::{SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::keyring::InMemorySecretStore;
use ciphersilo_core::models::{
    BackupRule, BackupSourceType, ByteRange, CompletedPart, ConnectionProbeResult, DeviceProfile,
    ObjectListPage, ObjectMetadata, UsageTimeframe,
};
use ciphersilo_core::storage::{ByteStream, StorageProvider};
use ciphersilo_core::sync::{is_relevant_fs_event, FolderWatcher, JournalSyncEngine};
use ciphersilo_core::vault::{ThumbnailDiskCache, VaultService, MAIN_ROOT_FOLDER_ID};
use futures_util::stream;
use notify::event::{
    AccessKind, AccessMode, CreateKind, DataChange, MetadataKind, ModifyKind, RemoveKind,
    RenameMode,
};
use notify::{Event, EventKind};
use tempfile::TempDir;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct OpCounts {
    class_a: usize,
    class_b: usize,
    list_ops: usize,
    get_ops: usize,
    put_ops: usize,
    head_ops: usize,
}

impl OpCounts {
    fn total_billable(&self) -> usize {
        self.class_a + self.class_b
    }
}

#[derive(Default)]
struct CountingMemoryState {
    objects: BTreeMap<String, (Vec<u8>, Option<i64>)>,
    counts: OpCounts,
}

#[derive(Default)]
struct CountingStorageProvider {
    state: Mutex<CountingMemoryState>,
}

impl CountingStorageProvider {
    fn reset_counts(&self) {
        self.state.lock().unwrap().counts = OpCounts::default();
    }

    fn counts(&self) -> OpCounts {
        self.state.lock().unwrap().counts
    }

    fn set_last_modified(&self, key: &str, epoch_ms: Option<i64>) {
        let mut guard = self.state.lock().unwrap();
        if let Some((_, lm)) = guard.objects.get_mut(key) {
            *lm = epoch_ms;
        }
    }
}

#[async_trait]
impl StorageProvider for CountingStorageProvider {
    async fn probe_bucket(&self) -> Result<ConnectionProbeResult, CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.counts.class_b += 1;
        guard.counts.head_ops += 1;
        let existing = guard.objects.contains_key(VAULT_METADATA_KEY);
        Ok(ConnectionProbeResult {
            bucket_reachable: true,
            existing_vault_detected: existing,
        })
    }

    async fn head_object(&self, key: &str) -> Result<Option<ObjectMetadata>, CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.counts.class_b += 1;
        guard.counts.head_ops += 1;
        Ok(guard.objects.get(key).map(|(bytes, lm)| ObjectMetadata {
            key: key.to_owned(),
            content_length: bytes.len() as u64,
            etag: Some("etag-mem".to_owned()),
            last_modified_epoch_ms: *lm,
        }))
    }

    async fn list_objects(
        &self,
        prefix: &str,
        max_keys: u32,
        continuation_token: Option<&str>,
    ) -> Result<ObjectListPage, CoreError> {
        let mut guard = self.state.lock().unwrap();
        guard.counts.class_a += 1;
        guard.counts.list_ops += 1;
        let keys: Vec<ObjectMetadata> = guard
            .objects
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, (v, lm))| ObjectMetadata {
                key: k.clone(),
                content_length: v.len() as u64,
                etag: Some("etag-mem".to_owned()),
                last_modified_epoch_ms: *lm,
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
        guard.counts.class_b += 1;
        guard.counts.get_ops += 1;
        guard
            .objects
            .get(key)
            .map(|(bytes, _)| bytes.clone())
            .ok_or_else(|| CoreError::ObjectNotFound(key.to_owned()))
    }

    async fn get_object_stream(&self, key: &str) -> Result<ByteStream, CoreError> {
        let bytes = self.get_object(key).await?;
        Ok(Box::pin(stream::iter(vec![Ok(Bytes::from(bytes))])))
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
        guard.counts.class_a += 1;
        guard.counts.put_ops += 1;
        let len = body.len();
        guard
            .objects
            .insert(key.to_owned(), (body.to_vec(), Some(1_700_000_000_000)));
        Ok(ObjectMetadata {
            key: key.to_owned(),
            content_length: len as u64,
            etag: Some("etag-put".to_owned()),
            last_modified_epoch_ms: Some(1_700_000_000_000),
        })
    }

    async fn initiate_multipart_upload(
        &self,
        _key: &str,
        _content_type: &str,
    ) -> Result<String, CoreError> {
        self.state.lock().unwrap().counts.class_a += 1;
        Err(CoreError::Internal("multipart unused in test".to_owned()))
    }

    async fn upload_part(
        &self,
        _key: &str,
        _upload_id: &str,
        _part_number: u32,
        _body: Bytes,
    ) -> Result<CompletedPart, CoreError> {
        self.state.lock().unwrap().counts.class_a += 1;
        Err(CoreError::Internal("multipart unused in test".to_owned()))
    }

    async fn complete_multipart_upload(
        &self,
        _key: &str,
        _upload_id: &str,
        _parts: &[CompletedPart],
    ) -> Result<ObjectMetadata, CoreError> {
        self.state.lock().unwrap().counts.class_a += 1;
        Err(CoreError::Internal("multipart unused in test".to_owned()))
    }

    async fn abort_multipart_upload(&self, _key: &str, _upload_id: &str) -> Result<(), CoreError> {
        Ok(())
    }

    async fn delete_object(&self, key: &str) -> Result<(), CoreError> {
        self.state.lock().unwrap().objects.remove(key);
        Ok(())
    }

    async fn delete_objects(&self, keys: &[String]) -> Result<Vec<String>, CoreError> {
        let mut guard = self.state.lock().unwrap();
        for key in keys {
            guard.objects.remove(key);
        }
        Ok(keys.to_vec())
    }
}

fn make_event(kind: EventKind, paths: Vec<PathBuf>) -> Event {
    let mut event = Event::new(kind);
    event.paths = paths;
    event
}

fn make_service(
    storage: Arc<CountingStorageProvider>,
    store: Arc<SqliteVaultStore>,
    thumb_cache: Option<Arc<ThumbnailDiskCache>>,
) -> VaultService {
    let mut svc = VaultService::new(
        storage,
        store,
        Arc::new(InMemorySecretStore::new()),
        "device-desktop-1",
        "0.1.0",
    )
    .with_clock(Arc::new(|| 1_700_000_000_000));
    if let Some(cache) = thumb_cache {
        svc = svc.with_thumb_cache(cache);
    }
    svc
}

#[tokio::test]
async fn watcher_ignores_access_metadata_excluded_roots_and_self_reads() {
    let excluded = vec![
        PathBuf::from("/home/user/.local/share/ciphersilo"),
        PathBuf::from("/home/user/.cache/ciphersilo"),
        PathBuf::from("/home/user/Downloads/CipherSilo"),
    ];
    let good = PathBuf::from("/home/user/Photos/vacation.jpg");

    // Accepted event kinds on non-excluded regular files.
    assert!(is_relevant_fs_event(
        &make_event(EventKind::Create(CreateKind::File), vec![good.clone()]),
        &excluded
    ));
    assert!(is_relevant_fs_event(
        &make_event(
            EventKind::Modify(ModifyKind::Data(DataChange::Content)),
            vec![good.clone()]
        ),
        &excluded
    ));
    assert!(is_relevant_fs_event(
        &make_event(
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            vec![good.clone()]
        ),
        &excluded
    ));
    assert!(is_relevant_fs_event(
        &make_event(EventKind::Remove(RemoveKind::File), vec![good.clone()]),
        &excluded
    ));

    // Rejected event kinds.
    for rejected_kind in [
        EventKind::Access(AccessKind::Open(AccessMode::Any)),
        EventKind::Access(AccessKind::Close(AccessMode::Read)),
        EventKind::Access(AccessKind::Read),
        EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)),
        EventKind::Modify(ModifyKind::Other),
        EventKind::Modify(ModifyKind::Any),
        EventKind::Any,
        EventKind::Other,
    ] {
        assert!(
            !is_relevant_fs_event(&make_event(rejected_kind, vec![good.clone()]), &excluded),
            "expected event kind {rejected_kind:?} to be rejected"
        );
    }

    // Rejected excluded roots.
    for excluded_path in [
        "/home/user/.local/share/ciphersilo/vault.db",
        "/home/user/.cache/ciphersilo/thumb_cache/abcd.enc",
        "/home/user/Downloads/CipherSilo/photo.jpg",
    ] {
        assert!(
            !is_relevant_fs_event(
                &make_event(
                    EventKind::Create(CreateKind::File),
                    vec![PathBuf::from(excluded_path)]
                ),
                &excluded
            ),
            "expected excluded path {excluded_path} to be rejected"
        );
    }

    // Rejected temp/WAL/internal files.
    for temp_name in [
        "file.tmp",
        "vault.db-wal",
        "vault.db-shm",
        "vault.db-journal",
        "video.mp4.part",
        "download.crdownload",
        ".notes.swp",
        ".notes.swx",
        "notes.txt~",
        ".ciphersilo-dl-1234.tmp",
    ] {
        assert!(
            !is_relevant_fs_event(
                &make_event(
                    EventKind::Create(CreateKind::File),
                    vec![PathBuf::from(format!("/home/user/Photos/{temp_name}"))]
                ),
                &excluded
            ),
            "expected temp/internal file {temp_name} to be rejected"
        );
    }

    // End-to-end: reading/hashing an already backed-up file via sync_backup_rules must emit
    // 0 watcher events and 0 S3 ops.
    let tmp = TempDir::new().unwrap();
    let watched = tmp.path().join("watched");
    let staging = tmp.path().join("staging");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&watched).unwrap();
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let existing_file = watched.join("already-backed-up.txt");
    std::fs::write(&existing_file, b"stable content").unwrap();

    let storage = Arc::new(CountingStorageProvider::default());
    let store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let service = make_service(storage.clone(), store.clone(), None);
    let init = service
        .init_new_vault("strong passphrase!", "Linux Test", false)
        .await
        .unwrap();

    service
        .upload_file(
            &init.master_key,
            &existing_file,
            MAIN_ROOT_FOLDER_ID,
            Some("text/plain"),
            &staging,
        )
        .await
        .unwrap();

    store
        .upsert_backup_rule(&BackupRule {
            rule_id: "rule-1".to_owned(),
            source_type: BackupSourceType::FsPath,
            source_identifier: watched.to_string_lossy().into_owned(),
            source_label: "watched".to_owned(),
            target_folder_id: MAIN_ROOT_FOLDER_ID.to_owned(),
            enabled: true,
            include_videos: true,
            created_at_epoch_ms: 1_700_000_000_000,
            last_scan_cursor: None,
        })
        .unwrap();

    let (_watcher, mut rx) = FolderWatcher::watch_filtered(&[watched], vec![data_dir]).unwrap();
    // Allow OS watcher registration to settle.
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Drain any pre-existing events before starting the self-read check.
    while tokio::time::timeout(Duration::from_millis(20), rx.recv())
        .await
        .is_ok()
    {}

    storage.reset_counts();
    let summary = service
        .sync_backup_rules(&init.master_key, &staging)
        .await
        .unwrap();
    assert_eq!(summary.scanned_count, 1);
    assert_eq!(summary.deduplicated_count, 1);
    assert_eq!(summary.uploaded_count, 0);
    assert_eq!(storage.counts(), OpCounts::default());

    let unexpected = tokio::time::timeout(Duration::from_millis(350), rx.recv()).await;
    assert!(
        unexpected.is_err(),
        "expected 0 watcher events from self-read hashing, got {unexpected:?}"
    );
}

#[tokio::test]
async fn tab_switch_local_reads_and_cached_thumbnails_cost_zero_ops() {
    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    let thumb_dir = tmp.path().join("thumb_cache");
    std::fs::create_dir_all(&staging).unwrap();

    let storage = Arc::new(CountingStorageProvider::default());
    let store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let thumb_cache = Arc::new(ThumbnailDiskCache::new(thumb_dir, 50 * 1024 * 1024));
    let service = make_service(storage.clone(), store.clone(), Some(thumb_cache.clone()));
    let init = service
        .init_new_vault("strong passphrase!", "Linux Test", false)
        .await
        .unwrap();

    let sample_path = tmp.path().join("photo.bin");
    std::fs::write(&sample_path, b"photo payload bytes").unwrap();
    let mut uploaded = service
        .upload_file(
            &init.master_key,
            &sample_path,
            MAIN_ROOT_FOLDER_ID,
            Some("application/octet-stream"),
            &staging,
        )
        .await
        .unwrap();

    // Attach a valid encrypted CST1 WebP thumbnail in S3 and mark it in SQLite.
    let mut record = store
        .get_file_record_by_id(&uploaded.file_id)
        .unwrap()
        .unwrap();
    let dek = unwrap_file_dek(
        &init.master_key,
        &uploaded.file_id,
        &uploaded.blob_id,
        &uploaded.encrypted_dek_base64,
    )
    .unwrap();
    let webp_payload = b"RIFF\x10\x00\x00\x00WEBPfake";
    let enc_thumb = encrypt_thumbnail(&uploaded.blob_id, &dek, webp_payload).unwrap();
    let thumb_key = thumb_object_key(&uploaded.blob_id).unwrap();
    storage
        .put_object(
            &thumb_key,
            "application/octet-stream",
            Bytes::from(enc_thumb.clone()),
        )
        .await
        .unwrap();
    uploaded.has_thumbnail = true;
    uploaded.thumb_encrypted_size_bytes = Some(enc_thumb.len() as i64);
    record.file = uploaded.clone();
    store.upsert_file_record(&record).unwrap();

    // Ensure disk cache starts cold, then warm it with exactly 1 GetObject.
    thumb_cache.clear().unwrap();
    storage.reset_counts();
    let first = service
        .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
        .await
        .unwrap()
        .expect("thumbnail should decrypt");
    assert_eq!(first, webp_payload);
    let warm = storage.counts();
    assert_eq!(warm.get_ops, 1);
    assert_eq!(warm.class_b, 1);
    assert_eq!(warm.class_a, 0);

    // 5 full tab-switch cycles must issue 0 Class A and 0 Class B ops.
    storage.reset_counts();
    for _ in 0..5 {
        let _ = service.list_folders(Some(MAIN_ROOT_FOLDER_ID)).unwrap();
        let _ = service.list_files(Some(MAIN_ROOT_FOLDER_ID)).unwrap();
        let _ = service.search_vault("photo").unwrap();
        let _ = service.usage_summary(UsageTimeframe::AllTime).unwrap();
        let _ = service.list_cached_devices().unwrap();
        let thumb = service
            .decrypt_thumbnail(&init.master_key, &uploaded.file_id)
            .await
            .unwrap()
            .expect("cached thumbnail should return");
        assert_eq!(thumb, webp_payload);
    }

    let counts = storage.counts();
    assert_eq!(counts.class_a, 0, "expected 0 Class A ops, got {counts:?}");
    assert_eq!(counts.class_b, 0, "expected 0 Class B ops, got {counts:?}");
}

#[test]
fn thumbnail_disk_cache_enforces_lru_permissions_and_clear() {
    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("thumb_cache");
    let cache = ThumbnailDiskCache::new(cache_dir.clone(), 20);

    let b1 = "11111111111111111111111111111111";
    let b2 = "22222222222222222222222222222222";
    let b3 = "33333333333333333333333333333333";

    // Path traversal / invalid blob IDs must be rejected.
    assert!(cache.put("../evil", b"1234567890").is_err());
    assert!(cache.put("not-a-valid-blob-id", b"1234567890").is_err());
    assert!(cache.get("../evil").is_none());

    // Insert b1 (10 bytes), make it clearly older than b2.
    cache.put(b1, b"aaaaaaaaaa").unwrap();
    let p1 = cache_dir.join(format!("{b1}.enc"));
    let old_time = SystemTime::now() - Duration::from_secs(120);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p1)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "thumb_cache dir must be 0700");
        assert_eq!(file_mode, 0o600, "thumb_cache entry file must be 0600");
    }

    // Insert b2 (10 bytes) with older-than-now mtime so touching b1 makes b2 the LRU victim.
    cache.put(b2, b"bbbbbbbbbb").unwrap();
    let p2 = cache_dir.join(format!("{b2}.enc"));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p2)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(60))
        .unwrap();

    // Reading b1 refreshes its mtime so b2 becomes oldest.
    assert_eq!(cache.get(b1).as_deref(), Some(b"aaaaaaaaaa".as_slice()));

    // Inserting b3 (10 bytes) exceeds 20-byte cap -> b2 must be evicted, b1 & b3 kept.
    cache.put(b3, b"cccccccccc").unwrap();
    assert!(cache.get(b2).is_none(), "oldest entry b2 must be evicted");
    assert_eq!(cache.get(b1).as_deref(), Some(b"aaaaaaaaaa".as_slice()));
    assert_eq!(cache.get(b3).as_deref(), Some(b"cccccccccc".as_slice()));

    let stats = cache.stats();
    assert_eq!(stats.file_count, 2);
    assert_eq!(stats.total_bytes, 20);
    assert_eq!(stats.max_bytes, 20);

    let cleared = cache.clear().unwrap();
    assert_eq!(cleared.removed_files, 2);
    assert_eq!(cleared.freed_bytes, 20);
    assert_eq!(cache.stats().file_count, 0);
    assert_eq!(cache.stats().total_bytes, 0);
}

#[tokio::test]
async fn manual_sync_now_noop_stays_within_budget() {
    let storage = Arc::new(CountingStorageProvider::default());
    let store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let service = make_service(storage.clone(), store, None);

    let init = service
        .init_new_vault("strong passphrase!", "Linux Test", false)
        .await
        .unwrap();
    // Simulate post-unlock clean state.
    let _ = service
        .unlock_with_passphrase("strong passphrase!", "Linux Test", false, false)
        .await
        .unwrap();

    storage.reset_counts();
    let res = service.sync_now(&init.master_key).await.unwrap();
    assert_eq!(res.pull_summary.applied_journal_count, 0);
    assert_eq!(res.flushed_seq, None);

    let counts = storage.counts();
    assert!(
        counts.total_billable() <= 3,
        "no-op sync_now exceeded budget: {counts:?}"
    );
    assert_eq!(counts.list_ops, 2);
    assert_eq!(counts.get_ops, 0);
    assert_eq!(counts.put_ops, 0);
    assert_eq!(counts.head_ops, 0);
}

#[tokio::test]
async fn pull_device_profiles_skips_unchanged_objects_by_last_modified() {
    let storage = Arc::new(CountingStorageProvider::default());
    let store = Arc::new(SqliteVaultStore::open_in_memory().unwrap());
    let service = make_service(storage.clone(), store.clone(), None);
    let init = service
        .init_new_vault("strong passphrase!", "Linux Test", false)
        .await
        .unwrap();

    let engine = JournalSyncEngine::new(storage.clone(), store.clone(), "device-desktop-1")
        .with_clock(Arc::new(|| 2_000_000));

    let remote_profile = DeviceProfile {
        device_id: "device-android-1".to_owned(),
        friendly_name: "Pixel".to_owned(),
        app_version: "1.0.0".to_owned(),
        last_sync_epoch_ms: 2_000_000,
        total_class_a_ops: 1,
        total_class_b_ops: 2,
        total_bytes_up: 100,
        total_bytes_down: 200,
        platform: "Android".to_owned(),
        first_connected_at_epoch_ms: 1_000_000,
    };
    engine
        .publish_device_profile(&init.master_key, remote_profile)
        .await
        .unwrap();

    let remote_key = device_profile_object_key("device-android-1").unwrap();
    let local_key = device_profile_object_key("device-desktop-1").unwrap();
    // Both objects have last_modified <= local last_sync_epoch_ms -> 0 GetObject calls.
    storage.set_last_modified(&remote_key, Some(2_000_000));
    storage.set_last_modified(&local_key, Some(1_700_000_000_000));

    storage.reset_counts();
    let profiles = engine.pull_device_profiles(&init.master_key).await.unwrap();
    assert_eq!(profiles.len(), 2);

    let counts = storage.counts();
    assert_eq!(counts.list_ops, 1);
    assert_eq!(
        counts.get_ops, 0,
        "unchanged device profiles must not be re-downloaded: {counts:?}"
    );

    // When last_modified advances past local last_sync_epoch_ms, fetch happens normally.
    storage.set_last_modified(&remote_key, Some(2_500_000));
    storage.reset_counts();
    let _ = engine.pull_device_profiles(&init.master_key).await.unwrap();
    let refreshed = storage.counts();
    assert_eq!(refreshed.list_ops, 1);
    assert_eq!(refreshed.get_ops, 1);
}
