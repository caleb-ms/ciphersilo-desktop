//! Unit and persistence tests for the SQLite local index, `AppPaths`, and `SecretStore`.

use ciphersilo_core::constants::PLAINTEXT_CHUNK_SIZE_BYTES;
use ciphersilo_core::crypto::MasterKey;
use ciphersilo_core::db::{AppPaths, SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::keyring::{
    credentials_secret_key, delete_master_key, delete_storage_credentials, load_master_key,
    load_storage_credentials, master_key_secret_key, store_master_key, store_storage_credentials,
    InMemorySecretStore,
};
use ciphersilo_core::models::{
    BackupRule, BackupSourceType, DeviceProfile, DeviceSyncWatermark, LocalPresenceState,
    OperationClass, PendingJournalOutboxOp, StorageCredentials, StorageOpType, StoredFileRecord,
    TransferDirection, TransferStatus, TransferTask, UsageLedgerEvent, UsageTimeframe, VaultFile,
    VaultFolder,
};

fn sample_folder(id: &str, name: &str, is_main_root: bool, is_deleted: bool) -> VaultFolder {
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
        updated_at_epoch_ms: 2_000,
        is_deleted,
        modified_by_device_id: "device-linux".to_owned(),
    }
}

fn sample_file(
    id: &str,
    blob_id: &str,
    hash_hex: &str,
    plain_size: i64,
    is_deleted: bool,
) -> StoredFileRecord {
    StoredFileRecord {
        file: VaultFile {
            file_id: id.to_owned(),
            folder_id: "root".to_owned(),
            blob_id: blob_id.to_owned(),
            encrypted_dek_base64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            display_name: format!("{id}.jpg"),
            mime_type: "image/jpeg".to_owned(),
            plain_size_bytes: plain_size,
            encrypted_size_bytes: plain_size + 48,
            chunk_size_bytes: PLAINTEXT_CHUNK_SIZE_BYTES,
            content_hash_hex: hash_hex.to_owned(),
            original_created_at_epoch_ms: 1_500,
            updated_at_epoch_ms: 2_500,
            is_deleted,
            local_uri: Some(format!("/tmp/{id}.jpg")),
            local_presence_state: LocalPresenceState::LocalAndBackedUp,
            local_last_checked_at_epoch_ms: Some(3_000),
            has_thumbnail: true,
            thumb_encrypted_size_bytes: Some(12_345),
        },
        modified_by_device_id: "device-linux".to_owned(),
    }
}

#[test]
fn sqlite_on_disk_persists_all_eight_tables_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("nested").join("vault.db");

    {
        let store = SqliteVaultStore::open(&db_path).unwrap();

        // 1. folders
        store
            .upsert_folder(&sample_folder("root", "Main", true, false))
            .unwrap();
        store
            .upsert_folder(&sample_folder("f1", "Photos", false, false))
            .unwrap();
        store
            .upsert_folder(&sample_folder("f2", "Deleted", false, true))
            .unwrap();

        // 2. files
        store
            .upsert_file_record(&sample_file(
                "file-1",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "hash-1",
                1_000,
                false,
            ))
            .unwrap();

        // 3. backup_rules
        store
            .upsert_backup_rule(&BackupRule {
                rule_id: "rule-1".to_owned(),
                source_type: BackupSourceType::FsPath,
                source_identifier: "/home/user/Pictures".to_owned(),
                source_label: "Pictures".to_owned(),
                target_folder_id: "f1".to_owned(),
                enabled: true,
                include_videos: false,
                created_at_epoch_ms: 5_000,
                last_scan_cursor: Some("cursor-42".to_owned()),
            })
            .unwrap();

        // 4. transfer_queue
        store
            .upsert_transfer_task(&TransferTask {
                task_id: "task-1".to_owned(),
                direction: TransferDirection::Upload,
                file_id: Some("file-1".to_owned()),
                local_uri: "/home/user/Pictures/a.jpg".to_owned(),
                target_folder_id: "f1".to_owned(),
                status: TransferStatus::Paused,
                bytes_transferred: 512,
                total_bytes: 1_048,
                retry_count: 1,
                s3_multipart_upload_id: Some("upload-123".to_owned()),
                part_checkpoints_json: Some("{\"1\":\"etag1\"}".to_owned()),
                last_error: Some("network hiccup".to_owned()),
                created_at_epoch_ms: 6_000,
                display_name: "a.jpg".to_owned(),
                mime_type: "image/jpeg".to_owned(),
            })
            .unwrap();

        // 5. usage_ledger
        store
            .append_usage_event(&UsageLedgerEvent {
                event_id: "evt-1".to_owned(),
                timestamp_epoch_ms: 7_000,
                op_type: StorageOpType::PutObject,
                op_class: OperationClass::ClassA,
                bytes_up: 1_048,
                bytes_down: 0,
                source_tag: "test".to_owned(),
            })
            .unwrap();

        // 6. pending_journal_ops
        store
            .enqueue_pending_journal_op(&PendingJournalOutboxOp {
                op_id: "op-1".to_owned(),
                entity_type: "folder".to_owned(),
                entity_id: "f1".to_owned(),
                payload_json: "{}".to_owned(),
                created_at_epoch_ms: 8_000,
            })
            .unwrap();

        // 7. sync_watermarks
        store
            .upsert_watermark(&DeviceSyncWatermark {
                device_id: "device-linux".to_owned(),
                last_applied_seq: 9,
                last_snapshot_id: Some("1000-device-linux".to_owned()),
                last_synced_at_epoch_ms: 9_000,
            })
            .unwrap();

        // 8. devices
        store
            .upsert_device_profile(&DeviceProfile {
                device_id: "device-linux".to_owned(),
                friendly_name: "Workstation".to_owned(),
                app_version: "0.1.0".to_owned(),
                last_sync_epoch_ms: 9_500,
                total_class_a_ops: 3,
                total_class_b_ops: 7,
                total_bytes_up: 2_048,
                total_bytes_down: 4_096,
                platform: "Linux".to_owned(),
                first_connected_at_epoch_ms: 1_000,
            })
            .unwrap();
    }

    // Reopen and verify every single table persisted.
    let reopened = SqliteVaultStore::open(&db_path).unwrap();
    assert_eq!(
        reopened.get_main_root_folder().unwrap().unwrap().name,
        "Main"
    );
    assert_eq!(reopened.get_active_folders(None).unwrap().len(), 1);
    assert_eq!(reopened.get_active_folders(Some("root")).unwrap().len(), 1);
    assert_eq!(reopened.get_all_active_folders().unwrap().len(), 2);
    assert_eq!(
        reopened.get_all_folders_including_deleted().unwrap().len(),
        3
    );

    let file = reopened
        .get_file_record_by_id("file-1")
        .unwrap()
        .unwrap()
        .file;
    assert_eq!(
        file.local_presence_state,
        LocalPresenceState::LocalAndBackedUp
    );
    assert!(file.has_thumbnail);
    assert_eq!(file.thumb_encrypted_size_bytes, Some(12_345));

    assert_eq!(reopened.get_backup_rules().unwrap().len(), 1);
    assert_eq!(
        reopened.get_backup_rules().unwrap()[0].source_type,
        BackupSourceType::FsPath
    );

    assert_eq!(reopened.get_transfer_queue().unwrap().len(), 1);
    assert_eq!(reopened.get_pending_transfers().unwrap().len(), 1);
    assert_eq!(
        reopened
            .get_transfer_task("task-1")
            .unwrap()
            .unwrap()
            .status,
        TransferStatus::Paused
    );

    let summary = reopened
        .get_usage_summary(UsageTimeframe::AllTime, 10_000)
        .unwrap();
    assert_eq!(summary.class_a_ops, 1);
    assert_eq!(summary.bytes_uploaded, 1_048);

    assert_eq!(reopened.pending_journal_op_count().unwrap(), 1);
    assert_eq!(reopened.get_pending_journal_ops().unwrap()[0].op_id, "op-1");

    let wm = reopened.get_watermark("device-linux").unwrap().unwrap();
    assert_eq!(wm.last_applied_seq, 9);
    assert_eq!(wm.last_snapshot_id.as_deref(), Some("1000-device-linux"));

    let profile = reopened
        .get_device_profile("device-linux")
        .unwrap()
        .unwrap();
    assert_eq!(profile.platform, "Linux");
    assert_eq!(profile.first_connected_at_epoch_ms, 1_000);

    // Delete helpers + clear_index_for_rebuild.
    reopened.delete_backup_rule("rule-1").unwrap();
    assert!(reopened.get_backup_rules().unwrap().is_empty());
    reopened.delete_transfer_task("task-1").unwrap();
    assert!(reopened.get_transfer_queue().unwrap().is_empty());
    reopened
        .remove_pending_journal_ops(&["op-1".to_owned()])
        .unwrap();
    assert_eq!(reopened.pending_journal_op_count().unwrap(), 0);
    reopened.delete_device_profile("device-linux").unwrap();
    assert!(reopened.get_device_profiles().unwrap().is_empty());

    reopened.clear_index_for_rebuild().unwrap();
    assert!(reopened
        .get_all_folders_including_deleted()
        .unwrap()
        .is_empty());
    assert!(reopened
        .get_all_file_records_including_deleted()
        .unwrap()
        .is_empty());
    assert!(reopened.get_all_watermarks().unwrap().is_empty());
}

#[test]
fn usage_timeframes_and_tombstone_exclusion() {
    let store = SqliteVaultStore::open_in_memory().unwrap();
    let day_ms: i64 = 86_400_000;
    let now = 100 * day_ms + 3_600_000; // 1 hour into day 100 UTC

    // Two active files and one tombstoned file.
    store
        .upsert_file_record(&sample_file(
            "active-1",
            "11111111111111111111111111111111",
            "hash-a",
            100,
            false,
        ))
        .unwrap();
    store
        .upsert_file_record(&sample_file(
            "active-2",
            "22222222222222222222222222222222",
            "hash-b",
            200,
            false,
        ))
        .unwrap();
    store
        .upsert_file_record(&sample_file(
            "deleted-1",
            "33333333333333333333333333333333",
            "hash-c",
            9_999,
            true,
        ))
        .unwrap();

    // Events: today, 3 days ago, 15 days ago, 45 days ago.
    let events = [
        (
            "e-today",
            now - 60_000,
            StorageOpType::PutObject,
            OperationClass::ClassA,
            100,
            0,
        ),
        (
            "e-3d",
            now - 3 * day_ms,
            StorageOpType::GetObject,
            OperationClass::ClassB,
            0,
            200,
        ),
        (
            "e-15d",
            now - 15 * day_ms,
            StorageOpType::DeleteObject,
            OperationClass::Free,
            0,
            0,
        ),
        (
            "e-45d",
            now - 45 * day_ms,
            StorageOpType::PutObject,
            OperationClass::ClassA,
            500,
            50,
        ),
    ];
    for (id, ts, op_type, op_class, up, down) in events {
        store
            .append_usage_event(&UsageLedgerEvent {
                event_id: id.to_owned(),
                timestamp_epoch_ms: ts,
                op_type,
                op_class,
                bytes_up: up,
                bytes_down: down,
                source_tag: "test".to_owned(),
            })
            .unwrap();
    }

    let today = store.get_usage_summary(UsageTimeframe::Today, now).unwrap();
    assert_eq!(today.total_files, 2);
    assert_eq!(today.total_vault_plain_bytes, 300);
    assert_eq!(today.total_vault_encrypted_bytes, 396);
    assert_eq!(today.class_a_ops, 1);
    assert_eq!(today.class_b_ops, 0);
    assert_eq!(today.free_ops, 0);
    assert_eq!(today.bytes_uploaded, 100);
    assert_eq!(today.bytes_downloaded, 0);

    let last7 = store
        .get_usage_summary(UsageTimeframe::Last7Days, now)
        .unwrap();
    assert_eq!(last7.class_a_ops, 1);
    assert_eq!(last7.class_b_ops, 1);
    assert_eq!(last7.free_ops, 0);
    assert_eq!(last7.bytes_uploaded, 100);
    assert_eq!(last7.bytes_downloaded, 200);

    let last30 = store
        .get_usage_summary(UsageTimeframe::Last30Days, now)
        .unwrap();
    assert_eq!(last30.class_a_ops, 1);
    assert_eq!(last30.class_b_ops, 1);
    assert_eq!(last30.free_ops, 1);

    let all = store
        .get_usage_summary(UsageTimeframe::AllTime, now)
        .unwrap();
    assert_eq!(all.class_a_ops, 2);
    assert_eq!(all.class_b_ops, 1);
    assert_eq!(all.free_ops, 1);
    assert_eq!(all.bytes_uploaded, 600);
    assert_eq!(all.bytes_downloaded, 250);
}

#[test]
fn blob_refcount_and_content_hash_queries() {
    let store = SqliteVaultStore::open_in_memory().unwrap();
    let shared_blob = "abcdefabcdefabcdefabcdefabcdefab";
    let shared_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    store
        .upsert_file_record(&sample_file("f1", shared_blob, shared_hash, 42, false))
        .unwrap();
    store
        .upsert_file_record(&sample_file("f2", shared_blob, shared_hash, 42, false))
        .unwrap();
    store
        .upsert_file_record(&sample_file("f3", shared_blob, shared_hash, 42, true))
        .unwrap();

    assert_eq!(
        store.count_active_references_to_blob(shared_blob).unwrap(),
        2
    );
    let found = store
        .find_active_file_by_content_hash(shared_hash)
        .unwrap()
        .unwrap();
    assert!(!found.is_deleted);
    assert_eq!(found.blob_id, shared_blob);
    assert!(store
        .find_active_file_by_content_hash("missing-hash")
        .unwrap()
        .is_none());
}

#[test]
fn in_memory_secret_store_round_trip_and_deletion() {
    let store = InMemorySecretStore::new();
    let creds_key = credentials_secret_key("bucket-1");
    let mk_key = master_key_secret_key("vault-1");

    let creds = StorageCredentials {
        access_key_id: "AKIA_TEST_KEY".to_owned(),
        secret_access_key: "SECRET_TEST_VALUE".to_owned(),
        session_token: Some("TOKEN_VALUE".to_owned()),
    };
    let mk = MasterKey::generate();

    store_storage_credentials(&store, &creds_key, &creds).unwrap();
    store_master_key(&store, &mk_key, &mk).unwrap();

    assert_eq!(
        load_storage_credentials(&store, &creds_key).unwrap(),
        Some(creds)
    );
    assert_eq!(load_master_key(&store, &mk_key).unwrap(), Some(mk));

    delete_storage_credentials(&store, &creds_key).unwrap();
    delete_master_key(&store, &mk_key).unwrap();

    assert_eq!(load_storage_credentials(&store, &creds_key).unwrap(), None);
    assert_eq!(load_master_key(&store, &mk_key).unwrap(), None);
    // Deleting missing keys is a clean no-op.
    delete_storage_credentials(&store, &creds_key).unwrap();
    delete_master_key(&store, &mk_key).unwrap();
}

#[test]
fn app_paths_resolve_valid_db_and_cache_paths() {
    let paths = AppPaths::discover().unwrap();
    assert!(!paths.data_dir.as_os_str().is_empty());
    assert!(!paths.config_dir.as_os_str().is_empty());
    assert!(!paths.cache_dir.as_os_str().is_empty());
    assert_eq!(paths.vault_db_path().file_name().unwrap(), "vault.db");
    assert!(paths.vault_db_path().starts_with(&paths.data_dir));
    assert_eq!(
        paths.media_preview_cache_dir().file_name().unwrap(),
        "media_preview"
    );
    assert!(paths
        .media_preview_cache_dir()
        .starts_with(&paths.cache_dir));
}

#[test]
fn update_file_local_presence_preserves_lww_metadata() {
    let store = SqliteVaultStore::open_in_memory().unwrap();
    let mut record = sample_file(
        "file-presence",
        "44444444444444444444444444444444",
        "hash-presence",
        256,
        false,
    );
    record.file.local_uri = None;
    record.file.local_presence_state = LocalPresenceState::CloudOnly;
    record.file.local_last_checked_at_epoch_ms = None;
    record.file.updated_at_epoch_ms = 2_500;
    record.modified_by_device_id = "device-android".to_owned();
    store.upsert_file_record(&record).unwrap();

    store
        .update_file_local_presence(
            "file-presence",
            Some("/home/user/Downloads/CipherSilo/file-presence.jpg"),
            LocalPresenceState::LocalAndBackedUp,
            9_999,
        )
        .unwrap();

    let after_save = store
        .get_file_record_by_id("file-presence")
        .unwrap()
        .unwrap();
    assert_eq!(
        after_save.file.local_uri.as_deref(),
        Some("/home/user/Downloads/CipherSilo/file-presence.jpg")
    );
    assert_eq!(
        after_save.file.local_presence_state,
        LocalPresenceState::LocalAndBackedUp
    );
    assert_eq!(after_save.file.local_last_checked_at_epoch_ms, Some(9_999));
    // LWW metadata must remain untouched.
    assert_eq!(after_save.file.updated_at_epoch_ms, 2_500);
    assert_eq!(after_save.modified_by_device_id, "device-android");

    store
        .update_file_local_presence("file-presence", None, LocalPresenceState::CloudOnly, 12_345)
        .unwrap();
    let after_downgrade = store
        .get_file_record_by_id("file-presence")
        .unwrap()
        .unwrap();
    assert_eq!(after_downgrade.file.local_uri, None);
    assert_eq!(
        after_downgrade.file.local_presence_state,
        LocalPresenceState::CloudOnly
    );
    assert_eq!(
        after_downgrade.file.local_last_checked_at_epoch_ms,
        Some(12_345)
    );
    assert_eq!(after_downgrade.file.updated_at_epoch_ms, 2_500);
    assert_eq!(after_downgrade.modified_by_device_id, "device-android");
}

#[test]
fn search_active_folders_and_files_nested_case_insensitive_and_escaped() {
    let store = SqliteVaultStore::open_in_memory().unwrap();

    // Main root (must always be excluded from folder search even when matching).
    store
        .upsert_folder(&sample_folder("main-root", "Main Photos Root", true, false))
        .unwrap();
    // Nested folders
    let mut top = sample_folder("f-top", "Vacation", false, false);
    top.parent_id = Some("main-root".to_owned());
    store.upsert_folder(&top).unwrap();

    let mut nested = sample_folder("f-nested", "Summer_2026%Plan\\Notes", false, false);
    nested.parent_id = Some("f-top".to_owned());
    store.upsert_folder(&nested).unwrap();

    let mut other = sample_folder("f-other", "SummerX2026Plan", false, false);
    other.parent_id = Some("main-root".to_owned());
    store.upsert_folder(&other).unwrap();

    let mut deleted_folder = sample_folder("f-del", "MainDeleted", false, true);
    deleted_folder.parent_id = Some("main-root".to_owned());
    store.upsert_folder(&deleted_folder).unwrap();

    // Files across nested folders
    let mut f1 = sample_file(
        "nested-match",
        "55555555555555555555555555555555",
        "hash-n1",
        10,
        false,
    );
    f1.file.folder_id = "f-nested".to_owned();
    f1.file.display_name = "Report_100%\\Final.PDF".to_owned();
    store.upsert_file_record(&f1).unwrap();

    let mut f2 = sample_file(
        "other-file",
        "66666666666666666666666666666666",
        "hash-n2",
        20,
        false,
    );
    f2.file.folder_id = "f-top".to_owned();
    f2.file.display_name = "ReportX1000Final.pdf".to_owned();
    store.upsert_file_record(&f2).unwrap();

    let mut f3 = sample_file(
        "deleted-file",
        "77777777777777777777777777777777",
        "hash-n3",
        30,
        true,
    );
    f3.file.folder_id = "f-nested".to_owned();
    f3.file.display_name = "Report_100%\\Deleted.pdf".to_owned();
    store.upsert_file_record(&f3).unwrap();

    // Main root and deleted folders are excluded.
    assert!(store.search_active_folders("main").unwrap().is_empty());

    // Case-insensitive nested match.
    let summer_folders = store.search_active_folders("summer").unwrap();
    assert_eq!(summer_folders.len(), 2);

    // Escaped LIKE metacharacters: _, %, \ match literally (not as wildcards).
    let escaped_folders = store.search_active_folders("summer_2026%plan\\").unwrap();
    assert_eq!(
        escaped_folders
            .iter()
            .map(|f| f.folder_id.as_str())
            .collect::<Vec<_>>(),
        vec!["f-nested"]
    );

    let pct_files = store.search_active_files("100%").unwrap();
    assert_eq!(
        pct_files
            .iter()
            .map(|f| f.file_id.as_str())
            .collect::<Vec<_>>(),
        vec!["nested-match"]
    );

    let under_files = store.search_active_files("report_").unwrap();
    assert_eq!(
        under_files
            .iter()
            .map(|f| f.file_id.as_str())
            .collect::<Vec<_>>(),
        vec!["nested-match"]
    );

    let slash_files = store.search_active_files("%\\final").unwrap();
    assert_eq!(
        slash_files
            .iter()
            .map(|f| f.file_id.as_str())
            .collect::<Vec<_>>(),
        vec!["nested-match"]
    );
}
