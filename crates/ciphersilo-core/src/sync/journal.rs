//! Append-only per-device journal, snapshot compaction, and device profile sync engine
//! matching Android `JournalSyncEngine.kt`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use uuid::Uuid;

use crate::constants::{
    device_profile_object_key, journal_object_key, snapshot_object_key, DEVICES_PREFIX,
    JOURNALS_PREFIX, SNAPSHOTS_PREFIX, VAULT_FORMAT_VERSION,
};
use crate::crypto::{decrypt_manifest_record, encrypt_manifest_record, MasterKey};
use crate::db::VaultLocalStore;
use crate::error::CoreError;
use crate::models::{
    current_desktop_platform, DeviceProfile, DeviceProfileDto, DeviceSyncWatermark,
    JournalBatchDto, JournalOpDto, ManifestRecordType, ObjectMetadata, PendingJournalOutboxOp,
    StoredFileRecord, VaultFile, VaultFolder, VaultSnapshotDto,
};
use crate::storage::StorageProvider;
use crate::sync::lww::LwwMergePolicy;

/// Default number of uncompacted journal files that triggers a new compacted snapshot.
pub const DEFAULT_COMPACTION_THRESHOLD: usize = 50;

const LIST_PAGE_SIZE: u32 = 1000;
const ENVELOPE_CONTENT_TYPE: &str = "application/octet-stream";

/// Summary returned after pulling remote snapshots and journals.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PullSummary {
    pub applied_snapshot_id: Option<String>,
    pub applied_journal_count: usize,
    pub applied_op_count: usize,
    pub uncompacted_journal_count: usize,
}

/// Summary returned after a full `sync_cycle`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncCycleResult {
    pub pull_summary: PullSummary,
    pub flushed_seq: Option<i64>,
    pub created_snapshot_id: Option<String>,
}

#[derive(Debug, Clone)]
struct ParsedSnapshotKey {
    timestamp_epoch_ms: i64,
    snapshot_id: String,
    key: String,
}

#[derive(Debug, Clone)]
struct ParsedJournalKey {
    device_id: String,
    seq: i64,
    key: String,
}

/// Lock-free append-only journal & snapshot synchronization engine.
pub struct JournalSyncEngine {
    storage: Arc<dyn StorageProvider>,
    local_store: Arc<dyn VaultLocalStore>,
    local_device_id: String,
    compaction_threshold: usize,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl JournalSyncEngine {
    pub fn new(
        storage: Arc<dyn StorageProvider>,
        local_store: Arc<dyn VaultLocalStore>,
        local_device_id: impl Into<String>,
    ) -> Self {
        Self {
            storage,
            local_store,
            local_device_id: local_device_id.into(),
            compaction_threshold: DEFAULT_COMPACTION_THRESHOLD,
            clock: Arc::new(|| Utc::now().timestamp_millis()),
        }
    }

    pub fn with_compaction_threshold(mut self, threshold: usize) -> Self {
        self.compaction_threshold = threshold;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    /// Applies a local folder mutation with LWW semantics and enqueues it in the journal outbox.
    pub fn record_local_folder_mutation(&self, mut folder: VaultFolder) -> Result<(), CoreError> {
        let now = (self.clock)();
        let existing = self.local_store.get_folder_by_id(&folder.folder_id)?;
        let min_ts = existing
            .as_ref()
            .map_or(now, |ex| ex.updated_at_epoch_ms.max(now));
        folder.updated_at_epoch_ms = folder.updated_at_epoch_ms.max(min_ts);
        folder.modified_by_device_id = self.local_device_id.clone();

        let merged = LwwMergePolicy::merge_folder(existing.as_ref(), folder);
        self.local_store.upsert_folder(&merged)?;

        let op_dto = JournalOpDto::UpsertFolder(merged.to_journal_op());
        let payload_json = serde_json::to_string(&op_dto)
            .map_err(|err| CoreError::JournalReplayFailed(format!("serialize folder op: {err}")))?;
        self.local_store
            .enqueue_pending_journal_op(&PendingJournalOutboxOp {
                op_id: Uuid::new_v4().to_string(),
                entity_type: "folder".to_owned(),
                entity_id: merged.folder_id,
                payload_json,
                created_at_epoch_ms: now,
            })?;
        Ok(())
    }

    /// Applies a local file mutation with LWW semantics and enqueues it in the journal outbox.
    pub fn record_local_file_mutation(&self, mut file: VaultFile) -> Result<(), CoreError> {
        let now = (self.clock)();
        let existing = self.local_store.get_file_record_by_id(&file.file_id)?;
        let min_ts = existing
            .as_ref()
            .map_or(now, |ex| ex.file.updated_at_epoch_ms.max(now));
        file.updated_at_epoch_ms = file.updated_at_epoch_ms.max(min_ts);

        let incoming = StoredFileRecord {
            file,
            modified_by_device_id: self.local_device_id.clone(),
        };
        let merged = LwwMergePolicy::merge_file(existing.as_ref(), incoming);
        self.local_store.upsert_file_record(&merged)?;

        let op_dto = JournalOpDto::UpsertFile(merged.to_journal_op());
        let payload_json = serde_json::to_string(&op_dto)
            .map_err(|err| CoreError::JournalReplayFailed(format!("serialize file op: {err}")))?;
        self.local_store
            .enqueue_pending_journal_op(&PendingJournalOutboxOp {
                op_id: Uuid::new_v4().to_string(),
                entity_type: "file".to_owned(),
                entity_id: merged.file.file_id,
                payload_json,
                created_at_epoch_ms: now,
            })?;
        Ok(())
    }

    /// Lists and replays the newest unseen snapshot (if any) followed by unseen journals
    /// sorted deterministically by `(seq, device_id)`.
    pub async fn pull_remote_changes(
        &self,
        master_key: &MasterKey,
    ) -> Result<PullSummary, CoreError> {
        let now = (self.clock)();
        let mut applied_snapshot_id: Option<String> = None;
        let mut applied_journal_count = 0usize;
        let mut applied_op_count = 0usize;

        // 1. Discover snapshots across all pages and apply the newest unseen snapshot.
        let snapshot_objects = self.list_all_objects(SNAPSHOTS_PREFIX).await?;
        let mut parsed_snapshots: Vec<ParsedSnapshotKey> = snapshot_objects
            .into_iter()
            .filter_map(|obj| parse_snapshot_key(&obj.key))
            .collect();
        parsed_snapshots.sort_by(|a, b| {
            (a.timestamp_epoch_ms, &a.snapshot_id).cmp(&(b.timestamp_epoch_ms, &b.snapshot_id))
        });

        let known_snapshot_id = self
            .local_store
            .get_watermark(&self.local_device_id)?
            .and_then(|w| w.last_snapshot_id);
        let known_snapshot_order = known_snapshot_id.as_deref().map(parse_snapshot_id_order);

        let mut snapshot_watermarks: HashMap<String, i64> = HashMap::new();
        if let Some(latest_snap) = parsed_snapshots.last() {
            let latest_order = (
                latest_snap.timestamp_epoch_ms,
                latest_snap.snapshot_id.as_str(),
            );
            let should_apply = match known_snapshot_order {
                Some((known_ts, ref known_id)) => latest_order > (known_ts, known_id.as_str()),
                None => true,
            };

            if should_apply {
                let raw = self.storage.get_object(&latest_snap.key).await?;
                let json = decrypt_manifest_record(
                    master_key,
                    ManifestRecordType::Snapshot,
                    &latest_snap.key,
                    &raw,
                )
                .map_err(|err| {
                    CoreError::JournalReplayFailed(format!(
                        "failed to decrypt snapshot '{}': {err}",
                        latest_snap.key
                    ))
                })?;
                let snapshot: VaultSnapshotDto = serde_json::from_str(&json).map_err(|err| {
                    CoreError::JournalReplayFailed(format!(
                        "failed to parse snapshot '{}': {err}",
                        latest_snap.key
                    ))
                })?;

                for folder_dto in snapshot.folders {
                    let incoming = folder_dto.to_domain();
                    let existing = self.local_store.get_folder_by_id(&incoming.folder_id)?;
                    let merged = LwwMergePolicy::merge_folder(existing.as_ref(), incoming);
                    self.local_store.upsert_folder(&merged)?;
                    applied_op_count += 1;
                }

                for file_dto in snapshot.files {
                    let incoming = file_dto.to_stored_record();
                    let existing = self
                        .local_store
                        .get_file_record_by_id(&incoming.file.file_id)?;
                    let merged = LwwMergePolicy::merge_file(existing.as_ref(), incoming);
                    self.local_store.upsert_file_record(&merged)?;
                    applied_op_count += 1;
                }

                for (device_id, seq) in &snapshot.watermarks {
                    snapshot_watermarks.insert(device_id.clone(), *seq);
                    let existing_wm = self.local_store.get_watermark(device_id)?;
                    let merged_seq = existing_wm
                        .as_ref()
                        .map_or(*seq, |w| w.last_applied_seq.max(*seq));
                    self.local_store.upsert_watermark(&DeviceSyncWatermark {
                        device_id: device_id.clone(),
                        last_applied_seq: merged_seq,
                        last_snapshot_id: Some(snapshot.snapshot_id.clone()),
                        last_synced_at_epoch_ms: now,
                    })?;
                }

                // Always record the snapshot ID on our own watermark even if the snapshot
                // contains no journal sequence from this device.
                let self_wm = self.local_store.get_watermark(&self.local_device_id)?;
                let self_seq = self_wm.as_ref().map_or(0, |w| w.last_applied_seq);
                self.local_store.upsert_watermark(&DeviceSyncWatermark {
                    device_id: self.local_device_id.clone(),
                    last_applied_seq: self_seq,
                    last_snapshot_id: Some(snapshot.snapshot_id.clone()),
                    last_synced_at_epoch_ms: now,
                })?;

                applied_snapshot_id = Some(snapshot.snapshot_id);
            }
        }

        // 2. Discover per-device journals across all pages.
        let journal_objects = self.list_all_objects(JOURNALS_PREFIX).await?;
        let mut parsed_journals: Vec<ParsedJournalKey> = journal_objects
            .into_iter()
            .filter_map(|obj| parse_journal_key(&obj.key))
            .collect();
        parsed_journals.sort_by(|a, b| (a.seq, &a.device_id).cmp(&(b.seq, &b.device_id)));

        let mut local_watermarks: HashMap<String, DeviceSyncWatermark> = self
            .local_store
            .get_all_watermarks()?
            .into_iter()
            .map(|wm| (wm.device_id.clone(), wm))
            .collect();

        // Count journals beyond the latest applied snapshot watermark (for compaction decisions).
        let uncompacted_journal_count = if let Some(latest_snap) = parsed_snapshots.last() {
            let mut count = 0usize;
            for entry in &parsed_journals {
                let snap_seq = snapshot_watermarks
                    .get(&entry.device_id)
                    .copied()
                    .unwrap_or_else(|| {
                        local_watermarks
                            .get(&entry.device_id)
                            .filter(|w| {
                                w.last_snapshot_id.as_deref()
                                    == Some(latest_snap.snapshot_id.as_str())
                            })
                            .map_or(0, |w| w.last_applied_seq)
                    });
                if entry.seq > snap_seq {
                    count += 1;
                }
            }
            count
        } else {
            parsed_journals.len()
        };

        // 3. Replay only unseen journals in deterministic (seq, device_id) order.
        for entry in parsed_journals {
            let already_applied = local_watermarks
                .get(&entry.device_id)
                .map_or(0, |w| w.last_applied_seq);
            if entry.seq <= already_applied {
                continue;
            }

            let raw = self.storage.get_object(&entry.key).await?;
            let json =
                decrypt_manifest_record(master_key, ManifestRecordType::Journal, &entry.key, &raw)
                    .map_err(|err| {
                        CoreError::JournalReplayFailed(format!(
                            "failed to decrypt journal '{}': {err}",
                            entry.key
                        ))
                    })?;
            let batch: JournalBatchDto = serde_json::from_str(&json).map_err(|err| {
                CoreError::JournalReplayFailed(format!(
                    "failed to parse journal '{}': {err}",
                    entry.key
                ))
            })?;
            if batch.device_id != entry.device_id || batch.seq != entry.seq {
                return Err(CoreError::JournalReplayFailed(format!(
                    "journal '{}' metadata mismatch (got device='{}', seq={})",
                    entry.key, batch.device_id, batch.seq
                )));
            }

            for op in batch.ops {
                match op {
                    JournalOpDto::UpsertFolder(folder_dto) => {
                        let incoming = folder_dto.to_domain();
                        let existing = self.local_store.get_folder_by_id(&incoming.folder_id)?;
                        let merged = LwwMergePolicy::merge_folder(existing.as_ref(), incoming);
                        self.local_store.upsert_folder(&merged)?;
                    }
                    JournalOpDto::UpsertFile(file_dto) => {
                        let incoming = file_dto.to_stored_record();
                        let existing = self
                            .local_store
                            .get_file_record_by_id(&incoming.file.file_id)?;
                        let merged = LwwMergePolicy::merge_file(existing.as_ref(), incoming);
                        self.local_store.upsert_file_record(&merged)?;
                    }
                }
                applied_op_count += 1;
            }

            let existing_snap = local_watermarks
                .get(&entry.device_id)
                .and_then(|w| w.last_snapshot_id.clone());
            let updated_wm = DeviceSyncWatermark {
                device_id: entry.device_id.clone(),
                last_applied_seq: already_applied.max(entry.seq),
                last_snapshot_id: existing_snap,
                last_synced_at_epoch_ms: now,
            };
            self.local_store.upsert_watermark(&updated_wm)?;
            local_watermarks.insert(entry.device_id, updated_wm);
            applied_journal_count += 1;
        }

        Ok(PullSummary {
            applied_snapshot_id,
            applied_journal_count,
            applied_op_count,
            uncompacted_journal_count,
        })
    }

    /// Batches all pending outbox mutations into a single GZIP `CSM1` journal object
    /// at `manifests/journals/<deviceId>/<00000000000seq>.enc` with zero conditional writes.
    pub async fn flush_pending_journal(
        &self,
        master_key: &MasterKey,
    ) -> Result<Option<i64>, CoreError> {
        let pending = self.local_store.get_pending_journal_ops()?;
        if pending.is_empty() {
            return Ok(None);
        }

        let mut ops = Vec::with_capacity(pending.len());
        let mut op_ids = Vec::with_capacity(pending.len());
        for entry in pending {
            let op: JournalOpDto = serde_json::from_str(&entry.payload_json).map_err(|err| {
                CoreError::JournalReplayFailed(format!(
                    "failed to parse outbox op '{}': {err}",
                    entry.op_id
                ))
            })?;
            ops.push(op);
            op_ids.push(entry.op_id);
        }

        let existing_wm = self.local_store.get_watermark(&self.local_device_id)?;
        let next_seq = existing_wm
            .as_ref()
            .map_or(1, |w| w.last_applied_seq.saturating_add(1).max(1));
        let now = (self.clock)();
        let key = journal_object_key(&self.local_device_id, next_seq as u64)?;

        let batch = JournalBatchDto {
            version: VAULT_FORMAT_VERSION,
            device_id: self.local_device_id.clone(),
            seq: next_seq,
            created_at_epoch_ms: now,
            ops,
        };
        let payload_json = serde_json::to_string(&batch)
            .map_err(|err| CoreError::JournalReplayFailed(format!("serialize batch: {err}")))?;
        let encrypted = encrypt_manifest_record(
            master_key,
            ManifestRecordType::Journal,
            &key,
            &payload_json,
            true,
        )?;

        self.storage
            .put_object(&key, ENVELOPE_CONTENT_TYPE, Bytes::from(encrypted))
            .await?;

        self.local_store.upsert_watermark(&DeviceSyncWatermark {
            device_id: self.local_device_id.clone(),
            last_applied_seq: next_seq,
            last_snapshot_id: existing_wm.and_then(|w| w.last_snapshot_id),
            last_synced_at_epoch_ms: now,
        })?;
        self.local_store.remove_pending_journal_ops(&op_ids)?;

        Ok(Some(next_seq))
    }

    /// Writes a compacted snapshot when `uncompacted_journal_count` meets or exceeds the threshold.
    pub async fn compact_if_needed(
        &self,
        master_key: &MasterKey,
        uncompacted_journal_count: usize,
    ) -> Result<Option<String>, CoreError> {
        if self.compaction_threshold > 0 && uncompacted_journal_count >= self.compaction_threshold {
            Ok(Some(self.write_snapshot(master_key).await?))
        } else {
            Ok(None)
        }
    }

    /// Writes a full GZIP `CSM1` snapshot containing all folders, files, tombstones, and watermarks.
    pub async fn write_snapshot(&self, master_key: &MasterKey) -> Result<String, CoreError> {
        let now = (self.clock)();
        let ts_u64 = u64::try_from(now.max(0)).unwrap_or(0);
        let snapshot_id = format!("{ts_u64}-{}", self.local_device_id);
        let key = snapshot_object_key(ts_u64, &self.local_device_id)?;

        let folders = self
            .local_store
            .get_all_folders_including_deleted()?
            .into_iter()
            .map(|f| f.to_journal_op())
            .collect();
        let files = self
            .local_store
            .get_all_file_records_including_deleted()?
            .into_iter()
            .map(|r| r.to_journal_op())
            .collect();
        let watermarks: BTreeMap<String, i64> = self
            .local_store
            .get_all_watermarks()?
            .into_iter()
            .map(|w| (w.device_id, w.last_applied_seq))
            .collect();

        let snapshot = VaultSnapshotDto {
            version: VAULT_FORMAT_VERSION,
            snapshot_id: snapshot_id.clone(),
            created_at_epoch_ms: now,
            created_by_device_id: self.local_device_id.clone(),
            watermarks,
            folders,
            files,
        };
        let payload_json = serde_json::to_string(&snapshot)
            .map_err(|err| CoreError::JournalReplayFailed(format!("serialize snapshot: {err}")))?;
        let encrypted = encrypt_manifest_record(
            master_key,
            ManifestRecordType::Snapshot,
            &key,
            &payload_json,
            true,
        )?;

        self.storage
            .put_object(&key, ENVELOPE_CONTENT_TYPE, Bytes::from(encrypted))
            .await?;

        let self_seq = self
            .local_store
            .get_watermark(&self.local_device_id)?
            .map_or(0, |w| w.last_applied_seq);
        self.local_store.upsert_watermark(&DeviceSyncWatermark {
            device_id: self.local_device_id.clone(),
            last_applied_seq: self_seq,
            last_snapshot_id: Some(snapshot_id.clone()),
            last_synced_at_epoch_ms: now,
        })?;

        Ok(snapshot_id)
    }

    /// Executes pull -> flush pending journal -> optional snapshot compaction.
    pub async fn sync_cycle(&self, master_key: &MasterKey) -> Result<SyncCycleResult, CoreError> {
        let pull_summary = self.pull_remote_changes(master_key).await?;
        let flushed_seq = self.flush_pending_journal(master_key).await?;
        let uncompacted =
            pull_summary.uncompacted_journal_count + usize::from(flushed_seq.is_some());
        let created_snapshot_id = self.compact_if_needed(master_key, uncompacted).await?;
        Ok(SyncCycleResult {
            pull_summary,
            flushed_seq,
            created_snapshot_id,
        })
    }

    /// Clears local index tables (`folders`, `files`, `sync_watermarks`) and rebuilds from bucket.
    pub async fn rebuild_local_index_from_bucket(
        &self,
        master_key: &MasterKey,
    ) -> Result<PullSummary, CoreError> {
        self.local_store.clear_index_for_rebuild()?;
        self.pull_remote_changes(master_key).await
    }

    /// Encrypts and uploads a device profile to `devices/<deviceId>.enc` and updates local SQLite.
    ///
    /// Preserves `first_connected_at_epoch_ms` and defaults blank `platform` to
    /// [`current_desktop_platform()`].
    pub async fn publish_device_profile(
        &self,
        master_key: &MasterKey,
        mut profile: DeviceProfile,
    ) -> Result<(), CoreError> {
        let existing = self.local_store.get_device_profile(&profile.device_id)?;
        if profile.first_connected_at_epoch_ms <= 0 {
            profile.first_connected_at_epoch_ms = existing
                .as_ref()
                .map(|p| p.first_connected_at_epoch_ms)
                .filter(|&ts| ts > 0)
                .unwrap_or_else(|| {
                    if profile.last_sync_epoch_ms > 0 {
                        profile.last_sync_epoch_ms
                    } else {
                        (self.clock)()
                    }
                });
        }
        if profile.platform.trim().is_empty() {
            profile.platform = current_desktop_platform().to_owned();
        }

        let key = device_profile_object_key(&profile.device_id)?;
        let payload_json = serde_json::to_string(&profile.to_dto()).map_err(|err| {
            CoreError::JournalReplayFailed(format!("serialize device profile: {err}"))
        })?;
        let encrypted = encrypt_manifest_record(
            master_key,
            ManifestRecordType::DeviceProfile,
            &key,
            &payload_json,
            true,
        )?;

        self.storage
            .put_object(&key, ENVELOPE_CONTENT_TYPE, Bytes::from(encrypted))
            .await?;
        self.local_store.upsert_device_profile(&profile)?;
        Ok(())
    }

    /// Pulls all `.enc` device profiles under `devices/`, skipping individual malformed/corrupt
    /// entries while propagating network/auth errors, and prunes stale removed remote devices.
    pub async fn pull_device_profiles(
        &self,
        master_key: &MasterKey,
    ) -> Result<Vec<DeviceProfile>, CoreError> {
        let objects = self.list_all_objects(DEVICES_PREFIX).await?;
        let mut remote_device_ids = HashSet::new();

        for obj in objects {
            let Some(stem) = obj
                .key
                .strip_prefix(DEVICES_PREFIX)
                .and_then(|rest| rest.strip_suffix(".enc"))
            else {
                continue;
            };
            if stem.is_empty() || stem.contains('/') {
                continue;
            }

            if let Some(last_modified) = obj.last_modified_epoch_ms {
                if let Some(existing) = self.local_store.get_device_profile(stem)? {
                    if last_modified <= existing.last_sync_epoch_ms {
                        remote_device_ids.insert(existing.device_id);
                        continue;
                    }
                }
            }

            let raw = match self.storage.get_object(&obj.key).await {
                Ok(bytes) => bytes,
                Err(CoreError::ObjectNotFound(_)) => continue,
                Err(err) => return Err(err),
            };

            let json = match decrypt_manifest_record(
                master_key,
                ManifestRecordType::DeviceProfile,
                &obj.key,
                &raw,
            ) {
                Ok(text) => text,
                Err(_) => continue,
            };

            let dto: DeviceProfileDto = match serde_json::from_str(&json) {
                Ok(parsed) => parsed,
                Err(_) => continue,
            };

            let mut profile = dto.to_domain();
            if profile.platform.trim().is_empty() {
                profile.platform = "Android".to_owned();
            }
            if profile.first_connected_at_epoch_ms <= 0 {
                if let Some(existing) = self.local_store.get_device_profile(&profile.device_id)? {
                    if existing.first_connected_at_epoch_ms > 0 {
                        profile.first_connected_at_epoch_ms = existing.first_connected_at_epoch_ms;
                    }
                }
            }

            remote_device_ids.insert(profile.device_id.clone());
            self.local_store.upsert_device_profile(&profile)?;
        }

        for existing in self.local_store.get_device_profiles()? {
            if existing.device_id != self.local_device_id
                && !remote_device_ids.contains(&existing.device_id)
            {
                self.local_store
                    .delete_device_profile(&existing.device_id)?;
            }
        }

        self.local_store.get_device_profiles()
    }

    /// Removes another device's profile remotely (ignoring 404) and locally.
    ///
    /// Returns [`CoreError::CannotRemoveCurrentDevice`] if called for `local_device_id`.
    pub async fn remove_device_profile(&self, device_id: &str) -> Result<(), CoreError> {
        if device_id == self.local_device_id {
            return Err(CoreError::CannotRemoveCurrentDevice);
        }
        let key = device_profile_object_key(device_id)?;
        match self.storage.delete_object(&key).await {
            Ok(()) | Err(CoreError::ObjectNotFound(_)) => {}
            Err(err) => return Err(err),
        }
        self.local_store.delete_device_profile(device_id)?;
        Ok(())
    }

    async fn list_all_objects(&self, prefix: &str) -> Result<Vec<ObjectMetadata>, CoreError> {
        let mut all = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self
                .storage
                .list_objects(prefix, LIST_PAGE_SIZE, token.as_deref())
                .await?;
            all.extend(page.objects);
            if page.is_truncated {
                let next = page.next_continuation_token.ok_or_else(|| {
                    CoreError::JournalReplayFailed(format!(
                        "truncated listing under '{prefix}' without continuation token"
                    ))
                })?;
                token = Some(next);
            } else {
                break;
            }
        }
        Ok(all)
    }
}

fn parse_snapshot_id_order(snapshot_id: &str) -> (i64, String) {
    let ts = snapshot_id
        .split_once('-')
        .and_then(|(ts_str, _)| ts_str.parse::<i64>().ok())
        .unwrap_or(0);
    (ts, snapshot_id.to_owned())
}

fn parse_snapshot_key(key: &str) -> Option<ParsedSnapshotKey> {
    let stem = key
        .strip_prefix(SNAPSHOTS_PREFIX)
        .and_then(|rest| rest.strip_suffix(".enc"))?;
    if stem.is_empty() || stem.contains('/') {
        return None;
    }
    let (timestamp_epoch_ms, snapshot_id) = parse_snapshot_id_order(stem);
    Some(ParsedSnapshotKey {
        timestamp_epoch_ms,
        snapshot_id,
        key: key.to_owned(),
    })
}

fn parse_journal_key(key: &str) -> Option<ParsedJournalKey> {
    let stem = key
        .strip_prefix(JOURNALS_PREFIX)
        .and_then(|rest| rest.strip_suffix(".enc"))?;
    let (device_id, seq_str) = stem.split_once('/')?;
    if device_id.is_empty() || seq_str.is_empty() || seq_str.contains('/') {
        return None;
    }
    let seq = seq_str.parse::<i64>().ok()?;
    if seq <= 0 {
        return None;
    }
    Some(ParsedJournalKey {
        device_id: device_id.to_owned(),
        seq,
        key: key.to_owned(),
    })
}
