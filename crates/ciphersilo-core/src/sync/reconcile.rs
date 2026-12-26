//! Read-only, rule-independent local BLAKE3-256 reconciliation engine.
//!
//! Never modifies local files, never enables backup rules, and never enqueues
//! uploads or journal operations.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;

use crate::db::VaultLocalStore;
use crate::error::CoreError;
use crate::models::{
    BackupSourceType, LocalPresenceState, LocalReconciliationSummary, StoredFileRecord, VaultFile,
};

const HASH_BUFFER_BYTES: usize = 256 * 1024;

/// Matches remote `CloudOnly` vault records against existing local files strictly
/// by exact `plain_size_bytes` followed by streaming `BLAKE3-256` verification.
pub struct LocalReconciliationEngine {
    local_store: Arc<dyn VaultLocalStore>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl LocalReconciliationEngine {
    pub fn new(local_store: Arc<dyn VaultLocalStore>) -> Self {
        Self {
            local_store,
            clock: Arc::new(|| Utc::now().timestamp_millis()),
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Reconciles local presence state in SQLite without writing files or journal ops.
    pub fn reconcile(
        &self,
        scan_roots: &[PathBuf],
    ) -> Result<LocalReconciliationSummary, CoreError> {
        let now = (self.clock)();
        let mut matched_count = 0usize;
        let mut downgraded_count = 0usize;

        let active_files = self.local_store.get_all_file_records_including_deleted()?;
        let mut candidates_by_size: HashMap<i64, Vec<StoredFileRecord>> = HashMap::new();

        for mut record in active_files {
            if record.file.is_deleted {
                continue;
            }
            match record.file.local_presence_state {
                LocalPresenceState::LocalAndBackedUp => {
                    let still_valid = record
                        .file
                        .local_uri
                        .as_deref()
                        .and_then(|uri| std::fs::metadata(uri).ok())
                        .is_some_and(|meta| {
                            meta.is_file() && meta.len() as i64 == record.file.plain_size_bytes
                        });
                    if !still_valid {
                        record.file.local_uri = None;
                        record.file.local_presence_state = LocalPresenceState::CloudOnly;
                        record.file.local_last_checked_at_epoch_ms = Some(now);
                        self.local_store.upsert_file_record(&record)?;
                        downgraded_count += 1;
                        candidates_by_size
                            .entry(record.file.plain_size_bytes)
                            .or_default()
                            .push(record);
                    }
                }
                LocalPresenceState::CloudOnly => {
                    candidates_by_size
                        .entry(record.file.plain_size_bytes)
                        .or_default()
                        .push(record);
                }
                LocalPresenceState::PendingUpload | LocalPresenceState::Conflict => {}
            }
        }

        if candidates_by_size.is_empty() {
            return Ok(LocalReconciliationSummary {
                matched_count,
                downgraded_count,
                remaining_cloud_only_count: 0,
            });
        }

        let roots = self.collect_scan_roots(scan_roots)?;
        let mut stack = roots;
        let mut hash_buf = vec![0u8; HASH_BUFFER_BYTES];

        while let Some(dir) = stack.pop() {
            if candidates_by_size.is_empty() {
                break;
            }
            let Ok(read_dir) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if file_type.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }

                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                let Ok(size_i64) = i64::try_from(metadata.len()) else {
                    continue;
                };
                if !candidates_by_size.contains_key(&size_i64) {
                    continue;
                }

                // Compute streaming BLAKE3-256 strictly on size-matched candidates.
                let Ok(digest_hex) = hash_file_blake3_hex(&path, &mut hash_buf) else {
                    continue;
                };

                let Some(bucket) = candidates_by_size.get_mut(&size_i64) else {
                    continue;
                };
                let path_str = path.to_string_lossy().into_owned();
                let mut remaining = Vec::with_capacity(bucket.len());
                for mut record in bucket.drain(..) {
                    if record
                        .file
                        .content_hash_hex
                        .eq_ignore_ascii_case(&digest_hex)
                    {
                        record.file.local_uri = Some(path_str.clone());
                        record.file.local_presence_state = LocalPresenceState::LocalAndBackedUp;
                        record.file.local_last_checked_at_epoch_ms = Some(now);
                        self.local_store.upsert_file_record(&record)?;
                        matched_count += 1;
                    } else {
                        remaining.push(record);
                    }
                }
                if remaining.is_empty() {
                    candidates_by_size.remove(&size_i64);
                } else {
                    *bucket = remaining;
                }
            }
        }

        let remaining_cloud_only_count = candidates_by_size.values().map(Vec::len).sum();
        Ok(LocalReconciliationSummary {
            matched_count,
            downgraded_count,
            remaining_cloud_only_count,
        })
    }

    /// Searches `scan_roots` (and `FsPath` backup rule directories) for a single local file
    /// matching `file` by exact `plain_size_bytes` and streaming `BLAKE3-256`.
    pub fn find_local_match_for_single_file(
        &self,
        file: &VaultFile,
        scan_roots: &[PathBuf],
    ) -> Result<Option<PathBuf>, CoreError> {
        let roots = self.collect_scan_roots(scan_roots)?;
        let mut stack = roots;
        let mut hash_buf = vec![0u8; HASH_BUFFER_BYTES];

        while let Some(dir) = stack.pop() {
            let Ok(read_dir) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if file_type.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }

                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                let Ok(size_i64) = i64::try_from(metadata.len()) else {
                    continue;
                };
                if size_i64 != file.plain_size_bytes {
                    continue;
                }
                let Ok(digest_hex) = hash_file_blake3_hex(&path, &mut hash_buf) else {
                    continue;
                };
                if file.content_hash_hex.eq_ignore_ascii_case(&digest_hex) {
                    return Ok(Some(path));
                }
            }
        }

        Ok(None)
    }

    fn collect_scan_roots(&self, scan_roots: &[PathBuf]) -> Result<Vec<PathBuf>, CoreError> {
        let mut seen = HashSet::new();
        let mut roots = Vec::new();
        for root in scan_roots {
            if seen.insert(root.clone()) {
                roots.push(root.clone());
            }
        }
        for rule in self.local_store.get_backup_rules()? {
            if rule.source_type == BackupSourceType::FsPath {
                let path = PathBuf::from(rule.source_identifier);
                if seen.insert(path.clone()) {
                    roots.push(path);
                }
            }
        }
        Ok(roots)
    }
}

fn hash_file_blake3_hex(path: &Path, buf: &mut [u8]) -> Result<String, CoreError> {
    let mut file = File::open(path).map_err(|err| {
        CoreError::Io(format!(
            "failed to open '{}' for hashing: {err}",
            path.display()
        ))
    })?;
    let mut hasher = blake3::Hasher::new();
    loop {
        let read = file.read(buf).map_err(|err| {
            CoreError::Io(format!(
                "failed to read '{}' for hashing: {err}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}
