//! Local index storage trait and pure-Rust bundled SQLite implementation.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::db::schema::initialize_schema;
use crate::error::CoreError;
use crate::models::{
    BackupRule, BackupSourceType, DeviceProfile, DeviceSyncWatermark, LocalPresenceState,
    OperationClass, PendingJournalOutboxOp, StoredFileRecord, TransferDirection, TransferStatus,
    TransferTask, UsageLedgerEvent, UsageSummary, UsageTimeframe, VaultFile, VaultFolder,
};

/// Persistent local metadata store backing CipherSilo indexing, sync, transfers, and usage.
pub trait VaultLocalStore: Send + Sync {
    // Folders
    fn get_active_folders(&self, parent_id: Option<&str>) -> Result<Vec<VaultFolder>, CoreError>;
    fn get_all_active_folders(&self) -> Result<Vec<VaultFolder>, CoreError>;
    fn get_folder_by_id(&self, folder_id: &str) -> Result<Option<VaultFolder>, CoreError>;
    fn get_main_root_folder(&self) -> Result<Option<VaultFolder>, CoreError>;
    fn get_all_folders_including_deleted(&self) -> Result<Vec<VaultFolder>, CoreError>;
    fn upsert_folder(&self, folder: &VaultFolder) -> Result<(), CoreError>;

    // Files
    fn get_active_files(&self, folder_id: &str) -> Result<Vec<VaultFile>, CoreError>;
    fn get_all_active_files(&self) -> Result<Vec<VaultFile>, CoreError>;
    fn get_file_record_by_id(&self, file_id: &str) -> Result<Option<StoredFileRecord>, CoreError>;
    fn find_active_file_by_content_hash(
        &self,
        content_hash_hex: &str,
    ) -> Result<Option<VaultFile>, CoreError>;
    fn get_all_file_records_including_deleted(&self) -> Result<Vec<StoredFileRecord>, CoreError>;
    fn count_active_references_to_blob(&self, blob_id: &str) -> Result<usize, CoreError>;
    fn upsert_file_record(&self, record: &StoredFileRecord) -> Result<(), CoreError>;
    fn update_file_local_presence(
        &self,
        file_id: &str,
        local_uri: Option<&str>,
        state: LocalPresenceState,
        checked_at_epoch_ms: i64,
    ) -> Result<(), CoreError>;
    fn search_active_folders(&self, query: &str) -> Result<Vec<VaultFolder>, CoreError>;
    fn search_active_files(&self, query: &str) -> Result<Vec<VaultFile>, CoreError>;

    // Backup rules
    fn get_backup_rules(&self) -> Result<Vec<BackupRule>, CoreError>;
    fn upsert_backup_rule(&self, rule: &BackupRule) -> Result<(), CoreError>;
    fn delete_backup_rule(&self, rule_id: &str) -> Result<(), CoreError>;

    // Transfer queue
    fn get_transfer_queue(&self) -> Result<Vec<TransferTask>, CoreError>;
    fn get_transfer_task(&self, task_id: &str) -> Result<Option<TransferTask>, CoreError>;
    fn get_pending_transfers(&self) -> Result<Vec<TransferTask>, CoreError>;
    fn upsert_transfer_task(&self, task: &TransferTask) -> Result<(), CoreError>;
    fn delete_transfer_task(&self, task_id: &str) -> Result<(), CoreError>;

    // Usage ledger
    fn append_usage_event(&self, event: &UsageLedgerEvent) -> Result<(), CoreError>;
    fn get_usage_summary(
        &self,
        timeframe: UsageTimeframe,
        now_epoch_ms: i64,
    ) -> Result<UsageSummary, CoreError>;

    // Outbox
    fn pending_journal_op_count(&self) -> Result<usize, CoreError>;
    fn enqueue_pending_journal_op(&self, op: &PendingJournalOutboxOp) -> Result<(), CoreError>;
    fn get_pending_journal_ops(&self) -> Result<Vec<PendingJournalOutboxOp>, CoreError>;
    fn remove_pending_journal_ops(&self, op_ids: &[String]) -> Result<(), CoreError>;

    // Watermarks
    fn get_watermark(&self, device_id: &str) -> Result<Option<DeviceSyncWatermark>, CoreError>;
    fn get_all_watermarks(&self) -> Result<Vec<DeviceSyncWatermark>, CoreError>;
    fn upsert_watermark(&self, watermark: &DeviceSyncWatermark) -> Result<(), CoreError>;

    // Device profiles
    fn get_device_profiles(&self) -> Result<Vec<DeviceProfile>, CoreError>;
    fn get_device_profile(&self, device_id: &str) -> Result<Option<DeviceProfile>, CoreError>;
    fn upsert_device_profile(&self, profile: &DeviceProfile) -> Result<(), CoreError>;
    fn delete_device_profile(&self, device_id: &str) -> Result<(), CoreError>;

    // Rebuild
    fn clear_index_for_rebuild(&self) -> Result<(), CoreError>;
}

/// Thread-safe bundled SQLite implementation of [`VaultLocalStore`].
pub struct SqliteVaultStore {
    conn: Mutex<Connection>,
}

impl SqliteVaultStore {
    /// Opens (or creates) an on-disk SQLite index database, creating parent directories if needed.
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create database directory '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|err| CoreError::Database(format!("failed to open SQLite DB: {err}")))?;
        initialize_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Opens an isolated in-memory SQLite database suitable for unit and integration tests.
    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory().map_err(|err| {
            CoreError::Database(format!("failed to open in-memory SQLite DB: {err}"))
        })?;
        initialize_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, CoreError> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Database("SQLite connection mutex poisoned".to_owned()))
    }
}

fn db_err(context: &str, err: rusqlite::Error) -> CoreError {
    CoreError::Database(format!("{context}: {err}"))
}

fn bool_to_i64(value: bool) -> i64 {
    if value {
        1
    } else {
        0
    }
}

fn escape_like_pattern(query: &str) -> String {
    let mut escaped = String::with_capacity(query.len());
    for ch in query.chars() {
        match ch {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    escaped
}

fn row_to_folder(row: &Row<'_>) -> rusqlite::Result<VaultFolder> {
    Ok(VaultFolder {
        folder_id: row.get(0)?,
        parent_id: row.get(1)?,
        name: row.get(2)?,
        is_main_root: row.get::<_, i64>(3)? != 0,
        created_at_epoch_ms: row.get(4)?,
        updated_at_epoch_ms: row.get(5)?,
        is_deleted: row.get::<_, i64>(6)? != 0,
        modified_by_device_id: row.get(7)?,
    })
}

fn row_to_file_record(row: &Row<'_>) -> rusqlite::Result<Result<StoredFileRecord, CoreError>> {
    let chunk_size_raw: i64 = row.get(8)?;
    let presence_raw: String = row.get(15)?;
    let local_presence_state = match LocalPresenceState::from_db_str(&presence_raw) {
        Ok(state) => state,
        Err(err) => return Ok(Err(err)),
    };
    let chunk_size_bytes = match u32::try_from(chunk_size_raw) {
        Ok(size) => size,
        Err(_) => {
            return Ok(Err(CoreError::Database(format!(
                "invalid chunk_size_bytes: {chunk_size_raw}"
            ))))
        }
    };

    Ok(Ok(StoredFileRecord {
        file: VaultFile {
            file_id: row.get(0)?,
            folder_id: row.get(1)?,
            blob_id: row.get(2)?,
            encrypted_dek_base64: row.get(3)?,
            display_name: row.get(4)?,
            mime_type: row.get(5)?,
            plain_size_bytes: row.get(6)?,
            encrypted_size_bytes: row.get(7)?,
            chunk_size_bytes,
            content_hash_hex: row.get(9)?,
            original_created_at_epoch_ms: row.get(10)?,
            updated_at_epoch_ms: row.get(11)?,
            is_deleted: row.get::<_, i64>(12)? != 0,
            local_uri: row.get(14)?,
            local_presence_state,
            local_last_checked_at_epoch_ms: row.get(16)?,
            has_thumbnail: row.get::<_, i64>(17)? != 0,
            thumb_encrypted_size_bytes: row.get(18)?,
        },
        modified_by_device_id: row.get(13)?,
    }))
}

fn row_to_backup_rule(row: &Row<'_>) -> rusqlite::Result<Result<BackupRule, CoreError>> {
    let source_type_raw: String = row.get(1)?;
    let source_type = match BackupSourceType::from_db_str(&source_type_raw) {
        Ok(st) => st,
        Err(err) => return Ok(Err(err)),
    };
    Ok(Ok(BackupRule {
        rule_id: row.get(0)?,
        source_type,
        source_identifier: row.get(2)?,
        source_label: row.get(3)?,
        target_folder_id: row.get(4)?,
        enabled: row.get::<_, i64>(5)? != 0,
        include_videos: row.get::<_, i64>(6)? != 0,
        created_at_epoch_ms: row.get(7)?,
        last_scan_cursor: row.get(8)?,
    }))
}

fn row_to_transfer_task(row: &Row<'_>) -> rusqlite::Result<Result<TransferTask, CoreError>> {
    let direction_raw: String = row.get(1)?;
    let status_raw: String = row.get(5)?;
    let direction = match TransferDirection::from_db_str(&direction_raw) {
        Ok(d) => d,
        Err(err) => return Ok(Err(err)),
    };
    let status = match TransferStatus::from_db_str(&status_raw) {
        Ok(s) => s,
        Err(err) => return Ok(Err(err)),
    };
    Ok(Ok(TransferTask {
        task_id: row.get(0)?,
        direction,
        file_id: row.get(2)?,
        local_uri: row.get(3)?,
        target_folder_id: row.get(4)?,
        status,
        bytes_transferred: row.get(6)?,
        total_bytes: row.get(7)?,
        retry_count: row.get(8)?,
        s3_multipart_upload_id: row.get(9)?,
        part_checkpoints_json: row.get(10)?,
        last_error: row.get(11)?,
        created_at_epoch_ms: row.get(12)?,
        display_name: row.get(13)?,
        mime_type: row.get(14)?,
    }))
}

fn collect_checked<T>(
    rows: rusqlite::MappedRows<'_, impl FnMut(&Row<'_>) -> rusqlite::Result<Result<T, CoreError>>>,
    context: &str,
) -> Result<Vec<T>, CoreError> {
    let mut items = Vec::new();
    for item in rows {
        items.push(item.map_err(|err| db_err(context, err))??);
    }
    Ok(items)
}

const FOLDER_COLUMNS: &str = "folder_id, parent_id, name, is_main_root, created_at_epoch_ms, updated_at_epoch_ms, is_deleted, modified_by_device_id";
const FILE_COLUMNS: &str = "file_id, folder_id, blob_id, encrypted_dek_base64, display_name, mime_type, plain_size_bytes, encrypted_size_bytes, chunk_size_bytes, content_hash, original_created_at_epoch_ms, updated_at_epoch_ms, is_deleted, modified_by_device_id, local_uri, local_presence_state, local_last_checked_at_epoch_ms, has_thumbnail, thumb_encrypted_size_bytes";
const BACKUP_RULE_COLUMNS: &str = "rule_id, source_type, source_identifier, source_label, target_folder_id, enabled, include_videos, created_at_epoch_ms, last_scan_cursor";
const TRANSFER_COLUMNS: &str = "task_id, direction, file_id, local_uri, target_folder_id, status, bytes_transferred, total_bytes, retry_count, s3_multipart_upload_id, part_checkpoints_json, last_error, created_at_epoch_ms, display_name, mime_type";

impl VaultLocalStore for SqliteVaultStore {
    fn get_active_folders(&self, parent_id: Option<&str>) -> Result<Vec<VaultFolder>, CoreError> {
        let conn = self.lock_conn()?;
        match parent_id {
            Some(pid) => {
                let sql = format!(
                    "SELECT {FOLDER_COLUMNS} FROM folders WHERE is_deleted = 0 AND parent_id = ?1 ORDER BY is_main_root DESC, name COLLATE NOCASE ASC, folder_id ASC"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| db_err("prepare get_active_folders", e))?;
                let rows = stmt
                    .query_map(params![pid], row_to_folder)
                    .map_err(|e| db_err("query get_active_folders", e))?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| db_err("read get_active_folders", e))
            }
            None => {
                let sql = format!(
                    "SELECT {FOLDER_COLUMNS} FROM folders WHERE is_deleted = 0 AND parent_id IS NULL ORDER BY is_main_root DESC, name COLLATE NOCASE ASC, folder_id ASC"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| db_err("prepare get_active_folders(root)", e))?;
                let rows = stmt
                    .query_map([], row_to_folder)
                    .map_err(|e| db_err("query get_active_folders(root)", e))?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| db_err("read get_active_folders(root)", e))
            }
        }
    }

    fn get_all_active_folders(&self) -> Result<Vec<VaultFolder>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {FOLDER_COLUMNS} FROM folders WHERE is_deleted = 0 ORDER BY is_main_root DESC, name COLLATE NOCASE ASC, folder_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_all_active_folders", e))?;
        let rows = stmt
            .query_map([], row_to_folder)
            .map_err(|e| db_err("query get_all_active_folders", e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| db_err("read get_all_active_folders", e))
    }

    fn get_folder_by_id(&self, folder_id: &str) -> Result<Option<VaultFolder>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!("SELECT {FOLDER_COLUMNS} FROM folders WHERE folder_id = ?1");
        conn.query_row(&sql, params![folder_id], row_to_folder)
            .optional()
            .map_err(|e| db_err("get_folder_by_id", e))
    }

    fn get_main_root_folder(&self) -> Result<Option<VaultFolder>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {FOLDER_COLUMNS} FROM folders WHERE is_main_root = 1 ORDER BY updated_at_epoch_ms DESC, folder_id ASC LIMIT 1"
        );
        conn.query_row(&sql, [], row_to_folder)
            .optional()
            .map_err(|e| db_err("get_main_root_folder", e))
    }

    fn get_all_folders_including_deleted(&self) -> Result<Vec<VaultFolder>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!("SELECT {FOLDER_COLUMNS} FROM folders ORDER BY folder_id ASC");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_all_folders_including_deleted", e))?;
        let rows = stmt
            .query_map([], row_to_folder)
            .map_err(|e| db_err("query get_all_folders_including_deleted", e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| db_err("read get_all_folders_including_deleted", e))
    }

    fn upsert_folder(&self, folder: &VaultFolder) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO folders (folder_id, parent_id, name, is_main_root, created_at_epoch_ms, updated_at_epoch_ms, is_deleted, modified_by_device_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(folder_id) DO UPDATE SET
                 parent_id = excluded.parent_id,
                 name = excluded.name,
                 is_main_root = excluded.is_main_root,
                 created_at_epoch_ms = excluded.created_at_epoch_ms,
                 updated_at_epoch_ms = excluded.updated_at_epoch_ms,
                 is_deleted = excluded.is_deleted,
                 modified_by_device_id = excluded.modified_by_device_id",
            params![
                folder.folder_id,
                folder.parent_id,
                folder.name,
                bool_to_i64(folder.is_main_root),
                folder.created_at_epoch_ms,
                folder.updated_at_epoch_ms,
                bool_to_i64(folder.is_deleted),
                folder.modified_by_device_id,
            ],
        )
        .map_err(|e| db_err("upsert_folder", e))?;
        Ok(())
    }

    fn get_active_files(&self, folder_id: &str) -> Result<Vec<VaultFile>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM files WHERE is_deleted = 0 AND folder_id = ?1 ORDER BY original_created_at_epoch_ms DESC, file_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_active_files", e))?;
        let rows = stmt
            .query_map(params![folder_id], row_to_file_record)
            .map_err(|e| db_err("query get_active_files", e))?;
        Ok(collect_checked(rows, "get_active_files")?
            .into_iter()
            .map(|r| r.file)
            .collect())
    }

    fn get_all_active_files(&self) -> Result<Vec<VaultFile>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM files WHERE is_deleted = 0 ORDER BY original_created_at_epoch_ms DESC, file_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_all_active_files", e))?;
        let rows = stmt
            .query_map([], row_to_file_record)
            .map_err(|e| db_err("query get_all_active_files", e))?;
        Ok(collect_checked(rows, "get_all_active_files")?
            .into_iter()
            .map(|r| r.file)
            .collect())
    }

    fn get_file_record_by_id(&self, file_id: &str) -> Result<Option<StoredFileRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!("SELECT {FILE_COLUMNS} FROM files WHERE file_id = ?1");
        conn.query_row(&sql, params![file_id], row_to_file_record)
            .optional()
            .map_err(|e| db_err("get_file_record_by_id", e))?
            .transpose()
    }

    fn find_active_file_by_content_hash(
        &self,
        content_hash_hex: &str,
    ) -> Result<Option<VaultFile>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM files WHERE is_deleted = 0 AND content_hash = ?1 ORDER BY updated_at_epoch_ms DESC, file_id ASC LIMIT 1"
        );
        conn.query_row(&sql, params![content_hash_hex], row_to_file_record)
            .optional()
            .map_err(|e| db_err("find_active_file_by_content_hash", e))?
            .transpose()
            .map(|opt| opt.map(|r| r.file))
    }

    fn get_all_file_records_including_deleted(&self) -> Result<Vec<StoredFileRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!("SELECT {FILE_COLUMNS} FROM files ORDER BY file_id ASC");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_all_file_records_including_deleted", e))?;
        let rows = stmt
            .query_map([], row_to_file_record)
            .map_err(|e| db_err("query get_all_file_records_including_deleted", e))?;
        collect_checked(rows, "get_all_file_records_including_deleted")
    }

    fn count_active_references_to_blob(&self, blob_id: &str) -> Result<usize, CoreError> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM files WHERE is_deleted = 0 AND blob_id = ?1",
                params![blob_id],
                |row| row.get(0),
            )
            .map_err(|e| db_err("count_active_references_to_blob", e))?;
        usize::try_from(count).map_err(|_| CoreError::Database("negative blob refcount".to_owned()))
    }

    fn upsert_file_record(&self, record: &StoredFileRecord) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let file = &record.file;
        conn.execute(
            "INSERT INTO files (
                 file_id, folder_id, blob_id, encrypted_dek_base64, display_name, mime_type,
                 plain_size_bytes, encrypted_size_bytes, chunk_size_bytes, content_hash,
                 original_created_at_epoch_ms, updated_at_epoch_ms, is_deleted,
                 modified_by_device_id, local_uri, local_presence_state,
                 local_last_checked_at_epoch_ms, has_thumbnail, thumb_encrypted_size_bytes
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6,
                 ?7, ?8, ?9, ?10,
                 ?11, ?12, ?13,
                 ?14, ?15, ?16,
                 ?17, ?18, ?19
             )
             ON CONFLICT(file_id) DO UPDATE SET
                 folder_id = excluded.folder_id,
                 blob_id = excluded.blob_id,
                 encrypted_dek_base64 = excluded.encrypted_dek_base64,
                 display_name = excluded.display_name,
                 mime_type = excluded.mime_type,
                 plain_size_bytes = excluded.plain_size_bytes,
                 encrypted_size_bytes = excluded.encrypted_size_bytes,
                 chunk_size_bytes = excluded.chunk_size_bytes,
                 content_hash = excluded.content_hash,
                 original_created_at_epoch_ms = excluded.original_created_at_epoch_ms,
                 updated_at_epoch_ms = excluded.updated_at_epoch_ms,
                 is_deleted = excluded.is_deleted,
                 modified_by_device_id = excluded.modified_by_device_id,
                 local_uri = excluded.local_uri,
                 local_presence_state = excluded.local_presence_state,
                 local_last_checked_at_epoch_ms = excluded.local_last_checked_at_epoch_ms,
                 has_thumbnail = excluded.has_thumbnail,
                 thumb_encrypted_size_bytes = excluded.thumb_encrypted_size_bytes",
            params![
                file.file_id,
                file.folder_id,
                file.blob_id,
                file.encrypted_dek_base64,
                file.display_name,
                file.mime_type,
                file.plain_size_bytes,
                file.encrypted_size_bytes,
                i64::from(file.chunk_size_bytes),
                file.content_hash_hex,
                file.original_created_at_epoch_ms,
                file.updated_at_epoch_ms,
                bool_to_i64(file.is_deleted),
                record.modified_by_device_id,
                file.local_uri,
                file.local_presence_state.as_str(),
                file.local_last_checked_at_epoch_ms,
                bool_to_i64(file.has_thumbnail),
                file.thumb_encrypted_size_bytes,
            ],
        )
        .map_err(|e| db_err("upsert_file_record", e))?;
        Ok(())
    }

    fn update_file_local_presence(
        &self,
        file_id: &str,
        local_uri: Option<&str>,
        state: LocalPresenceState,
        checked_at_epoch_ms: i64,
    ) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE files SET local_uri = ?2, local_presence_state = ?3, local_last_checked_at_epoch_ms = ?4 WHERE file_id = ?1",
            params![file_id, local_uri, state.as_str(), checked_at_epoch_ms],
        )
        .map_err(|e| db_err("update_file_local_presence", e))?;
        Ok(())
    }

    fn search_active_folders(&self, query: &str) -> Result<Vec<VaultFolder>, CoreError> {
        let pattern = format!("%{}%", escape_like_pattern(query));
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {FOLDER_COLUMNS} FROM folders WHERE is_deleted = 0 AND is_main_root = 0 AND LOWER(name) LIKE LOWER(?1) ESCAPE '\\' ORDER BY name COLLATE NOCASE ASC, folder_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare search_active_folders", e))?;
        let rows = stmt
            .query_map(params![pattern], row_to_folder)
            .map_err(|e| db_err("query search_active_folders", e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| db_err("read search_active_folders", e))
    }

    fn search_active_files(&self, query: &str) -> Result<Vec<VaultFile>, CoreError> {
        let pattern = format!("%{}%", escape_like_pattern(query));
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {FILE_COLUMNS} FROM files WHERE is_deleted = 0 AND LOWER(display_name) LIKE LOWER(?1) ESCAPE '\\' ORDER BY original_created_at_epoch_ms DESC, file_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare search_active_files", e))?;
        let rows = stmt
            .query_map(params![pattern], row_to_file_record)
            .map_err(|e| db_err("query search_active_files", e))?;
        Ok(collect_checked(rows, "search_active_files")?
            .into_iter()
            .map(|r| r.file)
            .collect())
    }

    fn get_backup_rules(&self) -> Result<Vec<BackupRule>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {BACKUP_RULE_COLUMNS} FROM backup_rules ORDER BY created_at_epoch_ms ASC, rule_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_backup_rules", e))?;
        let rows = stmt
            .query_map([], row_to_backup_rule)
            .map_err(|e| db_err("query get_backup_rules", e))?;
        collect_checked(rows, "get_backup_rules")
    }

    fn upsert_backup_rule(&self, rule: &BackupRule) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO backup_rules (
                 rule_id, source_type, source_identifier, source_label, target_folder_id,
                 enabled, include_videos, created_at_epoch_ms, last_scan_cursor
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(rule_id) DO UPDATE SET
                 source_type = excluded.source_type,
                 source_identifier = excluded.source_identifier,
                 source_label = excluded.source_label,
                 target_folder_id = excluded.target_folder_id,
                 enabled = excluded.enabled,
                 include_videos = excluded.include_videos,
                 created_at_epoch_ms = excluded.created_at_epoch_ms,
                 last_scan_cursor = excluded.last_scan_cursor",
            params![
                rule.rule_id,
                rule.source_type.as_str(),
                rule.source_identifier,
                rule.source_label,
                rule.target_folder_id,
                bool_to_i64(rule.enabled),
                bool_to_i64(rule.include_videos),
                rule.created_at_epoch_ms,
                rule.last_scan_cursor,
            ],
        )
        .map_err(|e| db_err("upsert_backup_rule", e))?;
        Ok(())
    }

    fn delete_backup_rule(&self, rule_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM backup_rules WHERE rule_id = ?1",
            params![rule_id],
        )
        .map_err(|e| db_err("delete_backup_rule", e))?;
        Ok(())
    }

    fn get_transfer_queue(&self) -> Result<Vec<TransferTask>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {TRANSFER_COLUMNS} FROM transfer_queue ORDER BY created_at_epoch_ms ASC, task_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_transfer_queue", e))?;
        let rows = stmt
            .query_map([], row_to_transfer_task)
            .map_err(|e| db_err("query get_transfer_queue", e))?;
        collect_checked(rows, "get_transfer_queue")
    }

    fn get_transfer_task(&self, task_id: &str) -> Result<Option<TransferTask>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!("SELECT {TRANSFER_COLUMNS} FROM transfer_queue WHERE task_id = ?1");
        conn.query_row(&sql, params![task_id], row_to_transfer_task)
            .optional()
            .map_err(|e| db_err("get_transfer_task", e))?
            .transpose()
    }

    fn get_pending_transfers(&self) -> Result<Vec<TransferTask>, CoreError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT {TRANSFER_COLUMNS} FROM transfer_queue WHERE status IN ('Queued', 'Running', 'Paused') ORDER BY created_at_epoch_ms ASC, task_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("prepare get_pending_transfers", e))?;
        let rows = stmt
            .query_map([], row_to_transfer_task)
            .map_err(|e| db_err("query get_pending_transfers", e))?;
        collect_checked(rows, "get_pending_transfers")
    }

    fn upsert_transfer_task(&self, task: &TransferTask) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO transfer_queue (
                 task_id, direction, file_id, local_uri, target_folder_id, status,
                 bytes_transferred, total_bytes, retry_count, s3_multipart_upload_id,
                 part_checkpoints_json, last_error, created_at_epoch_ms, display_name, mime_type
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6,
                 ?7, ?8, ?9, ?10,
                 ?11, ?12, ?13, ?14, ?15
             )
             ON CONFLICT(task_id) DO UPDATE SET
                 direction = excluded.direction,
                 file_id = excluded.file_id,
                 local_uri = excluded.local_uri,
                 target_folder_id = excluded.target_folder_id,
                 status = excluded.status,
                 bytes_transferred = excluded.bytes_transferred,
                 total_bytes = excluded.total_bytes,
                 retry_count = excluded.retry_count,
                 s3_multipart_upload_id = excluded.s3_multipart_upload_id,
                 part_checkpoints_json = excluded.part_checkpoints_json,
                 last_error = excluded.last_error,
                 created_at_epoch_ms = excluded.created_at_epoch_ms,
                 display_name = excluded.display_name,
                 mime_type = excluded.mime_type",
            params![
                task.task_id,
                task.direction.as_str(),
                task.file_id,
                task.local_uri,
                task.target_folder_id,
                task.status.as_str(),
                task.bytes_transferred,
                task.total_bytes,
                task.retry_count,
                task.s3_multipart_upload_id,
                task.part_checkpoints_json,
                task.last_error,
                task.created_at_epoch_ms,
                task.display_name,
                task.mime_type,
            ],
        )
        .map_err(|e| db_err("upsert_transfer_task", e))?;
        Ok(())
    }

    fn delete_transfer_task(&self, task_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM transfer_queue WHERE task_id = ?1",
            params![task_id],
        )
        .map_err(|e| db_err("delete_transfer_task", e))?;
        Ok(())
    }

    fn append_usage_event(&self, event: &UsageLedgerEvent) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let bytes_up = i64::try_from(event.bytes_up).unwrap_or(i64::MAX);
        let bytes_down = i64::try_from(event.bytes_down).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO usage_ledger (event_id, timestamp, op_type, op_class, bytes_up, bytes_down, source_tag)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(event_id) DO UPDATE SET
                 timestamp = excluded.timestamp,
                 op_type = excluded.op_type,
                 op_class = excluded.op_class,
                 bytes_up = excluded.bytes_up,
                 bytes_down = excluded.bytes_down,
                 source_tag = excluded.source_tag",
            params![
                event.event_id,
                event.timestamp_epoch_ms,
                event.op_type.as_str(),
                event.op_class.as_str(),
                bytes_up,
                bytes_down,
                event.source_tag,
            ],
        )
        .map_err(|e| db_err("append_usage_event", e))?;
        Ok(())
    }

    fn get_usage_summary(
        &self,
        timeframe: UsageTimeframe,
        now_epoch_ms: i64,
    ) -> Result<UsageSummary, CoreError> {
        let conn = self.lock_conn()?;
        let start_epoch_ms = timeframe.start_epoch_ms(now_epoch_ms);

        let (total_files, total_vault_plain_bytes, total_vault_encrypted_bytes): (i64, i64, i64) =
            conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(plain_size_bytes), 0), COALESCE(SUM(encrypted_size_bytes), 0)
                 FROM files WHERE is_deleted = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| db_err("get_usage_summary(files)", e))?;

        let (class_a_ops, class_b_ops, free_ops, bytes_uploaded, bytes_downloaded): (
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = conn
            .query_row(
                "SELECT
                     COALESCE(SUM(CASE WHEN op_class = ?1 THEN 1 ELSE 0 END), 0),
                     COALESCE(SUM(CASE WHEN op_class = ?2 THEN 1 ELSE 0 END), 0),
                     COALESCE(SUM(CASE WHEN op_class = ?3 THEN 1 ELSE 0 END), 0),
                     COALESCE(SUM(bytes_up), 0),
                     COALESCE(SUM(bytes_down), 0)
                 FROM usage_ledger
                 WHERE timestamp >= ?4",
                params![
                    OperationClass::ClassA.as_str(),
                    OperationClass::ClassB.as_str(),
                    OperationClass::Free.as_str(),
                    start_epoch_ms,
                ],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .map_err(|e| db_err("get_usage_summary(ledger)", e))?;

        Ok(UsageSummary {
            timeframe,
            total_vault_plain_bytes,
            total_vault_encrypted_bytes,
            total_files,
            class_a_ops,
            class_b_ops,
            free_ops,
            bytes_uploaded,
            bytes_downloaded,
        })
    }

    fn pending_journal_op_count(&self) -> Result<usize, CoreError> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM pending_journal_ops", [], |row| {
                row.get(0)
            })
            .map_err(|e| db_err("pending_journal_op_count", e))?;
        usize::try_from(count)
            .map_err(|_| CoreError::Database("negative pending journal op count".to_owned()))
    }

    fn enqueue_pending_journal_op(&self, op: &PendingJournalOutboxOp) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO pending_journal_ops (op_id, entity_type, entity_id, payload_json, created_at_epoch_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(op_id) DO UPDATE SET
                 entity_type = excluded.entity_type,
                 entity_id = excluded.entity_id,
                 payload_json = excluded.payload_json,
                 created_at_epoch_ms = excluded.created_at_epoch_ms",
            params![
                op.op_id,
                op.entity_type,
                op.entity_id,
                op.payload_json,
                op.created_at_epoch_ms,
            ],
        )
        .map_err(|e| db_err("enqueue_pending_journal_op", e))?;
        Ok(())
    }

    fn get_pending_journal_ops(&self) -> Result<Vec<PendingJournalOutboxOp>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT op_id, entity_type, entity_id, payload_json, created_at_epoch_ms
                 FROM pending_journal_ops
                 ORDER BY created_at_epoch_ms ASC, op_id ASC",
            )
            .map_err(|e| db_err("prepare get_pending_journal_ops", e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PendingJournalOutboxOp {
                    op_id: row.get(0)?,
                    entity_type: row.get(1)?,
                    entity_id: row.get(2)?,
                    payload_json: row.get(3)?,
                    created_at_epoch_ms: row.get(4)?,
                })
            })
            .map_err(|e| db_err("query get_pending_journal_ops", e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| db_err("read get_pending_journal_ops", e))
    }

    fn remove_pending_journal_ops(&self, op_ids: &[String]) -> Result<(), CoreError> {
        if op_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| db_err("begin remove_pending_journal_ops", e))?;
        {
            let mut stmt = tx
                .prepare("DELETE FROM pending_journal_ops WHERE op_id = ?1")
                .map_err(|e| db_err("prepare remove_pending_journal_ops", e))?;
            for op_id in op_ids {
                stmt.execute(params![op_id])
                    .map_err(|e| db_err("delete pending_journal_op", e))?;
            }
        }
        tx.commit()
            .map_err(|e| db_err("commit remove_pending_journal_ops", e))?;
        Ok(())
    }

    fn get_watermark(&self, device_id: &str) -> Result<Option<DeviceSyncWatermark>, CoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT device_id, last_applied_seq, last_snapshot_id, last_synced_at_epoch_ms
             FROM sync_watermarks WHERE device_id = ?1",
            params![device_id],
            |row| {
                Ok(DeviceSyncWatermark {
                    device_id: row.get(0)?,
                    last_applied_seq: row.get(1)?,
                    last_snapshot_id: row.get(2)?,
                    last_synced_at_epoch_ms: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|e| db_err("get_watermark", e))
    }

    fn get_all_watermarks(&self) -> Result<Vec<DeviceSyncWatermark>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT device_id, last_applied_seq, last_snapshot_id, last_synced_at_epoch_ms
                 FROM sync_watermarks ORDER BY device_id ASC",
            )
            .map_err(|e| db_err("prepare get_all_watermarks", e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(DeviceSyncWatermark {
                    device_id: row.get(0)?,
                    last_applied_seq: row.get(1)?,
                    last_snapshot_id: row.get(2)?,
                    last_synced_at_epoch_ms: row.get(3)?,
                })
            })
            .map_err(|e| db_err("query get_all_watermarks", e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| db_err("read get_all_watermarks", e))
    }

    fn upsert_watermark(&self, watermark: &DeviceSyncWatermark) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO sync_watermarks (device_id, last_applied_seq, last_snapshot_id, last_synced_at_epoch_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device_id) DO UPDATE SET
                 last_applied_seq = excluded.last_applied_seq,
                 last_snapshot_id = excluded.last_snapshot_id,
                 last_synced_at_epoch_ms = excluded.last_synced_at_epoch_ms",
            params![
                watermark.device_id,
                watermark.last_applied_seq,
                watermark.last_snapshot_id,
                watermark.last_synced_at_epoch_ms,
            ],
        )
        .map_err(|e| db_err("upsert_watermark", e))?;
        Ok(())
    }

    fn get_device_profiles(&self) -> Result<Vec<DeviceProfile>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT device_id, friendly_name, app_version, last_sync_epoch_ms,
                        total_class_a_ops, total_class_b_ops, total_bytes_up,
                        total_bytes_down, platform, first_connected_at_epoch_ms
                 FROM devices ORDER BY last_sync_epoch_ms DESC, device_id ASC",
            )
            .map_err(|e| db_err("prepare get_device_profiles", e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(DeviceProfile {
                    device_id: row.get(0)?,
                    friendly_name: row.get(1)?,
                    app_version: row.get(2)?,
                    last_sync_epoch_ms: row.get(3)?,
                    total_class_a_ops: row.get(4)?,
                    total_class_b_ops: row.get(5)?,
                    total_bytes_up: row.get(6)?,
                    total_bytes_down: row.get(7)?,
                    platform: row.get(8)?,
                    first_connected_at_epoch_ms: row.get(9)?,
                })
            })
            .map_err(|e| db_err("query get_device_profiles", e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| db_err("read get_device_profiles", e))
    }

    fn get_device_profile(&self, device_id: &str) -> Result<Option<DeviceProfile>, CoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT device_id, friendly_name, app_version, last_sync_epoch_ms,
                    total_class_a_ops, total_class_b_ops, total_bytes_up,
                    total_bytes_down, platform, first_connected_at_epoch_ms
             FROM devices WHERE device_id = ?1",
            params![device_id],
            |row| {
                Ok(DeviceProfile {
                    device_id: row.get(0)?,
                    friendly_name: row.get(1)?,
                    app_version: row.get(2)?,
                    last_sync_epoch_ms: row.get(3)?,
                    total_class_a_ops: row.get(4)?,
                    total_class_b_ops: row.get(5)?,
                    total_bytes_up: row.get(6)?,
                    total_bytes_down: row.get(7)?,
                    platform: row.get(8)?,
                    first_connected_at_epoch_ms: row.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| db_err("get_device_profile", e))
    }

    fn upsert_device_profile(&self, profile: &DeviceProfile) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO devices (
                 device_id, friendly_name, app_version, last_sync_epoch_ms,
                 total_class_a_ops, total_class_b_ops, total_bytes_up,
                 total_bytes_down, platform, first_connected_at_epoch_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(device_id) DO UPDATE SET
                 friendly_name = excluded.friendly_name,
                 app_version = excluded.app_version,
                 last_sync_epoch_ms = excluded.last_sync_epoch_ms,
                 total_class_a_ops = excluded.total_class_a_ops,
                 total_class_b_ops = excluded.total_class_b_ops,
                 total_bytes_up = excluded.total_bytes_up,
                 total_bytes_down = excluded.total_bytes_down,
                 platform = excluded.platform,
                 first_connected_at_epoch_ms = excluded.first_connected_at_epoch_ms",
            params![
                profile.device_id,
                profile.friendly_name,
                profile.app_version,
                profile.last_sync_epoch_ms,
                profile.total_class_a_ops,
                profile.total_class_b_ops,
                profile.total_bytes_up,
                profile.total_bytes_down,
                profile.platform,
                profile.first_connected_at_epoch_ms,
            ],
        )
        .map_err(|e| db_err("upsert_device_profile", e))?;
        Ok(())
    }

    fn delete_device_profile(&self, device_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM devices WHERE device_id = ?1",
            params![device_id],
        )
        .map_err(|e| db_err("delete_device_profile", e))?;
        Ok(())
    }

    fn clear_index_for_rebuild(&self) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| db_err("begin clear_index_for_rebuild", e))?;
        tx.execute("DELETE FROM folders", [])
            .map_err(|e| db_err("clear folders", e))?;
        tx.execute("DELETE FROM files", [])
            .map_err(|e| db_err("clear files", e))?;
        tx.execute("DELETE FROM sync_watermarks", [])
            .map_err(|e| db_err("clear sync_watermarks", e))?;
        tx.commit()
            .map_err(|e| db_err("commit clear_index_for_rebuild", e))?;
        Ok(())
    }
}
