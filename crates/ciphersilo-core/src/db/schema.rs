//! Idempotent SQLite schema matching Android `Entities.kt`.

use rusqlite::Connection;

use crate::error::CoreError;

const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS folders (
    folder_id TEXT PRIMARY KEY NOT NULL,
    parent_id TEXT,
    name TEXT NOT NULL,
    is_main_root INTEGER NOT NULL DEFAULT 0,
    created_at_epoch_ms INTEGER NOT NULL,
    updated_at_epoch_ms INTEGER NOT NULL,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    modified_by_device_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_folders_parent_id ON folders (parent_id);

CREATE TABLE IF NOT EXISTS files (
    file_id TEXT PRIMARY KEY NOT NULL,
    folder_id TEXT NOT NULL,
    blob_id TEXT NOT NULL,
    encrypted_dek_base64 TEXT NOT NULL,
    display_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    plain_size_bytes INTEGER NOT NULL,
    encrypted_size_bytes INTEGER NOT NULL,
    chunk_size_bytes INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    original_created_at_epoch_ms INTEGER NOT NULL,
    updated_at_epoch_ms INTEGER NOT NULL,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    modified_by_device_id TEXT NOT NULL,
    local_uri TEXT,
    local_presence_state TEXT NOT NULL,
    local_last_checked_at_epoch_ms INTEGER,
    has_thumbnail INTEGER NOT NULL DEFAULT 0,
    thumb_encrypted_size_bytes INTEGER
);
CREATE INDEX IF NOT EXISTS idx_files_folder_id ON files (folder_id);
CREATE INDEX IF NOT EXISTS idx_files_blob_id ON files (blob_id);
CREATE INDEX IF NOT EXISTS idx_files_content_hash ON files (content_hash);

CREATE TABLE IF NOT EXISTS backup_rules (
    rule_id TEXT PRIMARY KEY NOT NULL,
    source_type TEXT NOT NULL,
    source_identifier TEXT NOT NULL,
    source_label TEXT NOT NULL,
    target_folder_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    include_videos INTEGER NOT NULL DEFAULT 1,
    created_at_epoch_ms INTEGER NOT NULL,
    last_scan_cursor TEXT
);

CREATE TABLE IF NOT EXISTS transfer_queue (
    task_id TEXT PRIMARY KEY NOT NULL,
    direction TEXT NOT NULL,
    file_id TEXT,
    local_uri TEXT NOT NULL,
    target_folder_id TEXT NOT NULL,
    status TEXT NOT NULL,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    s3_multipart_upload_id TEXT,
    part_checkpoints_json TEXT,
    last_error TEXT,
    created_at_epoch_ms INTEGER NOT NULL,
    display_name TEXT NOT NULL,
    mime_type TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transfer_queue_status ON transfer_queue (status);

CREATE TABLE IF NOT EXISTS usage_ledger (
    event_id TEXT PRIMARY KEY NOT NULL,
    timestamp INTEGER NOT NULL,
    op_type TEXT NOT NULL,
    op_class TEXT NOT NULL,
    bytes_up INTEGER NOT NULL DEFAULT 0,
    bytes_down INTEGER NOT NULL DEFAULT 0,
    source_tag TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_timestamp ON usage_ledger (timestamp);

CREATE TABLE IF NOT EXISTS pending_journal_ops (
    op_id TEXT PRIMARY KEY NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_epoch_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_watermarks (
    device_id TEXT PRIMARY KEY NOT NULL,
    last_applied_seq INTEGER NOT NULL DEFAULT 0,
    last_snapshot_id TEXT,
    last_synced_at_epoch_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY NOT NULL,
    friendly_name TEXT NOT NULL,
    app_version TEXT NOT NULL,
    last_sync_epoch_ms INTEGER NOT NULL,
    total_class_a_ops INTEGER NOT NULL DEFAULT 0,
    total_class_b_ops INTEGER NOT NULL DEFAULT 0,
    total_bytes_up INTEGER NOT NULL DEFAULT 0,
    total_bytes_down INTEGER NOT NULL DEFAULT 0,
    platform TEXT NOT NULL,
    first_connected_at_epoch_ms INTEGER NOT NULL DEFAULT 0
);
"#;

/// Applies the idempotent CipherSilo SQLite schema to `conn`.
pub fn initialize_schema(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(SCHEMA_SQL)
        .map_err(|err| CoreError::Database(format!("failed to initialize schema: {err}")))
}
