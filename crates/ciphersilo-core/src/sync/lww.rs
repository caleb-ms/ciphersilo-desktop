//! Deterministic Last-Write-Wins (LWW) merge policy with permanent delete tombstones,
//! matching Android `LwwMergePolicy.kt` verbatim.

use crate::models::{StoredFileRecord, VaultFolder};

/// Commutative, associative, and idempotent LWW merge policy.
///
/// Rules:
/// - The `Main` root folder (`is_main_root == true`) can never be tombstoned.
/// - Tombstones (`is_deleted == true`) never resurrect.
/// - Tie-breaker is `(updated_at_epoch_ms, modified_by_device_id)` lexicographically.
/// - File merges always preserve the existing record's device-local presence fields.
pub struct LwwMergePolicy;

impl LwwMergePolicy {
    pub fn merge_folder(existing: Option<&VaultFolder>, incoming: VaultFolder) -> VaultFolder {
        let Some(existing) = existing else {
            return sanitize_main_root(incoming);
        };

        let is_main_root = existing.is_main_root || incoming.is_main_root;
        if is_main_root {
            let winner = if is_incoming_newer_or_equal(
                incoming.updated_at_epoch_ms,
                &incoming.modified_by_device_id,
                existing.updated_at_epoch_ms,
                &existing.modified_by_device_id,
            ) {
                incoming
            } else {
                existing.clone()
            };
            return VaultFolder {
                is_main_root: true,
                is_deleted: false,
                ..winner
            };
        }

        // Permanent delete tombstones never resurrect.
        if existing.is_deleted && !incoming.is_deleted {
            return existing.clone();
        }
        if !existing.is_deleted && incoming.is_deleted {
            return incoming;
        }

        if is_incoming_newer_or_equal(
            incoming.updated_at_epoch_ms,
            &incoming.modified_by_device_id,
            existing.updated_at_epoch_ms,
            &existing.modified_by_device_id,
        ) {
            incoming
        } else {
            existing.clone()
        }
    }

    pub fn merge_file(
        existing: Option<&StoredFileRecord>,
        incoming: StoredFileRecord,
    ) -> StoredFileRecord {
        let Some(existing) = existing else {
            return incoming;
        };

        let preserved_local_uri = existing.file.local_uri.clone();
        let preserved_presence = existing.file.local_presence_state;
        let preserved_last_checked = existing.file.local_last_checked_at_epoch_ms;

        let mut winner = if existing.file.is_deleted && !incoming.file.is_deleted {
            existing.clone()
        } else if (!existing.file.is_deleted && incoming.file.is_deleted)
            || is_incoming_newer_or_equal(
                incoming.file.updated_at_epoch_ms,
                &incoming.modified_by_device_id,
                existing.file.updated_at_epoch_ms,
                &existing.modified_by_device_id,
            )
        {
            incoming
        } else {
            existing.clone()
        };

        winner.file.local_uri = preserved_local_uri;
        winner.file.local_presence_state = preserved_presence;
        winner.file.local_last_checked_at_epoch_ms = preserved_last_checked;
        winner
    }
}

fn sanitize_main_root(mut folder: VaultFolder) -> VaultFolder {
    if folder.is_main_root {
        folder.is_deleted = false;
    }
    folder
}

fn is_incoming_newer_or_equal(
    incoming_ts: i64,
    incoming_device_id: &str,
    existing_ts: i64,
    existing_device_id: &str,
) -> bool {
    (incoming_ts, incoming_device_id) >= (existing_ts, existing_device_id)
}
