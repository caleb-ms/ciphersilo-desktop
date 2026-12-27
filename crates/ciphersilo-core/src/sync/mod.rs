//! Multi-device sync module (Milestone D3).
//!
//! Implements append-only per-device journals, LWW merge with permanent tombstones,
//! snapshot compaction, device profiles (`platform = "Linux"`), read-only local BLAKE3
//! reconciliation, and `notify`-based folder watching.

pub mod journal;
pub mod lww;
pub mod reconcile;
pub mod watcher;

pub use journal::{JournalSyncEngine, PullSummary, SyncCycleResult, DEFAULT_COMPACTION_THRESHOLD};
pub use lww::LwwMergePolicy;
pub use reconcile::LocalReconciliationEngine;
pub use watcher::{is_relevant_fs_event, FolderWatcher};
