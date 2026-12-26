//! Local SQLite index module (Milestone D3).
//!
//! Stores folders, files, backup rules, transfer queue, usage ledger, journal outbox,
//! sync watermarks, and device profiles using bundled `rusqlite`.

pub mod paths;
pub mod schema;
pub mod store;

pub use paths::AppPaths;
pub use schema::initialize_schema;
pub use store::{SqliteVaultStore, VaultLocalStore};
