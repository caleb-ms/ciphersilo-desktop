//! Multi-device sync module (Milestone D3).
//!
//! Will implement append-only per-device journals, LWW merge with permanent tombstones,
//! snapshot compaction, device profiles (`platform = "Linux"`), and folder watching.
