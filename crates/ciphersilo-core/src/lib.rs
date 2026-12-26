//! Pure Rust core library for CipherSilo Desktop.
//!
//! This crate has zero Tauri or UI dependencies so both the desktop shell
//! and the headless CLI share identical vault logic.

pub mod constants;
pub mod crypto;
pub mod db;
pub mod error;
pub mod keyring;
pub mod models;
pub mod storage;
pub mod sync;
pub mod vault;
