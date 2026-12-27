//! Bounded encrypted local disk cache for `CST1` cloud thumbnails.
//!
//! Only ciphertext (`CST1` bytes) is ever persisted on disk; plaintext WebP bytes are
//! always decrypted in memory. On Unix platforms, the cache directory is restricted to
//! `0o700` and cache files to `0o600`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use uuid::Uuid;

use crate::constants::is_valid_blob_id;
use crate::error::CoreError;

/// Default maximum disk footprint for cached encrypted thumbnails (50 MiB).
pub const DEFAULT_THUMB_CACHE_MAX_BYTES: u64 = 50 * 1024 * 1024;

/// Aggregate occupancy stats for the encrypted thumbnail disk cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThumbCacheStats {
    pub file_count: usize,
    pub total_bytes: u64,
    pub max_bytes: u64,
}

/// Summary returned after clearing the encrypted thumbnail disk cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThumbCacheClearStats {
    pub removed_files: usize,
    pub freed_bytes: u64,
}

/// Bounded LRU-by-mtime disk cache storing encrypted `CST1` thumbnails at `<dir>/<blobId>.enc`.
pub struct ThumbnailDiskCache {
    dir: PathBuf,
    max_bytes: u64,
    lock: Mutex<()>,
}

impl ThumbnailDiskCache {
    /// Creates a handle for an encrypted thumbnail cache stored in `dir`, bounded to `max_bytes`.
    pub fn new(dir: PathBuf, max_bytes: u64) -> Self {
        Self {
            dir,
            max_bytes,
            lock: Mutex::new(()),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Reads encrypted `CST1` bytes for `blob_id`, refreshing mtime on hit (best-effort).
    ///
    /// Returns `None` for invalid blob IDs, missing files, or read errors.
    pub fn get(&self, blob_id: &str) -> Option<Vec<u8>> {
        let path = self.entry_path(blob_id)?;
        let _guard = self.lock.lock().ok()?;
        let bytes = fs::read(&path).ok()?;
        if let Ok(file) = OpenOptions::new().write(true).open(&path) {
            let _ = file.set_modified(SystemTime::now());
        }
        Some(bytes)
    }

    /// Atomically persists encrypted `CST1` bytes for `blob_id` and enforces LRU eviction.
    ///
    /// Returns [`CoreError::InvalidBlobId`] if `blob_id` fails strict 32-hex validation.
    pub fn put(&self, blob_id: &str, encrypted_bytes: &[u8]) -> Result<(), CoreError> {
        let final_path = self.entry_path(blob_id).ok_or(CoreError::InvalidBlobId)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| CoreError::Internal("thumbnail cache lock poisoned".to_owned()))?;

        self.ensure_dir_locked()?;

        let entry_len = encrypted_bytes.len() as u64;
        if self.max_bytes == 0 || entry_len > self.max_bytes {
            return Ok(());
        }

        let tmp_path = self.dir.join(format!(".tmp-{}", Uuid::new_v4()));
        let guard = TempFileGuard::new(tmp_path.clone());

        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path).map_err(|err| {
                CoreError::Io(format!(
                    "failed to create temp thumbnail cache entry '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            file.write_all(encrypted_bytes).map_err(|err| {
                CoreError::Io(format!(
                    "failed to write temp thumbnail cache entry '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            file.flush().map_err(|err| {
                CoreError::Io(format!(
                    "failed to flush temp thumbnail cache entry '{}': {err}",
                    tmp_path.display()
                ))
            })?;
        }

        fs::rename(&tmp_path, &final_path).map_err(|err| {
            CoreError::Io(format!(
                "failed to commit thumbnail cache entry '{}': {err}",
                final_path.display()
            ))
        })?;
        guard.disarm();

        self.evict_if_needed_locked();
        Ok(())
    }

    /// Best-effort removal of the cached thumbnail for `blob_id`.
    pub fn remove(&self, blob_id: &str) {
        let Some(path) = self.entry_path(blob_id) else {
            return;
        };
        if let Ok(_guard) = self.lock.lock() {
            let _ = fs::remove_file(path);
        }
    }

    /// Returns the number of cached `.enc` thumbnails, total size in bytes, and configured cap.
    pub fn stats(&self) -> ThumbCacheStats {
        let mut stats = ThumbCacheStats {
            file_count: 0,
            total_bytes: 0,
            max_bytes: self.max_bytes,
        };
        let Ok(_guard) = self.lock.lock() else {
            return stats;
        };
        let Ok(read_dir) = fs::read_dir(&self.dir) else {
            return stats;
        };
        for entry in read_dir.flatten() {
            let path = entry.path();
            if !is_enc_cache_file(&path) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    stats.file_count += 1;
                    stats.total_bytes = stats.total_bytes.saturating_add(meta.len());
                }
            }
        }
        stats
    }

    /// Removes all cached thumbnail entries (and any stale temp files) from the cache directory.
    pub fn clear(&self) -> Result<ThumbCacheClearStats, CoreError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| CoreError::Internal("thumbnail cache lock poisoned".to_owned()))?;
        if !self.dir.exists() {
            return Ok(ThumbCacheClearStats::default());
        }

        let mut cleared = ThumbCacheClearStats::default();
        let read_dir = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(cleared),
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to read thumbnail cache directory '{}': {err}",
                    self.dir.display()
                )));
            }
        };

        for entry in read_dir {
            let entry = match entry {
                Ok(e) => e,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(CoreError::Io(format!(
                        "failed to iterate thumbnail cache directory '{}': {err}",
                        self.dir.display()
                    )));
                }
            };
            let path = entry.path();
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => continue,
            };
            if !meta.is_file() {
                continue;
            }
            if is_enc_cache_file(&path) {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        cleared.removed_files += 1;
                        cleared.freed_bytes = cleared.freed_bytes.saturating_add(meta.len());
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(CoreError::Io(format!(
                            "failed to remove thumbnail cache entry '{}': {err}",
                            path.display()
                        )));
                    }
                }
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".tmp-"))
            {
                let _ = fs::remove_file(&path);
            }
        }

        Ok(cleared)
    }

    fn entry_path(&self, blob_id: &str) -> Option<PathBuf> {
        if !is_valid_blob_id(blob_id) {
            return None;
        }
        Some(self.dir.join(format!("{blob_id}.enc")))
    }

    fn ensure_dir_locked(&self) -> Result<(), CoreError> {
        fs::create_dir_all(&self.dir).map_err(|err| {
            CoreError::Io(format!(
                "failed to create thumbnail cache directory '{}': {err}",
                self.dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn evict_if_needed_locked(&self) {
        let Ok(read_dir) = fs::read_dir(&self.dir) else {
            return;
        };

        let mut entries: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        let mut total_bytes = 0u64;

        for entry in read_dir.flatten() {
            let path = entry.path();
            if !is_enc_cache_file(&path) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if !meta.is_file() {
                    continue;
                }
                let size = meta.len();
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                total_bytes = total_bytes.saturating_add(size);
                entries.push((mtime, size, path));
            }
        }

        if total_bytes <= self.max_bytes {
            return;
        }

        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        for (_, size, path) in entries {
            if total_bytes <= self.max_bytes {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
    }
}

fn is_enc_cache_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| !n.starts_with('.') && n.ends_with(".enc"))
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}
