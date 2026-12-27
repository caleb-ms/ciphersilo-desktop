//! XDG / OS-standard application directory paths for CipherSilo Desktop.

use std::path::PathBuf;

use directories::ProjectDirs;

use crate::error::CoreError;

/// Resolved platform-standard directories for CipherSilo Desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
}

impl AppPaths {
    /// Resolves OS-standard paths using `directories::ProjectDirs::from("com", "calebms", "ciphersilo")`.
    ///
    /// On Linux this maps to:
    /// - `data_dir`: `$XDG_DATA_HOME/ciphersilo` (default `~/.local/share/ciphersilo`)
    /// - `config_dir`: `$XDG_CONFIG_HOME/ciphersilo` (default `~/.config/ciphersilo`)
    /// - `cache_dir`: `$XDG_CACHE_HOME/ciphersilo` (default `~/.cache/ciphersilo`)
    pub fn discover() -> Result<Self, CoreError> {
        let project_dirs = ProjectDirs::from("com", "calebms", "ciphersilo").ok_or_else(|| {
            CoreError::Io("unable to resolve platform application directories".to_owned())
        })?;
        Ok(Self {
            data_dir: project_dirs.data_dir().to_path_buf(),
            config_dir: project_dirs.config_dir().to_path_buf(),
            cache_dir: project_dirs.cache_dir().to_path_buf(),
        })
    }

    /// Path to the local SQLite index (`vault.db` inside `data_dir`).
    pub fn vault_db_path(&self) -> PathBuf {
        self.data_dir.join("vault.db")
    }

    /// Path to the ephemeral media preview cache (`media_preview` inside `cache_dir`).
    pub fn media_preview_cache_dir(&self) -> PathBuf {
        self.cache_dir.join("media_preview")
    }

    /// Path to the bounded encrypted cloud thumbnail disk cache (`thumb_cache` inside `cache_dir`).
    pub fn thumb_cache_dir(&self) -> PathBuf {
        self.cache_dir.join("thumb_cache")
    }
}
