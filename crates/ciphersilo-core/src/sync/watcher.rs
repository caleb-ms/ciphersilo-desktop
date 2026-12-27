//! Cross-platform filesystem watcher backed by `notify::RecommendedWatcher`.

use std::path::{Path, PathBuf};

use notify::event::ModifyKind;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

use crate::error::CoreError;

const IGNORED_SUFFIXES: &[&str] = &[
    ".tmp",
    "-wal",
    "-shm",
    "-journal",
    ".part",
    ".crdownload",
    ".swp",
    ".swx",
    "~",
];

fn is_temp_or_internal_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.starts_with(".ciphersilo-") || IGNORED_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

fn is_excluded_or_temp(path: &Path, excluded_roots: &[PathBuf]) -> bool {
    excluded_roots.iter().any(|root| path.starts_with(root)) || is_temp_or_internal_filename(path)
}

/// Returns `true` only for real content/name/create/remove filesystem events targeting at least
/// one path outside `excluded_roots` that is not a temporary, SQLite WAL, or internal file.
pub fn is_relevant_fs_event(event: &Event, excluded_roots: &[PathBuf]) -> bool {
    let relevant_kind = matches!(
        event.kind,
        EventKind::Create(_)
            | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Name(_))
            | EventKind::Remove(_)
    );
    if !relevant_kind {
        return false;
    }

    event
        .paths
        .iter()
        .any(|path| !is_excluded_or_temp(path, excluded_roots))
}

/// Watches local directories recursively and forwards changed paths over a Tokio channel.
pub struct FolderWatcher {
    watcher: RecommendedWatcher,
}

impl FolderWatcher {
    /// Starts watching all provided directories recursively with no excluded roots.
    pub fn watch(dirs: &[PathBuf]) -> Result<(Self, UnboundedReceiver<PathBuf>), CoreError> {
        Self::watch_filtered(dirs, Vec::new())
    }

    /// Starts watching all provided directories recursively, forwarding only relevant
    /// filesystem mutations outside `excluded_roots` and skipping temp/WAL/internal files.
    pub fn watch_filtered(
        dirs: &[PathBuf],
        excluded_roots: Vec<PathBuf>,
    ) -> Result<(Self, UnboundedReceiver<PathBuf>), CoreError> {
        let (tx, rx) = unbounded_channel();
        let watcher = RecommendedWatcher::new(
            move |result: notify::Result<Event>| {
                if let Ok(event) = result {
                    if is_relevant_fs_event(&event, &excluded_roots) {
                        for path in event.paths {
                            if !is_excluded_or_temp(&path, &excluded_roots) {
                                let _ = tx.send(path);
                            }
                        }
                    }
                }
            },
            Config::default(),
        )
        .map_err(|err| CoreError::Watcher(format!("failed to initialize watcher: {err}")))?;

        let mut folder_watcher = Self { watcher };
        for dir in dirs {
            folder_watcher.watch_dir(dir)?;
        }
        Ok((folder_watcher, rx))
    }

    /// Adds a directory to the active watch set.
    pub fn watch_dir(&mut self, dir: &Path) -> Result<(), CoreError> {
        self.watcher
            .watch(dir, RecursiveMode::Recursive)
            .map_err(|err| {
                CoreError::Watcher(format!("failed to watch '{}': {err}", dir.display()))
            })
    }

    /// Removes a directory from the active watch set.
    pub fn unwatch_dir(&mut self, dir: &Path) -> Result<(), CoreError> {
        self.watcher.unwatch(dir).map_err(|err| {
            CoreError::Watcher(format!("failed to unwatch '{}': {err}", dir.display()))
        })
    }
}
