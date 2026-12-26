//! Cross-platform filesystem watcher backed by `notify::RecommendedWatcher`.

use std::path::{Path, PathBuf};

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

use crate::error::CoreError;

/// Watches local directories recursively and forwards changed paths over a Tokio channel.
pub struct FolderWatcher {
    watcher: RecommendedWatcher,
}

impl FolderWatcher {
    /// Starts watching all provided directories recursively.
    pub fn watch(dirs: &[PathBuf]) -> Result<(Self, UnboundedReceiver<PathBuf>), CoreError> {
        let (tx, rx) = unbounded_channel();
        let watcher = RecommendedWatcher::new(
            move |result: notify::Result<Event>| {
                if let Ok(event) = result {
                    for path in event.paths {
                        let _ = tx.send(path);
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
