//! Privacy-safe desktop notifications for CipherSilo.
//!
//! Notification text must NEVER include plaintext filenames, folder names,
//! passphrases, encryption keys, bucket names, or storage credentials.

use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

/// Formats a privacy-safe notification summarizing a completed sync cycle.
///
/// Returns `None` when no remote updates were applied and no files were uploaded.
pub fn format_sync_completed_notification(
    remote_ops: usize,
    uploaded_files: usize,
) -> Option<(String, String)> {
    if remote_ops == 0 && uploaded_files == 0 {
        return None;
    }

    let remote_label = if remote_ops == 1 {
        "1 remote update".to_owned()
    } else {
        format!("{remote_ops} remote updates")
    };
    let upload_label = if uploaded_files == 1 {
        "1 file".to_owned()
    } else {
        format!("{uploaded_files} files")
    };

    let body = match (remote_ops > 0, uploaded_files > 0) {
        (true, true) => format!("Applied {remote_label} and uploaded {upload_label}."),
        (true, false) => format!("Applied {remote_label}."),
        (false, true) => format!("Uploaded {upload_label}."),
        (false, false) => unreachable!(),
    };

    Some(("CipherSilo Sync Complete".to_owned(), body))
}

/// Returns a generic, privacy-safe sync error notification with no internal details.
pub fn format_sync_error_notification() -> (String, String) {
    (
        "CipherSilo Sync Error".to_owned(),
        "Background sync encountered an error. Open CipherSilo to retry.".to_owned(),
    )
}

/// Returns a privacy-safe notification indicating the vault has been locked.
pub fn format_locked_notification() -> (String, String) {
    (
        "CipherSilo Vault Locked".to_owned(),
        "Your vault has been locked and encryption keys cleared from memory.".to_owned(),
    )
}

/// Dispatches a best-effort native desktop notification when `enabled` is true.
pub fn send_notification_if_enabled(app: &AppHandle, enabled: bool, title: &str, body: &str) {
    if !enabled {
        return;
    }
    let _ = app.notification().builder().title(title).body(body).show();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_completed_returns_none_when_no_changes() {
        assert_eq!(format_sync_completed_notification(0, 0), None);
    }

    #[test]
    fn sync_completed_formats_counts_without_leaking_secrets() {
        let (title, body) = format_sync_completed_notification(1, 1).unwrap();
        assert_eq!(title, "CipherSilo Sync Complete");
        assert_eq!(body, "Applied 1 remote update and uploaded 1 file.");

        let (_, body_multi) = format_sync_completed_notification(3, 5).unwrap();
        assert_eq!(body_multi, "Applied 3 remote updates and uploaded 5 files.");

        let (_, body_remote) = format_sync_completed_notification(2, 0).unwrap();
        assert_eq!(body_remote, "Applied 2 remote updates.");

        let (_, body_upload) = format_sync_completed_notification(0, 4).unwrap();
        assert_eq!(body_upload, "Uploaded 4 files.");

        for text in [&title, &body, &body_multi, &body_remote, &body_upload] {
            let lower = text.to_lowercase();
            assert!(!lower.contains("passphrase"));
            assert!(!lower.contains("bucket"));
            assert!(!lower.contains("secret"));
            assert!(!lower.contains(".jpg"));
            assert!(!lower.contains(".txt"));
            assert!(!lower.contains('/'));
        }
    }

    #[test]
    fn sync_error_and_locked_messages_are_generic_and_safe() {
        let (err_title, err_body) = format_sync_error_notification();
        assert_eq!(err_title, "CipherSilo Sync Error");
        assert!(!err_body.to_lowercase().contains("credential"));
        assert!(!err_body.to_lowercase().contains("bucket"));
        assert!(!err_body.contains('/'));

        let (lock_title, lock_body) = format_locked_notification();
        assert_eq!(lock_title, "CipherSilo Vault Locked");
        assert!(!lock_body.to_lowercase().contains("passphrase"));
        assert!(!lock_body.to_lowercase().contains("bucket"));
        assert!(!lock_body.contains('/'));
    }
}
