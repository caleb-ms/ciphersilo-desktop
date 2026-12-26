use ciphersilo_core::constants::{CIPHER_SUITE_ID, VAULT_FORMAT_VERSION};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: &'static str,
    pub cipher_suite: &'static str,
    pub format_version: u32,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        cipher_suite: CIPHER_SUITE_ID,
        format_version: VAULT_FORMAT_VERSION,
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![app_info])
        .run(tauri::generate_context!())
        .expect("error while running CipherSilo desktop application");
}
