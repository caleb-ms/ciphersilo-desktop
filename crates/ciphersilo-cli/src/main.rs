//! Headless CLI client for CipherSilo Desktop parity testing and server/NAS workflows.
//!
//! Never prints, echoes, or logs passphrases, BIP39 recovery words (except once during `init`),
//! master keys, DEKs, or S3 credentials.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ciphersilo_core::constants::{CIPHER_SUITE_ID, VAULT_FORMAT_VERSION, VAULT_METADATA_KEY};
use ciphersilo_core::crypto::{unlock_with_passphrase, unlock_with_recovery_key, MasterKey};
use ciphersilo_core::db::{AppPaths, SqliteVaultStore, VaultLocalStore};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::keyring::{
    credentials_secret_key, load_master_key, load_storage_credentials, master_key_secret_key,
    store_storage_credentials, InMemorySecretStore, OsKeyringStore, SecretStore,
};
use ciphersilo_core::models::{
    AddressingStyle, DeviceProfile, ProviderPreset, StorageCredentials, UsageTimeframe, VaultFile,
    VaultFolder,
};
use ciphersilo_core::storage::{ProviderPresets, S3StorageProvider, StorageProvider};
use ciphersilo_core::vault::{DesktopConfig, VaultService, MAIN_ROOT_FOLDER_ID};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

const ENV_ACCESS_KEY_ID: &str = "CIPHERSILO_ACCESS_KEY_ID";
const ENV_SECRET_ACCESS_KEY: &str = "CIPHERSILO_SECRET_ACCESS_KEY";
const ENV_SESSION_TOKEN: &str = "CIPHERSILO_SESSION_TOKEN";
const ENV_PASSPHRASE: &str = "CIPHERSILO_PASSPHRASE";
const ENV_RECOVERY_KEY: &str = "CIPHERSILO_RECOVERY_KEY";

#[derive(Debug, Parser)]
#[command(
    name = "ciphersilo-cli",
    version,
    about = "Headless zero-knowledge CipherSilo client (v1 format parity with Android)"
)]
struct Cli {
    /// Override XDG data/config/cache directories into a single self-contained root.
    #[arg(long, global = true, value_name = "PATH")]
    data_dir: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Disable OS keyring; read secrets from env vars or hidden prompts only.
    #[arg(long, global = true)]
    no_keyring: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PresetArg {
    R2,
    S3,
    B2,
    Custom,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AddressingArg {
    Path,
    Virtual,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print CLI version, vault format version, and cipher suite ID.
    Info,

    /// Probe an S3-compatible bucket and persist non-secret config.json (+ credentials in keyring).
    Connect {
        #[arg(long, value_enum)]
        preset: PresetArg,

        #[arg(long)]
        bucket: String,

        #[arg(long)]
        endpoint: Option<String>,

        #[arg(long)]
        account_id: Option<String>,

        #[arg(long)]
        region: Option<String>,

        #[arg(long, value_enum)]
        addressing: Option<AddressingArg>,

        #[arg(long)]
        device_name: Option<String>,
    },

    /// Initialize a brand-new vault on an empty bucket and print the 24-word recovery key once.
    Init,

    /// Unlock an existing vault, sync remote index, and publish this device's profile.
    Unlock {
        /// Unlock using the 24-word BIP39 recovery mnemonic instead of passphrase.
        #[arg(long)]
        recovery: bool,

        /// Clear local SQLite index tables and rebuild strictly from the remote bucket.
        #[arg(long)]
        rebuild: bool,
    },

    /// Remove any cached Master Key from the OS keyring.
    Lock,

    /// Pull remote changes, flush pending journal, compact if needed, and refresh device profiles.
    Sync,

    /// List active folders or active files from the local index.
    Ls {
        /// List active folders instead of files.
        #[arg(long)]
        folders: bool,

        /// Filter files to a specific folder (by folder ID or case-insensitive name).
        #[arg(long, value_name = "ID_OR_NAME")]
        folder: Option<String>,
    },

    /// Create a new encrypted folder and flush the journal.
    Mkdir {
        /// Name of the new folder.
        name: String,

        /// Parent folder (by ID or name). Defaults to `main-root`.
        #[arg(long, value_name = "FOLDER_ID_OR_NAME")]
        parent: Option<String>,
    },

    /// Encrypt and upload a local file (single PUT <= 8 MiB, multipart above 8 MiB).
    Upload {
        /// Path to the local file to encrypt and upload.
        local_path: PathBuf,

        /// Target folder (by ID or name). Defaults to `main-root`.
        #[arg(long, value_name = "FOLDER_ID_OR_NAME")]
        folder: Option<String>,

        /// Explicit MIME type override.
        #[arg(long)]
        mime: Option<String>,
    },

    /// Download, decrypt, and verify (Poly1305 + exact size + BLAKE3-256) a vault file.
    Download {
        /// File ID or display name.
        file: String,

        /// Destination path for the restored plaintext file.
        dest_path: PathBuf,
    },

    /// Download a vault file to temp staging and assert bit-identical + BLAKE3 match against local file.
    Verify {
        /// File ID or display name.
        file: String,

        /// Local file to verify against.
        local_path: PathBuf,
    },

    /// Run read-only BLAKE3-256 reconciliation against one or more local directories.
    Reconcile {
        /// Directories to scan (read-only).
        #[arg(required = true)]
        scan_dirs: Vec<PathBuf>,
    },

    /// List connected device profiles.
    Devices,

    /// Show redacted bucket config, device ID, active counts, and Tier 1 usage summary.
    Status,
}

#[derive(Debug, Clone)]
struct CliPaths {
    app: AppPaths,
}

impl CliPaths {
    fn resolve(override_root: Option<&Path>) -> Result<Self, CoreError> {
        let app = match override_root {
            Some(root) => AppPaths {
                data_dir: root.join("data"),
                config_dir: root.join("config"),
                cache_dir: root.join("cache"),
            },
            None => AppPaths::discover()?,
        };
        Ok(Self { app })
    }

    fn config_path(&self) -> PathBuf {
        self.app.config_dir.join("config.json")
    }

    fn db_path(&self) -> PathBuf {
        self.app.vault_db_path()
    }

    fn staging_dir(&self) -> PathBuf {
        self.app.cache_dir.join("staging")
    }
}

#[derive(Debug, Serialize)]
struct InfoOutput {
    version: &'static str,
    vault_format_version: u32,
    cipher_suite: &'static str,
}

#[derive(Debug, Serialize)]
struct ConnectOutput {
    bucket_reachable: bool,
    existing_vault_detected: bool,
    vault_id: Option<String>,
    endpoint_url: String,
    bucket_name: String,
    region: String,
    device_id: String,
    friendly_name: String,
    config_path: String,
}

#[derive(Debug, Serialize)]
struct InitOutput {
    vault_id: String,
    device_id: String,
    main_root_folder_id: String,
    recovery_mnemonic: String,
}

#[derive(Debug, Serialize)]
struct UnlockOutput {
    vault_id: String,
    device_id: String,
    applied_snapshot_id: Option<String>,
    applied_journal_count: usize,
    applied_op_count: usize,
    uncompacted_journal_count: usize,
    rebuilt_index: bool,
}

#[derive(Debug, Serialize)]
struct LockOutput {
    locked: bool,
    vault_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct SyncOutput {
    applied_snapshot_id: Option<String>,
    applied_journal_count: usize,
    applied_op_count: usize,
    uncompacted_journal_count: usize,
    flushed_seq: Option<i64>,
    created_snapshot_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct VerifyOutput {
    file_id: String,
    display_name: String,
    local_path: String,
    verified: bool,
    plain_size_bytes: u64,
    blake3_hash_hex: String,
}

#[derive(Debug, Serialize)]
struct ReconcileOutput {
    matched_count: usize,
    downgraded_count: usize,
    remaining_cloud_only_count: usize,
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    preset: ProviderPreset,
    endpoint_url: String,
    bucket_name: String,
    region: String,
    addressing_style: AddressingStyle,
    device_id: String,
    friendly_name: String,
    vault_id: Option<String>,
    folder_count: usize,
    file_count: usize,
    usage_all_time: ciphersilo_core::models::UsageSummary,
}

struct StagingFileGuard {
    path: PathBuf,
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn secret_store(no_keyring: bool) -> Arc<dyn SecretStore> {
    if no_keyring {
        Arc::new(InMemorySecretStore::new())
    } else {
        Arc::new(OsKeyringStore::new())
    }
}

fn credentials_key(config: &DesktopConfig) -> String {
    credentials_secret_key(&format!("{}:{}", config.endpoint_url, config.bucket_name))
}

fn read_non_empty_env(name: &str) -> Option<Zeroizing<String>> {
    let val = std::env::var(name).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(Zeroizing::new(trimmed.to_owned()))
    }
}

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, CoreError> {
    let value = rpassword::prompt_password(prompt)
        .map_err(|err| CoreError::Io(format!("failed to read hidden input: {err}")))?;
    Ok(Zeroizing::new(value))
}

fn read_credentials_from_env_or_prompt() -> Result<StorageCredentials, CoreError> {
    let access_key_id = match read_non_empty_env(ENV_ACCESS_KEY_ID) {
        Some(v) => v,
        None => {
            let prompted = prompt_secret("Access Key ID: ")?;
            let trimmed = prompted.trim().to_owned();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidConfig(format!(
                    "missing access key ID (set {ENV_ACCESS_KEY_ID} or enter at prompt)"
                )));
            }
            Zeroizing::new(trimmed)
        }
    };
    let secret_access_key = match read_non_empty_env(ENV_SECRET_ACCESS_KEY) {
        Some(v) => v,
        None => {
            let prompted = prompt_secret("Secret Access Key: ")?;
            let trimmed = prompted.trim().to_owned();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidConfig(format!(
                    "missing secret access key (set {ENV_SECRET_ACCESS_KEY} or enter at prompt)"
                )));
            }
            Zeroizing::new(trimmed)
        }
    };
    let session_token = read_non_empty_env(ENV_SESSION_TOKEN).map(|s| s.to_string());

    Ok(StorageCredentials {
        access_key_id: access_key_id.to_string(),
        secret_access_key: secret_access_key.to_string(),
        session_token,
    })
}

fn load_credentials(
    config: &DesktopConfig,
    store: &dyn SecretStore,
    no_keyring: bool,
) -> Result<StorageCredentials, CoreError> {
    if !no_keyring {
        let key = credentials_key(config);
        if let Some(creds) = load_storage_credentials(store, &key)? {
            return Ok(creds);
        }
    }
    read_credentials_from_env_or_prompt()
}

fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>, CoreError> {
    if let Some(val) = read_non_empty_env(ENV_PASSPHRASE) {
        return Ok(val);
    }
    // Preserve exact passphrase characters when entered interactively.
    let val = prompt_secret(prompt)?;
    if val.is_empty() {
        return Err(CoreError::InvalidConfig(format!(
            "passphrase must not be empty (set {ENV_PASSPHRASE} or enter at prompt)"
        )));
    }
    Ok(val)
}

fn read_recovery_words() -> Result<Vec<String>, CoreError> {
    let raw = match read_non_empty_env(ENV_RECOVERY_KEY) {
        Some(v) => v,
        None => prompt_secret("24-word recovery key: ")?,
    };
    let words: Vec<String> = raw
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    if words.is_empty() {
        return Err(CoreError::InvalidMnemonic);
    }
    Ok(words)
}

fn build_storage(
    config: &DesktopConfig,
    credentials: StorageCredentials,
    local_store: Arc<SqliteVaultStore>,
) -> Result<Arc<S3StorageProvider>, CoreError> {
    let bucket_config = config.to_bucket_config(credentials);
    let usage_store = local_store;
    let provider = S3StorageProvider::new(bucket_config)?
        .with_usage_sink(Arc::new(move |event| {
            let _ = usage_store.append_usage_event(&event);
        }))
        .with_source_tag("cli");
    Ok(Arc::new(provider))
}

async fn resolve_master_key(
    config: &DesktopConfig,
    storage: &dyn StorageProvider,
    store: &dyn SecretStore,
    no_keyring: bool,
) -> Result<MasterKey, CoreError> {
    if !no_keyring {
        if let Some(vault_id) = config.vault_id.as_deref() {
            if let Some(mk) = load_master_key(store, &master_key_secret_key(vault_id))? {
                return Ok(mk);
            }
        }
    }

    let vault_json_bytes = match storage.get_object(VAULT_METADATA_KEY).await {
        Ok(bytes) => bytes,
        Err(CoreError::ObjectNotFound(_)) => return Err(CoreError::VaultNotFound),
        Err(err) => return Err(err),
    };
    let vault_json = String::from_utf8(vault_json_bytes).map_err(|_| CoreError::MalformedHeader)?;

    if let Some(passphrase) = read_non_empty_env(ENV_PASSPHRASE) {
        return unlock_with_passphrase(&vault_json, &passphrase);
    }
    if let Some(raw_recovery) = read_non_empty_env(ENV_RECOVERY_KEY) {
        let words: Vec<String> = raw_recovery
            .split_whitespace()
            .map(|w| w.to_ascii_lowercase())
            .collect();
        return unlock_with_recovery_key(&vault_json, &words);
    }

    let passphrase = prompt_secret("Vault passphrase: ")?;
    unlock_with_passphrase(&vault_json, &passphrase)
}

fn default_friendly_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "CipherSilo Desktop".to_owned())
}

fn resolve_folder_id(folders: &[VaultFolder], selector: &str) -> Result<String, CoreError> {
    if let Some(exact) = folders.iter().find(|f| f.folder_id == selector) {
        return Ok(exact.folder_id.clone());
    }
    let matches: Vec<&VaultFolder> = folders
        .iter()
        .filter(|f| f.name.eq_ignore_ascii_case(selector))
        .collect();
    match matches.as_slice() {
        [only] => Ok(only.folder_id.clone()),
        [] => Err(CoreError::ObjectNotFound(format!(
            "folder not found: '{selector}'"
        ))),
        many => {
            let ids = many
                .iter()
                .map(|f| f.folder_id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Err(CoreError::InvalidConfig(format!(
                "ambiguous folder name '{selector}'; specify one of the IDs: {ids}"
            )))
        }
    }
}

fn resolve_file(files: &[VaultFile], selector: &str) -> Result<VaultFile, CoreError> {
    if let Some(exact) = files.iter().find(|f| f.file_id == selector) {
        return Ok(exact.clone());
    }
    let exact_name: Vec<&VaultFile> = files
        .iter()
        .filter(|f| f.display_name == selector)
        .collect();
    if let [only] = exact_name.as_slice() {
        return Ok((*only).clone());
    }
    if exact_name.len() > 1 {
        let ids = exact_name
            .iter()
            .map(|f| f.file_id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(CoreError::InvalidConfig(format!(
            "ambiguous file name '{selector}'; specify one of the IDs: {ids}"
        )));
    }

    let ci_matches: Vec<&VaultFile> = files
        .iter()
        .filter(|f| f.display_name.eq_ignore_ascii_case(selector))
        .collect();
    match ci_matches.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err(CoreError::ObjectNotFound(format!(
            "file not found: '{selector}'"
        ))),
        many => {
            let ids = many
                .iter()
                .map(|f| f.file_id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Err(CoreError::InvalidConfig(format!(
                "ambiguous file name '{selector}'; specify one of the IDs: {ids}"
            )))
        }
    }
}

fn format_timestamp(epoch_ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(epoch_ms)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| epoch_ms.to_string())
}

fn print_json<T: Serialize>(value: &T) -> Result<(), CoreError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| CoreError::Internal(format!("failed to serialize JSON output: {err}")))?;
    println!("{text}");
    Ok(())
}

fn files_are_bit_identical(path_a: &Path, path_b: &Path) -> Result<(bool, u64), CoreError> {
    let mut file_a = File::open(path_a)
        .map_err(|err| CoreError::Io(format!("failed to open '{}': {err}", path_a.display())))?;
    let mut file_b = File::open(path_b)
        .map_err(|err| CoreError::Io(format!("failed to open '{}': {err}", path_b.display())))?;

    let mut buf_a = vec![0u8; 256 * 1024];
    let mut buf_b = vec![0u8; 256 * 1024];
    let mut total_bytes = 0u64;

    loop {
        let n_a = read_chunk(&mut file_a, &mut buf_a)?;
        let n_b = read_chunk(&mut file_b, &mut buf_b)?;
        if n_a != n_b || buf_a[..n_a] != buf_b[..n_b] {
            return Ok((false, total_bytes));
        }
        if n_a == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n_a as u64);
    }

    Ok((true, total_bytes))
}

fn read_chunk(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, CoreError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(CoreError::Io(err.to_string())),
        }
    }
    Ok(filled)
}

struct CliContext {
    config: DesktopConfig,
    local_store: Arc<SqliteVaultStore>,
    secret_store: Arc<dyn SecretStore>,
    storage: Arc<S3StorageProvider>,
    service: VaultService,
}

fn load_context(paths: &CliPaths, no_keyring: bool) -> Result<CliContext, CoreError> {
    let config = DesktopConfig::load(&paths.config_path())?;
    let secret_store = secret_store(no_keyring);
    let credentials = load_credentials(&config, secret_store.as_ref(), no_keyring)?;
    let local_store = Arc::new(SqliteVaultStore::open(&paths.db_path())?);
    let storage = build_storage(&config, credentials, local_store.clone())?;
    let service = VaultService::new(
        storage.clone(),
        local_store.clone(),
        secret_store.clone(),
        config.device_id.clone(),
        env!("CARGO_PKG_VERSION"),
    );
    Ok(CliContext {
        config,
        local_store,
        secret_store,
        storage,
        service,
    })
}

async fn run(cli: Cli) -> Result<(), CoreError> {
    let paths = CliPaths::resolve(cli.data_dir.as_deref())?;

    match cli.command {
        Commands::Info => {
            let info = InfoOutput {
                version: env!("CARGO_PKG_VERSION"),
                vault_format_version: VAULT_FORMAT_VERSION,
                cipher_suite: CIPHER_SUITE_ID,
            };
            if cli.json {
                print_json(&info)?;
            } else {
                println!(
                    "ciphersilo-cli v{} (format v{}, cipher suite: {})",
                    info.version, info.vault_format_version, info.cipher_suite
                );
            }
        }

        Commands::Connect {
            preset,
            bucket,
            endpoint,
            account_id,
            region,
            addressing,
            device_name,
        } => {
            let credentials = read_credentials_from_env_or_prompt()?;
            let addressing_override = addressing.map(|a| match a {
                AddressingArg::Path => AddressingStyle::PathStyle,
                AddressingArg::Virtual => AddressingStyle::VirtualHosted,
            });

            let bucket_config = match preset {
                PresetArg::R2 => {
                    let acct = account_id.ok_or_else(|| {
                        CoreError::InvalidConfig(
                            "--account-id is required for --preset r2".to_owned(),
                        )
                    })?;
                    let mut cfg = ProviderPresets::cloudflare_r2(&acct, &bucket, credentials)?;
                    if let Some(style) = addressing_override {
                        cfg.addressing_style = style;
                    }
                    cfg
                }
                PresetArg::S3 => {
                    let reg = region.unwrap_or_else(|| "us-east-1".to_owned());
                    let mut cfg = ProviderPresets::aws_s3(&reg, &bucket, credentials)?;
                    if let Some(style) = addressing_override {
                        cfg.addressing_style = style;
                    }
                    cfg
                }
                PresetArg::B2 => {
                    let ep = endpoint.ok_or_else(|| {
                        CoreError::InvalidConfig(
                            "--endpoint is required for --preset b2".to_owned(),
                        )
                    })?;
                    let style = addressing_override.unwrap_or(AddressingStyle::VirtualHosted);
                    let mut cfg = ProviderPresets::backblaze_b2(&ep, &bucket, credentials, style)?;
                    if let Some(reg) = region {
                        let trimmed = reg.trim();
                        if !trimmed.is_empty() {
                            cfg.region = trimmed.to_owned();
                        }
                    }
                    cfg
                }
                PresetArg::Custom => {
                    let ep = endpoint.ok_or_else(|| {
                        CoreError::InvalidConfig(
                            "--endpoint is required for --preset custom".to_owned(),
                        )
                    })?;
                    let reg = region.unwrap_or_else(|| "us-east-1".to_owned());
                    let style = addressing_override.unwrap_or(AddressingStyle::PathStyle);
                    ProviderPresets::custom_s3(&ep, &bucket, &reg, style, credentials)?
                }
            };

            let existing = DesktopConfig::load(&paths.config_path()).ok();
            let device_id = existing
                .as_ref()
                .map(|c| c.device_id.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let friendly_name = device_name
                .or_else(|| existing.as_ref().map(|c| c.friendly_name.clone()))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(default_friendly_name);
            let download_dir = existing
                .as_ref()
                .map(|c| c.download_dir.clone())
                .unwrap_or_else(DesktopConfig::default_download_dir);
            let theme_mode = existing
                .as_ref()
                .map(|c| c.theme_mode.clone())
                .unwrap_or_else(|| "system".to_owned());

            let local_store = Arc::new(SqliteVaultStore::open(&paths.db_path())?);
            let store = secret_store(cli.no_keyring);
            let usage_store = local_store.clone();
            let creds_to_save = bucket_config.credentials.clone();
            let storage = Arc::new(
                S3StorageProvider::new(bucket_config.clone())?
                    .with_usage_sink(Arc::new(move |event| {
                        let _ = usage_store.append_usage_event(&event);
                    }))
                    .with_source_tag("cli"),
            );

            let service = VaultService::new(
                storage,
                local_store,
                store.clone(),
                device_id.clone(),
                env!("CARGO_PKG_VERSION"),
            );
            let probe = service.probe_bucket().await?;
            let vault_id = probe.summary.as_ref().map(|s| s.vault_id.clone());

            let desktop_config = DesktopConfig {
                preset: bucket_config.preset,
                endpoint_url: bucket_config.endpoint_url.clone(),
                bucket_name: bucket_config.bucket_name.clone(),
                region: bucket_config.region.clone(),
                addressing_style: bucket_config.addressing_style,
                device_id: device_id.clone(),
                friendly_name: friendly_name.clone(),
                vault_id: vault_id.clone(),
                download_dir,
                theme_mode,
                minimize_to_tray: true,
                notifications_enabled: true,
                sync_interval_hours: 6,
            };
            desktop_config.save(&paths.config_path())?;

            if !cli.no_keyring {
                store_storage_credentials(
                    store.as_ref(),
                    &credentials_key(&desktop_config),
                    &creds_to_save,
                )?;
            }

            let out = ConnectOutput {
                bucket_reachable: probe.bucket_reachable,
                existing_vault_detected: probe.existing_vault_detected,
                vault_id,
                endpoint_url: desktop_config.endpoint_url,
                bucket_name: desktop_config.bucket_name,
                region: desktop_config.region,
                device_id,
                friendly_name,
                config_path: paths.config_path().to_string_lossy().into_owned(),
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!(
                    "Connected to bucket '{}' ({})",
                    out.bucket_name, out.endpoint_url
                );
                if out.existing_vault_detected {
                    println!(
                        "Existing vault detected (vault_id: {}). Run `ciphersilo-cli unlock`.",
                        out.vault_id.as_deref().unwrap_or("unknown")
                    );
                } else {
                    println!("Empty bucket detected. Run `ciphersilo-cli init` to create a vault.");
                }
            }
        }

        Commands::Init => {
            let mut ctx = load_context(&paths, cli.no_keyring)?;
            let passphrase = read_passphrase("New vault passphrase: ")?;
            let cache_mk = !cli.no_keyring;
            let outcome = ctx
                .service
                .init_new_vault(&passphrase, &ctx.config.friendly_name, cache_mk)
                .await?;
            ctx.config.vault_id = Some(outcome.summary.vault_id.clone());
            ctx.config.save(&paths.config_path())?;

            let recovery_mnemonic = outcome.recovery_mnemonic_words.join(" ");
            let out = InitOutput {
                vault_id: outcome.summary.vault_id,
                device_id: ctx.config.device_id,
                main_root_folder_id: outcome.main_root_folder.folder_id,
                recovery_mnemonic,
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!("Initialized new vault: {}", out.vault_id);
                println!("Device ID: {}", out.device_id);
                println!("Save this 24-word recovery key offline (shown ONCE):");
                println!("{}", out.recovery_mnemonic);
            }
        }

        Commands::Unlock { recovery, rebuild } => {
            let mut ctx = load_context(&paths, cli.no_keyring)?;
            let cache_mk = !cli.no_keyring;
            let outcome = if recovery {
                let words = read_recovery_words()?;
                ctx.service
                    .unlock_with_recovery_key(&words, &ctx.config.friendly_name, rebuild, cache_mk)
                    .await?
            } else {
                let passphrase = read_passphrase("Vault passphrase: ")?;
                ctx.service
                    .unlock_with_passphrase(
                        &passphrase,
                        &ctx.config.friendly_name,
                        rebuild,
                        cache_mk,
                    )
                    .await?
            };

            ctx.config.vault_id = Some(outcome.summary.vault_id.clone());
            ctx.config.save(&paths.config_path())?;

            let out = UnlockOutput {
                vault_id: outcome.summary.vault_id,
                device_id: ctx.config.device_id,
                applied_snapshot_id: outcome.pull_summary.applied_snapshot_id,
                applied_journal_count: outcome.pull_summary.applied_journal_count,
                applied_op_count: outcome.pull_summary.applied_op_count,
                uncompacted_journal_count: outcome.pull_summary.uncompacted_journal_count,
                rebuilt_index: rebuild,
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!(
                    "Unlocked vault {} (journals applied: {}, ops applied: {})",
                    out.vault_id, out.applied_journal_count, out.applied_op_count
                );
            }
        }

        Commands::Lock => {
            let config = DesktopConfig::load(&paths.config_path())?;
            let store = secret_store(cli.no_keyring);
            if let Some(vault_id) = config.vault_id.as_deref() {
                let local_store = Arc::new(SqliteVaultStore::open(&paths.db_path())?);
                let dummy_creds = StorageCredentials {
                    access_key_id: String::new(),
                    secret_access_key: String::new(),
                    session_token: None,
                };
                if let Ok(storage) = S3StorageProvider::new(config.to_bucket_config(dummy_creds)) {
                    let service = VaultService::new(
                        Arc::new(storage),
                        local_store,
                        store.clone(),
                        config.device_id.clone(),
                        env!("CARGO_PKG_VERSION"),
                    );
                    service.lock(vault_id)?;
                } else {
                    ciphersilo_core::keyring::delete_master_key(
                        store.as_ref(),
                        &master_key_secret_key(vault_id),
                    )?;
                }
            }
            let out = LockOutput {
                locked: true,
                vault_id: config.vault_id,
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!("Vault locked (cached master key removed from keyring).");
            }
        }

        Commands::Sync => {
            let ctx = load_context(&paths, cli.no_keyring)?;
            let master_key = resolve_master_key(
                &ctx.config,
                ctx.storage.as_ref(),
                ctx.secret_store.as_ref(),
                cli.no_keyring,
            )
            .await?;
            let result = ctx.service.sync_now(&master_key).await?;
            let out = SyncOutput {
                applied_snapshot_id: result.pull_summary.applied_snapshot_id,
                applied_journal_count: result.pull_summary.applied_journal_count,
                applied_op_count: result.pull_summary.applied_op_count,
                uncompacted_journal_count: result.pull_summary.uncompacted_journal_count,
                flushed_seq: result.flushed_seq,
                created_snapshot_id: result.created_snapshot_id,
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!(
                    "Sync complete (journals applied: {}, ops applied: {}, flushed seq: {:?}, snapshot: {:?})",
                    out.applied_journal_count,
                    out.applied_op_count,
                    out.flushed_seq,
                    out.created_snapshot_id
                );
            }
        }

        Commands::Ls { folders, folder } => {
            let local_store = SqliteVaultStore::open(&paths.db_path())?;
            if folders {
                let list = local_store.get_all_active_folders()?;
                if cli.json {
                    print_json(&list)?;
                } else {
                    for f in list {
                        let parent = f.parent_id.as_deref().unwrap_or("-");
                        let root_tag = if f.is_main_root { " [root]" } else { "" };
                        println!("{}\t{}\tparent={}{}", f.folder_id, f.name, parent, root_tag);
                    }
                }
            } else {
                let files = if let Some(selector) = folder.as_deref() {
                    let all_folders = local_store.get_all_active_folders()?;
                    let fid = resolve_folder_id(&all_folders, selector)?;
                    local_store.get_active_files(&fid)?
                } else {
                    local_store.get_all_active_files()?
                };
                if cli.json {
                    print_json(&files)?;
                } else {
                    for f in files {
                        println!(
                            "{}\t{}\t{} B\tfolder={}\t{}",
                            f.file_id, f.display_name, f.plain_size_bytes, f.folder_id, f.mime_type
                        );
                    }
                }
            }
        }

        Commands::Mkdir { name, parent } => {
            let ctx = load_context(&paths, cli.no_keyring)?;
            let master_key = resolve_master_key(
                &ctx.config,
                ctx.storage.as_ref(),
                ctx.secret_store.as_ref(),
                cli.no_keyring,
            )
            .await?;
            let parent_id = if let Some(sel) = parent.as_deref() {
                let all_folders = ctx.local_store.get_all_active_folders()?;
                Some(resolve_folder_id(&all_folders, sel)?)
            } else {
                None
            };
            let folder = ctx
                .service
                .create_folder(&master_key, parent_id.as_deref(), &name)
                .await?;
            if cli.json {
                print_json(&folder)?;
            } else {
                println!("Created folder '{}' ({})", folder.name, folder.folder_id);
            }
        }

        Commands::Upload {
            local_path,
            folder,
            mime,
        } => {
            let ctx = load_context(&paths, cli.no_keyring)?;
            let master_key = resolve_master_key(
                &ctx.config,
                ctx.storage.as_ref(),
                ctx.secret_store.as_ref(),
                cli.no_keyring,
            )
            .await?;
            let target_folder_id = if let Some(sel) = folder.as_deref() {
                let all_folders = ctx.local_store.get_all_active_folders()?;
                resolve_folder_id(&all_folders, sel)?
            } else {
                MAIN_ROOT_FOLDER_ID.to_owned()
            };
            let vault_file = ctx
                .service
                .upload_file(
                    &master_key,
                    &local_path,
                    &target_folder_id,
                    mime.as_deref(),
                    &paths.staging_dir(),
                )
                .await?;
            if cli.json {
                print_json(&vault_file)?;
            } else {
                println!(
                    "Uploaded '{}' ({} B) -> file_id={} blob_id={} blake3={}",
                    vault_file.display_name,
                    vault_file.plain_size_bytes,
                    vault_file.file_id,
                    vault_file.blob_id,
                    vault_file.content_hash_hex
                );
            }
        }

        Commands::Download { file, dest_path } => {
            let ctx = load_context(&paths, cli.no_keyring)?;
            let master_key = resolve_master_key(
                &ctx.config,
                ctx.storage.as_ref(),
                ctx.secret_store.as_ref(),
                cli.no_keyring,
            )
            .await?;
            let all_files = ctx.local_store.get_all_active_files()?;
            let target = resolve_file(&all_files, &file)?;
            let outcome = ctx
                .service
                .download_file(
                    &master_key,
                    &target.file_id,
                    &dest_path,
                    &paths.staging_dir(),
                )
                .await?;
            if cli.json {
                print_json(&outcome)?;
            } else {
                println!(
                    "Downloaded '{}' ({} B) to '{}' (blake3={})",
                    outcome.display_name,
                    outcome.plain_size_bytes,
                    outcome.destination.display(),
                    outcome.blake3_hash_hex
                );
            }
        }

        Commands::Verify { file, local_path } => {
            let ctx = load_context(&paths, cli.no_keyring)?;
            let master_key = resolve_master_key(
                &ctx.config,
                ctx.storage.as_ref(),
                ctx.secret_store.as_ref(),
                cli.no_keyring,
            )
            .await?;
            let all_files = ctx.local_store.get_all_active_files()?;
            let target = resolve_file(&all_files, &file)?;

            let staging_dir = paths.staging_dir();
            fs::create_dir_all(&staging_dir).map_err(|err| {
                CoreError::Io(format!(
                    "failed to create staging directory '{}': {err}",
                    staging_dir.display()
                ))
            })?;
            let verify_tmp = staging_dir.join(format!("verify-{}.tmp", Uuid::new_v4()));
            let _verify_guard = StagingFileGuard {
                path: verify_tmp.clone(),
            };

            let outcome = ctx
                .service
                .download_file(&master_key, &target.file_id, &verify_tmp, &staging_dir)
                .await?;

            let (bit_identical, _) = files_are_bit_identical(&verify_tmp, &local_path)?;
            if !bit_identical {
                return Err(CoreError::IntegrityCheckFailed(format!(
                    "byte mismatch between remote '{}' and local '{}'",
                    target.file_id,
                    local_path.display()
                )));
            }

            let out = VerifyOutput {
                file_id: outcome.file_id,
                display_name: outcome.display_name,
                local_path: local_path.to_string_lossy().into_owned(),
                verified: true,
                plain_size_bytes: outcome.plain_size_bytes,
                blake3_hash_hex: outcome.blake3_hash_hex,
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!(
                    "Verified '{}' == '{}' ({} B, blake3={})",
                    out.display_name, out.local_path, out.plain_size_bytes, out.blake3_hash_hex
                );
            }
        }

        Commands::Reconcile { scan_dirs } => {
            let config = DesktopConfig::load(&paths.config_path())?;
            let local_store = Arc::new(SqliteVaultStore::open(&paths.db_path())?);
            let dummy_creds = StorageCredentials {
                access_key_id: String::new(),
                secret_access_key: String::new(),
                session_token: None,
            };
            let storage = Arc::new(S3StorageProvider::new(
                config.to_bucket_config(dummy_creds),
            )?);
            let service = VaultService::new(
                storage,
                local_store,
                secret_store(cli.no_keyring),
                config.device_id,
                env!("CARGO_PKG_VERSION"),
            );
            let summary = service.reconcile(&scan_dirs)?;
            let out = ReconcileOutput {
                matched_count: summary.matched_count,
                downgraded_count: summary.downgraded_count,
                remaining_cloud_only_count: summary.remaining_cloud_only_count,
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!(
                    "Reconciled: matched={}, downgraded={}, remaining_cloud_only={}",
                    out.matched_count, out.downgraded_count, out.remaining_cloud_only_count
                );
            }
        }

        Commands::Devices => {
            let ctx = load_context(&paths, cli.no_keyring)?;
            let master_key = resolve_master_key(
                &ctx.config,
                ctx.storage.as_ref(),
                ctx.secret_store.as_ref(),
                cli.no_keyring,
            )
            .await?;
            let devices: Vec<DeviceProfile> = ctx.service.list_devices(&master_key).await?;
            if cli.json {
                print_json(&devices)?;
            } else {
                for d in devices {
                    println!(
                        "{}\t{}\tplatform={}\tv{}\tlast_sync={}",
                        d.device_id,
                        d.friendly_name,
                        d.platform,
                        d.app_version,
                        format_timestamp(d.last_sync_epoch_ms)
                    );
                }
            }
        }

        Commands::Status => {
            let config = DesktopConfig::load(&paths.config_path())?;
            let local_store = SqliteVaultStore::open(&paths.db_path())?;
            let folder_count = local_store.get_all_active_folders()?.len();
            let file_count = local_store.get_all_active_files()?.len();
            let usage = local_store
                .get_usage_summary(UsageTimeframe::AllTime, Utc::now().timestamp_millis())?;
            let out = StatusOutput {
                preset: config.preset,
                endpoint_url: config.endpoint_url,
                bucket_name: config.bucket_name,
                region: config.region,
                addressing_style: config.addressing_style,
                device_id: config.device_id,
                friendly_name: config.friendly_name,
                vault_id: config.vault_id,
                folder_count,
                file_count,
                usage_all_time: usage,
            };
            if cli.json {
                print_json(&out)?;
            } else {
                println!("Bucket: {} ({})", out.bucket_name, out.endpoint_url);
                println!(
                    "Region: {} | Addressing: {:?}",
                    out.region, out.addressing_style
                );
                println!("Device: {} ({})", out.friendly_name, out.device_id);
                println!(
                    "Vault ID: {}",
                    out.vault_id.as_deref().unwrap_or("(not initialized)")
                );
                println!(
                    "Indexed: {} folders, {} files",
                    out.folder_count, out.file_count
                );
                println!(
                    "Usage (all time): Class A={} Class B={} Free={} Up={} B Down={} B",
                    out.usage_all_time.class_a_ops,
                    out.usage_all_time.class_b_ops,
                    out.usage_all_time.free_ops,
                    out.usage_all_time.bytes_uploaded,
                    out.usage_all_time.bytes_downloaded
                );
            }
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
