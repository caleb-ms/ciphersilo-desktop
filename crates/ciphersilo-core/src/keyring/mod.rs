//! OS secret keyring wrapper for S3 credentials and cached vault `MasterKey`.
//!
//! Uses `keyring` with pure-Rust `async-secret-service` (`zbus` + `async-io` + `crypto-rust`)
//! on Linux Secret Service — zero `libdbus-sys`, zero OpenSSL, and no Tokio main-thread deadlock.
//! All secrets in memory are wrapped in `zeroize::Zeroizing` and never logged.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::KEY_SIZE_BYTES;
use crate::crypto::MasterKey;
use crate::error::CoreError;
use crate::models::StorageCredentials;

/// Keyring service identifier shared across desktop platforms.
pub const KEYRING_SERVICE_NAME: &str = "ciphersilo-desktop";

/// Keyring entry key under which cached S3 credentials are stored for a bucket.
pub fn credentials_secret_key(bucket_id: &str) -> String {
    format!("credentials:{bucket_id}")
}

/// Keyring entry key under which an optionally cached vault `MasterKey` is stored.
pub fn master_key_secret_key(vault_id: &str) -> String {
    format!("master_key:{vault_id}")
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredCredentialsPayload {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

/// Abstraction over platform secret storage (`libsecret` / Windows Credential Manager / macOS Keychain).
pub trait SecretStore: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>, CoreError>;
    fn set_secret(&self, key: &str, value: &str) -> Result<(), CoreError>;
    fn delete_secret(&self, key: &str) -> Result<(), CoreError>;
}

/// Stores `StorageCredentials` as JSON inside `Zeroizing<String>`.
pub fn store_storage_credentials(
    store: &dyn SecretStore,
    key: &str,
    credentials: &StorageCredentials,
) -> Result<(), CoreError> {
    let payload = StoredCredentialsPayload {
        access_key_id: credentials.access_key_id.clone(),
        secret_access_key: credentials.secret_access_key.clone(),
        session_token: credentials.session_token.clone(),
    };
    let json =
        Zeroizing::new(serde_json::to_string(&payload).map_err(|_| {
            CoreError::Keyring("failed to serialize storage credentials".to_owned())
        })?);
    store.set_secret(key, &json)
}

/// Loads `StorageCredentials` from `store`, returning `Ok(None)` if not present.
pub fn load_storage_credentials(
    store: &dyn SecretStore,
    key: &str,
) -> Result<Option<StorageCredentials>, CoreError> {
    let Some(raw) = store.get_secret(key)? else {
        return Ok(None);
    };
    let payload: StoredCredentialsPayload = serde_json::from_str(&raw)
        .map_err(|_| CoreError::Keyring("failed to deserialize stored credentials".to_owned()))?;
    Ok(Some(StorageCredentials {
        access_key_id: payload.access_key_id.clone(),
        secret_access_key: payload.secret_access_key.clone(),
        session_token: payload.session_token.clone(),
    }))
}

/// Deletes stored `StorageCredentials` from `store` (ignoring missing entries).
pub fn delete_storage_credentials(store: &dyn SecretStore, key: &str) -> Result<(), CoreError> {
    store.delete_secret(key)
}

/// Caches a vault `MasterKey` as standard Base64 inside `Zeroizing<String>`.
pub fn store_master_key(
    store: &dyn SecretStore,
    key: &str,
    master_key: &MasterKey,
) -> Result<(), CoreError> {
    let encoded = Zeroizing::new(BASE64_STANDARD.encode(master_key.as_bytes()));
    store.set_secret(key, &encoded)
}

/// Loads a cached vault `MasterKey` from `store`, returning `Ok(None)` if not present.
pub fn load_master_key(store: &dyn SecretStore, key: &str) -> Result<Option<MasterKey>, CoreError> {
    let Some(raw) = store.get_secret(key)? else {
        return Ok(None);
    };
    let decoded = Zeroizing::new(
        BASE64_STANDARD
            .decode(raw.trim().as_bytes())
            .map_err(|_| CoreError::Keyring("stored master key is invalid base64".to_owned()))?,
    );
    let key_bytes: [u8; KEY_SIZE_BYTES] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Keyring("stored master key has invalid length".to_owned()))?;
    Ok(Some(MasterKey::from_bytes(key_bytes)))
}

/// Deletes a cached vault `MasterKey` from `store` (ignoring missing entries).
pub fn delete_master_key(store: &dyn SecretStore, key: &str) -> Result<(), CoreError> {
    store.delete_secret(key)
}

/// Native OS keyring implementation backed by `keyring::Entry::new("ciphersilo-desktop", key)`.
#[derive(Debug, Default)]
pub struct OsKeyringStore;

impl OsKeyringStore {
    pub fn new() -> Self {
        Self
    }

    fn entry(key: &str) -> Result<keyring::Entry, CoreError> {
        keyring::Entry::new(KEYRING_SERVICE_NAME, key)
            .map_err(|err| CoreError::Keyring(format!("failed to open keyring entry: {err}")))
    }
}

impl SecretStore for OsKeyringStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>, CoreError> {
        let entry = Self::entry(key)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(CoreError::Keyring(format!(
                "failed to read keyring secret: {err}"
            ))),
        }
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), CoreError> {
        let entry = Self::entry(key)?;
        entry
            .set_password(value)
            .map_err(|err| CoreError::Keyring(format!("failed to write keyring secret: {err}")))
    }

    fn delete_secret(&self, key: &str) -> Result<(), CoreError> {
        let entry = Self::entry(key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(CoreError::Keyring(format!(
                "failed to delete keyring secret: {err}"
            ))),
        }
    }
}

/// In-memory `SecretStore` implementation for headless CI and unit tests.
#[derive(Default)]
pub struct InMemorySecretStore {
    entries: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<String>>, CoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| CoreError::Keyring("secret store mutex poisoned".to_owned()))?;
        Ok(guard.get(key).cloned())
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), CoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CoreError::Keyring("secret store mutex poisoned".to_owned()))?;
        guard.insert(key.to_owned(), Zeroizing::new(value.to_owned()));
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), CoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CoreError::Keyring("secret store mutex poisoned".to_owned()))?;
        guard.remove(key);
        Ok(())
    }
}
