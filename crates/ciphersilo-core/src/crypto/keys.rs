//! Secret key and sensitive-buffer wrappers backed by `zeroize::Zeroizing`
//! with strictly redacted `Debug` implementations.

use std::fmt;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::constants::KEY_SIZE_BYTES;

/// 32-byte vault Master Key (MK), zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct MasterKey(Zeroizing<[u8; KEY_SIZE_BYTES]>);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; KEY_SIZE_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
        OsRng.fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_SIZE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// 32-byte per-file Data Encryption Key (DEK), zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct FileDek(Zeroizing<[u8; KEY_SIZE_BYTES]>);

impl FileDek {
    pub fn from_bytes(bytes: [u8; KEY_SIZE_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
        OsRng.fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_SIZE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for FileDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileDek(<redacted>)")
    }
}

/// 32-byte thumbnail sub-key derived from a `FileDek` via HKDF-SHA256, zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ThumbKey(Zeroizing<[u8; KEY_SIZE_BYTES]>);

impl ThumbKey {
    pub fn from_bytes(bytes: [u8; KEY_SIZE_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_SIZE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for ThumbKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ThumbKey(<redacted>)")
    }
}

/// Variable-length sensitive byte buffer, zeroized on drop with redacted `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SensitiveBytes(Zeroizing<Vec<u8>>);

impl SensitiveBytes {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SensitiveBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SensitiveBytes")
            .field(&"<redacted>")
            .finish()
    }
}
