//! Key derivation functions: UTF-8 NFC normalization, Argon2id (`v0x13`), and RFC 5869 HKDF-SHA256.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::constants::{
    recovery_kek_info, ARGON2_SALT_SIZE_BYTES, KEY_SIZE_BYTES, THUMB_HKDF_INFO,
};
use crate::crypto::keys::{FileDek, ThumbKey};
use crate::error::CoreError;

/// Normalizes a passphrase to UTF-8 NFC bytes matching Android's
/// `Normalizer.normalize(passphrase, Normalizer.Form.NFC)`.
pub fn normalize_passphrase_nfc(passphrase: &str) -> Zeroizing<Vec<u8>> {
    let normalized: String = passphrase.nfc().collect();
    Zeroizing::new(normalized.into_bytes())
}

/// Derives a 32-byte KEK using Argon2id (`v0x13`) matching libsodium's `crypto_pwhash`.
///
/// `mem_limit_bytes` is validated to be non-zero and an exact multiple of 1024 before
/// converting to KiB (`mem_limit_bytes / 1024`) as required by `argon2::Params::new`.
pub fn derive_passphrase_kek(
    passphrase: &str,
    salt: &[u8],
    ops_limit: u64,
    mem_limit_bytes: u64,
    parallelism: u32,
) -> Result<Zeroizing<[u8; KEY_SIZE_BYTES]>, CoreError> {
    if salt.len() != ARGON2_SALT_SIZE_BYTES {
        return Err(CoreError::InvalidArgon2Params(format!(
            "salt must be {ARGON2_SALT_SIZE_BYTES} bytes, got {}",
            salt.len()
        )));
    }
    if ops_limit == 0 {
        return Err(CoreError::InvalidArgon2Params(
            "opsLimit must be >= 1".to_owned(),
        ));
    }
    let t_cost = u32::try_from(ops_limit)
        .map_err(|_| CoreError::InvalidArgon2Params("opsLimit overflows u32".to_owned()))?;
    if mem_limit_bytes == 0 || mem_limit_bytes % 1024 != 0 {
        return Err(CoreError::InvalidArgon2Params(
            "memLimitBytes must be non-zero and an exact multiple of 1024".to_owned(),
        ));
    }
    let m_cost_kib = u32::try_from(mem_limit_bytes / 1024).map_err(|_| {
        CoreError::InvalidArgon2Params("memLimitBytes overflows u32 KiB".to_owned())
    })?;
    if parallelism == 0 {
        return Err(CoreError::InvalidArgon2Params(
            "parallelism must be >= 1".to_owned(),
        ));
    }

    let params = Params::new(m_cost_kib, t_cost, parallelism, Some(KEY_SIZE_BYTES))
        .map_err(|e| CoreError::InvalidArgon2Params(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let password_nfc = normalize_passphrase_nfc(passphrase);
    let mut out = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    argon2
        .hash_password_into(&password_nfc, salt, out.as_mut())
        .map_err(|e| CoreError::InvalidArgon2Params(e.to_string()))?;
    Ok(out)
}

/// Derives `output_len` bytes using RFC 5869 HKDF-SHA256.
///
/// An empty `salt` slice is passed as `None` (32 zero bytes per RFC 5869 Section 2.2).
pub fn hkdf_sha256_derive(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    output_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha256>::new(salt_opt, ikm);
    let mut okm = Zeroizing::new(vec![0u8; output_len]);
    hk.expand(info, okm.as_mut_slice())
        .map_err(|e| CoreError::Internal(format!("HKDF-SHA256 expand failed: {e}")))?;
    Ok(okm)
}

/// Derives the 32-byte recovery KEK from 256-bit BIP39 entropy, recovery salt, and `vaultId`.
pub fn derive_recovery_kek(
    entropy: &[u8; KEY_SIZE_BYTES],
    salt: &[u8],
    vault_id: &str,
) -> Result<Zeroizing<[u8; KEY_SIZE_BYTES]>, CoreError> {
    let info = recovery_kek_info(vault_id);
    let derived = hkdf_sha256_derive(entropy, salt, &info, KEY_SIZE_BYTES)?;
    let mut out = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    out.copy_from_slice(&derived);
    Ok(out)
}

/// Derives the independent 32-byte thumbnail encryption key from a `FileDek`.
pub fn derive_thumbnail_key(file_dek: &FileDek) -> Result<ThumbKey, CoreError> {
    let derived = hkdf_sha256_derive(
        file_dek.as_bytes(),
        &[],
        THUMB_HKDF_INFO.as_bytes(),
        KEY_SIZE_BYTES,
    )?;
    let mut out = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    out.copy_from_slice(&derived);
    Ok(ThumbKey::from_bytes(*out))
}
