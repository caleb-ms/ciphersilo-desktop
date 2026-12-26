//! `CST1` encrypted cloud thumbnail envelopes matching `docs/CRYPTO.md` Section 6.3.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::constants::{
    is_valid_blob_id, thumb_ad, CIPHER_SUITE_BYTE, NONCE_SIZE_BYTES, POLY1305_TAG_SIZE_BYTES,
    THUMB_HEADER_SIZE_BYTES, THUMB_MAGIC, VAULT_FORMAT_VERSION_BYTE,
};
use crate::crypto::kdf::derive_thumbnail_key;
use crate::crypto::keys::FileDek;
use crate::error::CoreError;

/// Encrypts WebP thumbnail plaintext into `CST1` framing using an HKDF-derived sub-key.
pub fn encrypt_thumbnail(
    blob_id: &str,
    file_dek: &FileDek,
    webp_plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if !is_valid_blob_id(blob_id) {
        return Err(CoreError::InvalidBlobId);
    }

    let thumb_key = derive_thumbnail_key(file_dek)?;
    let mut nonce = [0u8; NONCE_SIZE_BYTES];
    OsRng.fill_bytes(&mut nonce);

    let mut header = [0u8; THUMB_HEADER_SIZE_BYTES];
    header[0..4].copy_from_slice(&THUMB_MAGIC);
    header[4] = VAULT_FORMAT_VERSION_BYTE;
    header[5] = CIPHER_SUITE_BYTE;
    header[6..30].copy_from_slice(&nonce);

    let cipher = XChaCha20Poly1305::new(thumb_key.as_bytes().into());
    let ad = thumb_ad(blob_id);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: webp_plaintext,
                aad: &ad,
            },
        )
        .map_err(|_| CoreError::Internal("thumbnail encryption failed".to_owned()))?;

    let mut out = Vec::with_capacity(THUMB_HEADER_SIZE_BYTES + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a `CST1` encrypted thumbnail envelope bound to `expected_blob_id`.
pub fn decrypt_thumbnail(
    expected_blob_id: &str,
    file_dek: &FileDek,
    encrypted_thumb_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if !is_valid_blob_id(expected_blob_id) {
        return Err(CoreError::InvalidBlobId);
    }
    if encrypted_thumb_bytes.len() < THUMB_HEADER_SIZE_BYTES + POLY1305_TAG_SIZE_BYTES {
        return Err(CoreError::MalformedHeader);
    }

    let header = &encrypted_thumb_bytes[..THUMB_HEADER_SIZE_BYTES];
    if header[0..4] != THUMB_MAGIC
        || header[4] != VAULT_FORMAT_VERSION_BYTE
        || header[5] != CIPHER_SUITE_BYTE
    {
        return Err(CoreError::MalformedHeader);
    }

    let thumb_key = derive_thumbnail_key(file_dek)?;
    let cipher = XChaCha20Poly1305::new(thumb_key.as_bytes().into());
    let ad = thumb_ad(expected_blob_id);
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&header[6..30]),
            Payload {
                msg: &encrypted_thumb_bytes[THUMB_HEADER_SIZE_BYTES..],
                aad: &ad,
            },
        )
        .map_err(|_| CoreError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}
