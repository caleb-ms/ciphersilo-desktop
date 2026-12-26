//! `CSM1` encrypted manifest, journal, and device-profile envelopes matching
//! `docs/CRYPTO.md` Section 6.1.

use std::io::{Read, Write};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::constants::{
    MANIFEST_HEADER_SIZE_BYTES, MANIFEST_MAGIC, NONCE_SIZE_BYTES, POLY1305_TAG_SIZE_BYTES,
    VAULT_FORMAT_VERSION_BYTE,
};
use crate::crypto::keys::MasterKey;
use crate::error::CoreError;
use crate::models::ManifestRecordType;

const COMPRESSION_NONE: u8 = 0x00;
const COMPRESSION_GZIP: u8 = 0x01;

fn build_manifest_ad(header_prefix: &[u8], object_key: &str) -> Vec<u8> {
    let mut ad = Vec::with_capacity(header_prefix.len() + object_key.len());
    ad.extend_from_slice(header_prefix);
    ad.extend_from_slice(object_key.as_bytes());
    ad
}

/// Encrypts a UTF-8 JSON manifest/journal/device record with the vault `MasterKey`
/// using `CSM1` 31-byte framing and binds `object_key` in AEAD associated data.
pub fn encrypt_manifest_record(
    master_key: &MasterKey,
    record_type: ManifestRecordType,
    object_key: &str,
    payload_json_utf8: &str,
    compress_gzip: bool,
) -> Result<Vec<u8>, CoreError> {
    let payload_bytes: Zeroizing<Vec<u8>> = if compress_gzip {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(payload_json_utf8.as_bytes())
            .map_err(|e| CoreError::Io(format!("gzip compress failed: {e}")))?;
        let compressed = encoder
            .finish()
            .map_err(|e| CoreError::Io(format!("gzip finish failed: {e}")))?;
        Zeroizing::new(compressed)
    } else {
        Zeroizing::new(payload_json_utf8.as_bytes().to_vec())
    };

    let mut nonce = [0u8; NONCE_SIZE_BYTES];
    OsRng.fill_bytes(&mut nonce);

    let mut header = [0u8; MANIFEST_HEADER_SIZE_BYTES];
    header[0..4].copy_from_slice(&MANIFEST_MAGIC);
    header[4] = VAULT_FORMAT_VERSION_BYTE;
    header[5] = record_type.wire_byte();
    header[6] = if compress_gzip {
        COMPRESSION_GZIP
    } else {
        COMPRESSION_NONE
    };
    header[7..31].copy_from_slice(&nonce);

    let ad = build_manifest_ad(&header[0..7], object_key);
    let cipher = XChaCha20Poly1305::new(master_key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: payload_bytes.as_slice(),
                aad: &ad,
            },
        )
        .map_err(|_| CoreError::Internal("manifest encryption failed".to_owned()))?;

    let mut out = Vec::with_capacity(MANIFEST_HEADER_SIZE_BYTES + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a `CSM1` envelope and returns its UTF-8 JSON payload.
///
/// AEAD authentication is strictly verified **before** any GZIP decompression.
pub fn decrypt_manifest_record(
    master_key: &MasterKey,
    expected_record_type: ManifestRecordType,
    object_key: &str,
    envelope_bytes: &[u8],
) -> Result<String, CoreError> {
    if envelope_bytes.len() < MANIFEST_HEADER_SIZE_BYTES + POLY1305_TAG_SIZE_BYTES {
        return Err(CoreError::MalformedHeader);
    }

    let header = &envelope_bytes[..MANIFEST_HEADER_SIZE_BYTES];
    if header[0..4] != MANIFEST_MAGIC
        || header[4] != VAULT_FORMAT_VERSION_BYTE
        || header[5] != expected_record_type.wire_byte()
    {
        return Err(CoreError::MalformedHeader);
    }

    let compression = header[6];
    if compression != COMPRESSION_NONE && compression != COMPRESSION_GZIP {
        return Err(CoreError::MalformedHeader);
    }

    let ad = build_manifest_ad(&header[0..7], object_key);
    let cipher = XChaCha20Poly1305::new(master_key.as_bytes().into());
    // Authenticate and decrypt BEFORE attempting GZIP decompression.
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&header[7..31]),
                Payload {
                    msg: &envelope_bytes[MANIFEST_HEADER_SIZE_BYTES..],
                    aad: &ad,
                },
            )
            .map_err(|_| CoreError::AuthenticationFailed)?,
    );

    let json_bytes: Zeroizing<Vec<u8>> = if compression == COMPRESSION_GZIP {
        let mut decoder = GzDecoder::new(decrypted.as_slice());
        let mut inflated = Vec::new();
        decoder
            .read_to_end(&mut inflated)
            .map_err(|_| CoreError::MalformedHeader)?;
        Zeroizing::new(inflated)
    } else {
        decrypted
    };

    String::from_utf8(json_bytes.to_vec()).map_err(|_| CoreError::MalformedHeader)
}
