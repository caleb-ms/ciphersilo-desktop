//! Streaming `CSL1` chunked XChaCha20-Poly1305 encryption/decryption and random-access
//! chunk decryption matching `docs/CRYPTO.md` Section 4.

use std::io::{ErrorKind, Read, Write};

use blake3::Hasher;
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::constants::{
    is_valid_blob_id, BLOB_HEADER_SIZE_BYTES, BLOB_ID_SIZE_BYTES, BLOB_MAGIC, CIPHER_SUITE_BYTE,
    ENCRYPTED_CHUNK_STRIDE_BYTES, NONCE_SIZE_BYTES, PLAINTEXT_CHUNK_SIZE_BYTES,
    POLY1305_TAG_SIZE_BYTES, VAULT_FORMAT_VERSION_BYTE,
};
use crate::crypto::keys::FileDek;
use crate::error::CoreError;

const CHUNK_AD_SIZE_BYTES: usize = BLOB_HEADER_SIZE_BYTES + 8 + 1;

/// Summary returned after encrypting a plaintext stream into a `CSL1` blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedStreamResult {
    pub blob_id: String,
    pub plain_size_bytes: u64,
    pub encrypted_size_bytes: u64,
    pub chunk_count: u32,
    pub blake3_hash_hex: String,
}

/// Generates a random 128-bit `blobId` encoded as 32 lowercase hex characters.
pub fn generate_blob_id() -> Result<String, CoreError> {
    let mut raw = [0u8; BLOB_ID_SIZE_BYTES];
    OsRng.fill_bytes(&mut raw);
    Ok(hex::encode(raw))
}

fn decode_blob_id_raw(blob_id: &str) -> Result<[u8; BLOB_ID_SIZE_BYTES], CoreError> {
    if !is_valid_blob_id(blob_id) {
        return Err(CoreError::InvalidBlobId);
    }
    let mut raw = [0u8; BLOB_ID_SIZE_BYTES];
    hex::decode_to_slice(blob_id, &mut raw).map_err(|_| CoreError::InvalidBlobId)?;
    Ok(raw)
}

/// Builds the 32-byte `CSL1` header for `blob_id_raw`.
pub fn build_blob_header(blob_id_raw: &[u8; BLOB_ID_SIZE_BYTES]) -> [u8; BLOB_HEADER_SIZE_BYTES] {
    let mut header = [0u8; BLOB_HEADER_SIZE_BYTES];
    header[0..4].copy_from_slice(&BLOB_MAGIC);
    header[4] = VAULT_FORMAT_VERSION_BYTE;
    header[5] = CIPHER_SUITE_BYTE;
    header[6..10].copy_from_slice(&PLAINTEXT_CHUNK_SIZE_BYTES.to_be_bytes());
    header[10..26].copy_from_slice(blob_id_raw);
    // bytes 26..32 remain all 0x00 (reserved flags)
    header
}

/// Validates a 32-byte `CSL1` header against the expected `blob_id_raw`.
pub fn validate_blob_header(
    header: &[u8],
    expected_blob_id_raw: &[u8; BLOB_ID_SIZE_BYTES],
) -> bool {
    if header.len() != BLOB_HEADER_SIZE_BYTES {
        return false;
    }
    header[0..4] == BLOB_MAGIC
        && header[4] == VAULT_FORMAT_VERSION_BYTE
        && header[5] == CIPHER_SUITE_BYTE
        && header[6..10] == PLAINTEXT_CHUNK_SIZE_BYTES.to_be_bytes()
        && header[10..26] == expected_blob_id_raw[..]
        && header[26..32].iter().all(|&b| b == 0x00)
}

fn build_chunk_nonce(
    blob_id_raw: &[u8; BLOB_ID_SIZE_BYTES],
    chunk_index: u64,
) -> [u8; NONCE_SIZE_BYTES] {
    let mut nonce = [0u8; NONCE_SIZE_BYTES];
    nonce[0..16].copy_from_slice(blob_id_raw);
    nonce[16..24].copy_from_slice(&chunk_index.to_be_bytes());
    nonce
}

fn build_chunk_ad(
    header: &[u8; BLOB_HEADER_SIZE_BYTES],
    chunk_index: u64,
    is_final_chunk: bool,
) -> [u8; CHUNK_AD_SIZE_BYTES] {
    let mut ad = [0u8; CHUNK_AD_SIZE_BYTES];
    ad[0..32].copy_from_slice(header);
    ad[32..40].copy_from_slice(&chunk_index.to_be_bytes());
    ad[40] = u8::from(is_final_chunk);
    ad
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CoreError> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(CoreError::Io(e.to_string())),
        }
    }
    Ok(total)
}

/// Encrypts a plaintext stream into `CSL1` framing in a single pass, computing BLAKE3-256
/// simultaneously without buffering the entire file in memory.
pub fn encrypt_blob_stream<R: Read, W: Write>(
    blob_id: &str,
    file_dek: &FileDek,
    plaintext_input: &mut R,
    ciphertext_output: &mut W,
) -> Result<EncryptedStreamResult, CoreError> {
    let blob_id_raw = decode_blob_id_raw(blob_id)?;
    let header = build_blob_header(&blob_id_raw);
    ciphertext_output
        .write_all(&header)
        .map_err(|e| CoreError::Io(e.to_string()))?;

    let cipher = XChaCha20Poly1305::new(file_dek.as_bytes().into());
    let chunk_size = PLAINTEXT_CHUNK_SIZE_BYTES as usize;
    let mut buf = Zeroizing::new(vec![0u8; chunk_size + 1]);
    let mut hasher = Hasher::new();

    let mut buffered_len = 0usize;
    let mut chunk_index = 0u64;
    let mut plain_size_bytes = 0u64;
    let mut encrypted_size_bytes = BLOB_HEADER_SIZE_BYTES as u64;

    loop {
        let read_now = read_up_to(plaintext_input, &mut buf[buffered_len..])?;
        let total_len = buffered_len + read_now;
        let is_final = total_len <= chunk_size;
        let chunk_len = if is_final { total_len } else { chunk_size };

        hasher.update(&buf[..chunk_len]);

        let nonce = build_chunk_nonce(&blob_id_raw, chunk_index);
        let ad = build_chunk_ad(&header, chunk_index, is_final);
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &ad, &mut buf[..chunk_len])
            .map_err(|_| CoreError::Internal("chunk encryption failed".to_owned()))?;

        ciphertext_output
            .write_all(&buf[..chunk_len])
            .map_err(|e| CoreError::Io(e.to_string()))?;
        ciphertext_output
            .write_all(tag.as_slice())
            .map_err(|e| CoreError::Io(e.to_string()))?;

        plain_size_bytes = plain_size_bytes
            .checked_add(chunk_len as u64)
            .ok_or(CoreError::ChunkCountOverflow)?;
        encrypted_size_bytes = encrypted_size_bytes
            .checked_add(chunk_len as u64 + POLY1305_TAG_SIZE_BYTES as u64)
            .ok_or(CoreError::ChunkCountOverflow)?;

        if is_final {
            let chunk_count =
                u32::try_from(chunk_index + 1).map_err(|_| CoreError::ChunkCountOverflow)?;
            return Ok(EncryptedStreamResult {
                blob_id: blob_id.to_owned(),
                plain_size_bytes,
                encrypted_size_bytes,
                chunk_count,
                blake3_hash_hex: hasher.finalize().to_hex().to_string(),
            });
        }

        // Preserve the 1-byte lookahead at index 0 for the next chunk.
        buf[0] = buf[chunk_size];
        buffered_len = 1;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(CoreError::ChunkCountOverflow)?;
    }
}

/// Decrypts a complete `CSL1` stream, verifying the header, chunk ordering, end-of-file
/// marker (`isFinal = 0x01`), and absence of truncation or trailing bytes.
///
/// Returns the total plaintext bytes written.
pub fn decrypt_blob_stream<R: Read, W: Write>(
    expected_blob_id: &str,
    file_dek: &FileDek,
    ciphertext_input: &mut R,
    plaintext_output: &mut W,
) -> Result<u64, CoreError> {
    let blob_id_raw = decode_blob_id_raw(expected_blob_id)?;

    let mut header = [0u8; BLOB_HEADER_SIZE_BYTES];
    let header_read = read_up_to(ciphertext_input, &mut header)?;
    if header_read < BLOB_HEADER_SIZE_BYTES {
        return Err(CoreError::UnexpectedTruncation);
    }
    if !validate_blob_header(&header, &blob_id_raw) {
        return Err(CoreError::MalformedHeader);
    }

    let cipher = XChaCha20Poly1305::new(file_dek.as_bytes().into());
    let stride = ENCRYPTED_CHUNK_STRIDE_BYTES as usize;
    let mut buf = Zeroizing::new(vec![0u8; stride + 1]);

    let mut buffered_len = 0usize;
    let mut chunk_index = 0u64;
    let mut plain_total = 0u64;

    loop {
        let read_now = read_up_to(ciphertext_input, &mut buf[buffered_len..])?;
        let total_len = buffered_len + read_now;

        if total_len < POLY1305_TAG_SIZE_BYTES {
            return Err(CoreError::UnexpectedTruncation);
        }

        let is_final = total_len <= stride;
        let enc_chunk_len = if is_final { total_len } else { stride };
        let payload_len = enc_chunk_len - POLY1305_TAG_SIZE_BYTES;
        let lookahead = if is_final { None } else { Some(buf[stride]) };

        let nonce = build_chunk_nonce(&blob_id_raw, chunk_index);
        let ad = build_chunk_ad(&header, chunk_index, is_final);
        let tag = *Tag::from_slice(&buf[payload_len..enc_chunk_len]);

        let decrypt_res = cipher.decrypt_in_place_detached(
            XNonce::from_slice(&nonce),
            &ad,
            &mut buf[..payload_len],
            &tag,
        );
        if decrypt_res.is_err() {
            // Distinguish an authentic non-final chunk truncated right at its boundary
            // from corrupted ciphertext/trailing bytes without emitting any plaintext.
            if is_final && enc_chunk_len == stride {
                let non_final_ad = build_chunk_ad(&header, chunk_index, false);
                if cipher
                    .decrypt_in_place_detached(
                        XNonce::from_slice(&nonce),
                        &non_final_ad,
                        &mut buf[..payload_len],
                        &tag,
                    )
                    .is_ok()
                {
                    return Err(CoreError::UnexpectedTruncation);
                }
            }
            return Err(CoreError::AuthenticationFailed);
        }

        plaintext_output
            .write_all(&buf[..payload_len])
            .map_err(|e| CoreError::Io(e.to_string()))?;

        plain_total = plain_total
            .checked_add(payload_len as u64)
            .ok_or(CoreError::ChunkCountOverflow)?;

        if is_final {
            return Ok(plain_total);
        }

        buf[0] = lookahead.unwrap_or(0);
        buffered_len = 1;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(CoreError::ChunkCountOverflow)?;
    }
}

/// Decrypts a single randomly accessed `CSL1` chunk fetched via HTTP `Range`.
pub fn decrypt_blob_chunk(
    header_bytes: &[u8],
    expected_blob_id: &str,
    file_dek: &FileDek,
    chunk_index: u64,
    is_final_chunk: bool,
    encrypted_chunk_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let blob_id_raw = decode_blob_id_raw(expected_blob_id)?;
    if !validate_blob_header(header_bytes, &blob_id_raw) {
        return Err(CoreError::MalformedHeader);
    }
    let mut header = [0u8; BLOB_HEADER_SIZE_BYTES];
    header.copy_from_slice(header_bytes);

    let stride = ENCRYPTED_CHUNK_STRIDE_BYTES as usize;
    if encrypted_chunk_bytes.len() < POLY1305_TAG_SIZE_BYTES {
        return Err(CoreError::UnexpectedTruncation);
    }
    if encrypted_chunk_bytes.len() > stride {
        return Err(CoreError::MalformedHeader);
    }
    if !is_final_chunk && encrypted_chunk_bytes.len() != stride {
        return Err(CoreError::AuthenticationFailed);
    }

    let payload_len = encrypted_chunk_bytes.len() - POLY1305_TAG_SIZE_BYTES;
    let mut out = Zeroizing::new(encrypted_chunk_bytes[..payload_len].to_vec());
    let tag = *Tag::from_slice(&encrypted_chunk_bytes[payload_len..]);
    let nonce = build_chunk_nonce(&blob_id_raw, chunk_index);
    let ad = build_chunk_ad(&header, chunk_index, is_final_chunk);

    let cipher = XChaCha20Poly1305::new(file_dek.as_bytes().into());
    cipher
        .decrypt_in_place_detached(XNonce::from_slice(&nonce), &ad, &mut out, &tag)
        .map_err(|_| CoreError::AuthenticationFailed)?;
    Ok(out)
}
