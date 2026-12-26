//! `vault.json` envelope creation, strict validation, unlocking, passphrase rotation,
//! and per-file DEK wrapping matching `docs/CRYPTO.md` Sections 2, 3, and 6.2.

use std::fmt;

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::constants::{
    file_dek_ad, is_valid_blob_id, passphrase_wrap_ad, recovery_wrap_ad, ARGON2_ALGORITHM,
    ARGON2_MEM_LIMIT_BYTES, ARGON2_OPS_LIMIT, ARGON2_PARALLELISM, ARGON2_SALT_SIZE_BYTES,
    CIPHER_SUITE_ID, KEY_SIZE_BYTES, NONCE_SIZE_BYTES, PLAINTEXT_CHUNK_SIZE_BYTES,
    POLY1305_TAG_SIZE_BYTES, RECOVERY_KDF_ID, VAULT_FORMAT_VERSION,
};
use crate::crypto::kdf::{derive_passphrase_kek, derive_recovery_kek};
use crate::crypto::keys::{FileDek, MasterKey};
use crate::crypto::mnemonic::{generate_recovery_mnemonic, mnemonic_to_entropy};
use crate::error::CoreError;
use crate::models::{KdfParamsDto, PassphraseWrapDto, RecoveryWrapDto, VaultEnvelopeDto};

const WRAPPED_KEY_CIPHERTEXT_LEN: usize = KEY_SIZE_BYTES + POLY1305_TAG_SIZE_BYTES;
const WRAPPED_DEK_TOTAL_LEN: usize = NONCE_SIZE_BYTES + KEY_SIZE_BYTES + POLY1305_TAG_SIZE_BYTES;

/// Heuristic passphrase strength classification matching Android onboarding UX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassphraseStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

/// Evaluates passphrase strength based on length and character class diversity.
pub fn evaluate_passphrase_strength(passphrase: &str) -> PassphraseStrength {
    let char_count = passphrase.chars().count();
    if char_count < 8 {
        return PassphraseStrength::Weak;
    }

    let has_lower = passphrase.chars().any(|c| c.is_lowercase());
    let has_upper = passphrase.chars().any(|c| c.is_uppercase());
    let has_digit = passphrase.chars().any(|c| c.is_ascii_digit());
    let has_symbol = passphrase.chars().any(|c| !c.is_alphanumeric());
    let classes =
        u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_symbol);

    let mut score = 0u8;
    if char_count >= 8 {
        score += 1;
    }
    if char_count >= 12 {
        score += 1;
    }
    if char_count >= 16 {
        score += 1;
    }
    if char_count >= 20 {
        score += 1;
    }
    if classes >= 2 {
        score += 1;
    }
    if classes >= 3 {
        score += 1;
    }
    if classes >= 4 {
        score += 1;
    }

    match score {
        0..=2 => PassphraseStrength::Weak,
        3..=4 => PassphraseStrength::Fair,
        5 => PassphraseStrength::Strong,
        _ => PassphraseStrength::VeryStrong,
    }
}

/// Non-secret metadata parsed from `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEnvelopeSummary {
    pub version: u32,
    pub vault_id: String,
    pub cipher_suite: String,
    pub chunk_size_bytes: u32,
    pub created_at_epoch_ms: i64,
    pub kdf_algorithm: String,
    pub kdf_ops_limit: u64,
    pub kdf_mem_limit_bytes: u64,
    pub kdf_parallelism: u32,
    pub recovery_kdf: String,
}

/// Result of initializing a brand-new CipherSilo vault envelope.
pub struct VaultInitializationResult {
    pub vault_json_utf8: String,
    pub summary: VaultEnvelopeSummary,
    pub master_key: MasterKey,
    pub recovery_mnemonic_words: Vec<String>,
}

impl fmt::Debug for VaultInitializationResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultInitializationResult")
            .field("summary", &self.summary)
            .field("master_key", &"<redacted>")
            .field("recovery_mnemonic_words", &"<redacted>")
            .finish()
    }
}

struct ParsedEnvelope {
    dto: VaultEnvelopeDto,
    pass_salt: [u8; ARGON2_SALT_SIZE_BYTES],
    pass_nonce: [u8; NONCE_SIZE_BYTES],
    pass_ciphertext: Vec<u8>,
    recovery_salt: [u8; ARGON2_SALT_SIZE_BYTES],
    recovery_nonce: [u8; NONCE_SIZE_BYTES],
    recovery_ciphertext: Vec<u8>,
}

fn decode_base64_exact(encoded: &str, expected_len: usize) -> Result<Vec<u8>, CoreError> {
    let decoded = BASE64_STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| CoreError::MalformedHeader)?;
    if decoded.len() != expected_len {
        return Err(CoreError::MalformedHeader);
    }
    Ok(decoded)
}

fn decode_base64_fixed<const N: usize>(encoded: &str) -> Result<[u8; N], CoreError> {
    let decoded = decode_base64_exact(encoded, N)?;
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn parse_and_validate_envelope(vault_json_utf8: &str) -> Result<ParsedEnvelope, CoreError> {
    let dto: VaultEnvelopeDto =
        serde_json::from_str(vault_json_utf8).map_err(|_| CoreError::MalformedHeader)?;

    if dto.version != VAULT_FORMAT_VERSION {
        return Err(CoreError::UnsupportedVaultVersion(dto.version));
    }
    if dto.vault_id.trim().is_empty() {
        return Err(CoreError::MalformedHeader);
    }
    if dto.cipher_suite != CIPHER_SUITE_ID {
        return Err(CoreError::MalformedHeader);
    }
    if dto.chunk_size_bytes != PLAINTEXT_CHUNK_SIZE_BYTES {
        return Err(CoreError::MalformedHeader);
    }
    if dto.kdf.algorithm != ARGON2_ALGORITHM {
        return Err(CoreError::InvalidArgon2Params(format!(
            "unsupported algorithm: {}",
            dto.kdf.algorithm
        )));
    }
    if dto.kdf.parallelism != ARGON2_PARALLELISM {
        return Err(CoreError::InvalidArgon2Params(format!(
            "unsupported parallelism: {}",
            dto.kdf.parallelism
        )));
    }
    if dto.kdf.ops_limit == 0 || u32::try_from(dto.kdf.ops_limit).is_err() {
        return Err(CoreError::InvalidArgon2Params(
            "opsLimit out of supported range".to_owned(),
        ));
    }
    if dto.kdf.mem_limit_bytes == 0
        || dto.kdf.mem_limit_bytes % 1024 != 0
        || u32::try_from(dto.kdf.mem_limit_bytes / 1024).is_err()
    {
        return Err(CoreError::InvalidArgon2Params(
            "memLimitBytes must be non-zero and an exact multiple of 1024".to_owned(),
        ));
    }

    let pass_salt = decode_base64_fixed::<ARGON2_SALT_SIZE_BYTES>(&dto.kdf.salt_base64)?;
    let pass_nonce = decode_base64_fixed::<NONCE_SIZE_BYTES>(&dto.passphrase_wrap.nonce_base64)?;
    let pass_ciphertext = decode_base64_exact(
        &dto.passphrase_wrap.ciphertext_base64,
        WRAPPED_KEY_CIPHERTEXT_LEN,
    )?;

    let recovery_salt =
        decode_base64_fixed::<ARGON2_SALT_SIZE_BYTES>(&dto.recovery_wrap.salt_base64)?;
    let recovery_nonce = decode_base64_fixed::<NONCE_SIZE_BYTES>(&dto.recovery_wrap.nonce_base64)?;
    let recovery_ciphertext = decode_base64_exact(
        &dto.recovery_wrap.ciphertext_base64,
        WRAPPED_KEY_CIPHERTEXT_LEN,
    )?;

    Ok(ParsedEnvelope {
        dto,
        pass_salt,
        pass_nonce,
        pass_ciphertext,
        recovery_salt,
        recovery_nonce,
        recovery_ciphertext,
    })
}

fn summary_from_dto(dto: &VaultEnvelopeDto) -> VaultEnvelopeSummary {
    VaultEnvelopeSummary {
        version: dto.version,
        vault_id: dto.vault_id.clone(),
        cipher_suite: dto.cipher_suite.clone(),
        chunk_size_bytes: dto.chunk_size_bytes,
        created_at_epoch_ms: dto.created_at_epoch_ms,
        kdf_algorithm: dto.kdf.algorithm.clone(),
        kdf_ops_limit: dto.kdf.ops_limit,
        kdf_mem_limit_bytes: dto.kdf.mem_limit_bytes,
        kdf_parallelism: dto.kdf.parallelism,
        recovery_kdf: dto.recovery_wrap.kdf.clone(),
    }
}

fn wrap_key_bytes(
    kek: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    key_to_wrap: &[u8; KEY_SIZE_BYTES],
    aad: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let cipher = XChaCha20Poly1305::new(kek.into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: key_to_wrap,
                aad,
            },
        )
        .map_err(|_| CoreError::Internal("AEAD key wrapping failed".to_owned()))
}

fn unwrap_key_bytes(
    kek: &[u8; KEY_SIZE_BYTES],
    nonce: &[u8; NONCE_SIZE_BYTES],
    ciphertext: &[u8],
    aad: &[u8],
    error_on_fail: CoreError,
) -> Result<Zeroizing<[u8; KEY_SIZE_BYTES]>, CoreError> {
    let cipher = XChaCha20Poly1305::new(kek.into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| error_on_fail)?,
    );
    if plaintext.len() != KEY_SIZE_BYTES {
        return Err(CoreError::MalformedHeader);
    }
    let mut out = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// Parses and validates non-secret metadata from a `vault.json` string.
pub fn parse_vault_summary(vault_json_utf8: &str) -> Result<VaultEnvelopeSummary, CoreError> {
    let parsed = parse_and_validate_envelope(vault_json_utf8)?;
    Ok(summary_from_dto(&parsed.dto))
}

/// Creates a brand-new `vault.json` envelope with a fresh Master Key, Argon2id passphrase
/// wrap, and 24-word BIP39 recovery key wrap.
pub fn create_vault_envelope(
    vault_id: &str,
    passphrase: &str,
    created_at_epoch_ms: i64,
) -> Result<VaultInitializationResult, CoreError> {
    if vault_id.trim().is_empty() {
        return Err(CoreError::MalformedHeader);
    }

    let master_key = MasterKey::generate();

    let mut pass_salt = [0u8; ARGON2_SALT_SIZE_BYTES];
    let mut pass_nonce = [0u8; NONCE_SIZE_BYTES];
    OsRng.fill_bytes(&mut pass_salt);
    OsRng.fill_bytes(&mut pass_nonce);

    let pass_kek = derive_passphrase_kek(
        passphrase,
        &pass_salt,
        u64::from(ARGON2_OPS_LIMIT),
        ARGON2_MEM_LIMIT_BYTES,
        ARGON2_PARALLELISM,
    )?;
    let pass_ct = wrap_key_bytes(
        &pass_kek,
        &pass_nonce,
        master_key.as_bytes(),
        &passphrase_wrap_ad(vault_id),
    )?;

    let recovery_mnemonic_words = generate_recovery_mnemonic()?;
    let recovery_entropy = mnemonic_to_entropy(&recovery_mnemonic_words)?;

    let mut recovery_salt = [0u8; ARGON2_SALT_SIZE_BYTES];
    let mut recovery_nonce = [0u8; NONCE_SIZE_BYTES];
    OsRng.fill_bytes(&mut recovery_salt);
    OsRng.fill_bytes(&mut recovery_nonce);

    let recovery_kek = derive_recovery_kek(&recovery_entropy, &recovery_salt, vault_id)?;
    let recovery_ct = wrap_key_bytes(
        &recovery_kek,
        &recovery_nonce,
        master_key.as_bytes(),
        &recovery_wrap_ad(vault_id),
    )?;

    let dto = VaultEnvelopeDto {
        version: VAULT_FORMAT_VERSION,
        vault_id: vault_id.to_owned(),
        cipher_suite: CIPHER_SUITE_ID.to_owned(),
        chunk_size_bytes: PLAINTEXT_CHUNK_SIZE_BYTES,
        created_at_epoch_ms,
        kdf: KdfParamsDto {
            algorithm: ARGON2_ALGORITHM.to_owned(),
            ops_limit: u64::from(ARGON2_OPS_LIMIT),
            mem_limit_bytes: ARGON2_MEM_LIMIT_BYTES,
            parallelism: ARGON2_PARALLELISM,
            salt_base64: BASE64_STANDARD.encode(pass_salt),
        },
        passphrase_wrap: PassphraseWrapDto {
            nonce_base64: BASE64_STANDARD.encode(pass_nonce),
            ciphertext_base64: BASE64_STANDARD.encode(pass_ct),
        },
        recovery_wrap: RecoveryWrapDto {
            kdf: RECOVERY_KDF_ID.to_owned(),
            salt_base64: BASE64_STANDARD.encode(recovery_salt),
            nonce_base64: BASE64_STANDARD.encode(recovery_nonce),
            ciphertext_base64: BASE64_STANDARD.encode(recovery_ct),
        },
    };

    let vault_json_utf8 = serde_json::to_string_pretty(&dto)
        .map_err(|e| CoreError::Internal(format!("failed to serialize vault.json: {e}")))?;
    let summary = summary_from_dto(&dto);

    Ok(VaultInitializationResult {
        vault_json_utf8,
        summary,
        master_key,
        recovery_mnemonic_words,
    })
}

/// Unlocks the vault `MasterKey` using a passphrase (normalized to UTF-8 NFC before Argon2id).
pub fn unlock_with_passphrase(
    vault_json_utf8: &str,
    passphrase: &str,
) -> Result<MasterKey, CoreError> {
    let parsed = parse_and_validate_envelope(vault_json_utf8)?;
    let pass_kek = derive_passphrase_kek(
        passphrase,
        &parsed.pass_salt,
        parsed.dto.kdf.ops_limit,
        parsed.dto.kdf.mem_limit_bytes,
        parsed.dto.kdf.parallelism,
    )?;
    let mk_bytes = unwrap_key_bytes(
        &pass_kek,
        &parsed.pass_nonce,
        &parsed.pass_ciphertext,
        &passphrase_wrap_ad(&parsed.dto.vault_id),
        CoreError::WrongPassphraseOrKey,
    )?;
    Ok(MasterKey::from_bytes(*mk_bytes))
}

/// Unlocks the vault `MasterKey` using the 24-word English BIP39 recovery mnemonic.
pub fn unlock_with_recovery_key(
    vault_json_utf8: &str,
    mnemonic_words: &[String],
) -> Result<MasterKey, CoreError> {
    let parsed = parse_and_validate_envelope(vault_json_utf8)?;
    if parsed.dto.recovery_wrap.kdf != RECOVERY_KDF_ID {
        return Err(CoreError::MalformedHeader);
    }
    let entropy = mnemonic_to_entropy(mnemonic_words)?;
    let recovery_kek = derive_recovery_kek(&entropy, &parsed.recovery_salt, &parsed.dto.vault_id)?;
    let mk_bytes = unwrap_key_bytes(
        &recovery_kek,
        &parsed.recovery_nonce,
        &parsed.recovery_ciphertext,
        &recovery_wrap_ad(&parsed.dto.vault_id),
        CoreError::WrongPassphraseOrKey,
    )?;
    Ok(MasterKey::from_bytes(*mk_bytes))
}

/// Rotates the vault passphrase without modifying `vaultId`, `createdAtEpochMs`,
/// `recoveryWrap`, or any encrypted blob.
pub fn rotate_passphrase(
    existing_vault_json_utf8: &str,
    master_key: &MasterKey,
    new_passphrase: &str,
) -> Result<String, CoreError> {
    let mut parsed = parse_and_validate_envelope(existing_vault_json_utf8)?;

    let mut new_salt = [0u8; ARGON2_SALT_SIZE_BYTES];
    let mut new_nonce = [0u8; NONCE_SIZE_BYTES];
    OsRng.fill_bytes(&mut new_salt);
    OsRng.fill_bytes(&mut new_nonce);

    let new_kek = derive_passphrase_kek(
        new_passphrase,
        &new_salt,
        u64::from(ARGON2_OPS_LIMIT),
        ARGON2_MEM_LIMIT_BYTES,
        ARGON2_PARALLELISM,
    )?;
    let new_ct = wrap_key_bytes(
        &new_kek,
        &new_nonce,
        master_key.as_bytes(),
        &passphrase_wrap_ad(&parsed.dto.vault_id),
    )?;

    parsed.dto.kdf = KdfParamsDto {
        algorithm: ARGON2_ALGORITHM.to_owned(),
        ops_limit: u64::from(ARGON2_OPS_LIMIT),
        mem_limit_bytes: ARGON2_MEM_LIMIT_BYTES,
        parallelism: ARGON2_PARALLELISM,
        salt_base64: BASE64_STANDARD.encode(new_salt),
    };
    parsed.dto.passphrase_wrap = PassphraseWrapDto {
        nonce_base64: BASE64_STANDARD.encode(new_nonce),
        ciphertext_base64: BASE64_STANDARD.encode(new_ct),
    };

    serde_json::to_string_pretty(&parsed.dto)
        .map_err(|e| CoreError::Internal(format!("failed to serialize vault.json: {e}")))
}

/// Wraps a 32-byte per-file DEK with the vault `MasterKey`.
///
/// Returns standard Base64 encoding of 72 raw bytes: `nonce24 || ciphertext32 || tag16`.
pub fn wrap_file_dek(
    master_key: &MasterKey,
    file_id: &str,
    blob_id: &str,
    file_dek: &FileDek,
) -> Result<String, CoreError> {
    if !is_valid_blob_id(blob_id) {
        return Err(CoreError::InvalidBlobId);
    }

    let mut nonce = [0u8; NONCE_SIZE_BYTES];
    OsRng.fill_bytes(&mut nonce);

    let ct = wrap_key_bytes(
        master_key.as_bytes(),
        &nonce,
        file_dek.as_bytes(),
        &file_dek_ad(file_id, blob_id),
    )?;

    let mut packed = Zeroizing::new(Vec::with_capacity(WRAPPED_DEK_TOTAL_LEN));
    packed.extend_from_slice(&nonce);
    packed.extend_from_slice(&ct);
    Ok(BASE64_STANDARD.encode(packed.as_slice()))
}

/// Unwraps a Base64-encoded 72-byte wrapped per-file DEK using the vault `MasterKey`.
pub fn unwrap_file_dek(
    master_key: &MasterKey,
    file_id: &str,
    blob_id: &str,
    encrypted_dek_base64: &str,
) -> Result<FileDek, CoreError> {
    if !is_valid_blob_id(blob_id) {
        return Err(CoreError::InvalidBlobId);
    }

    let packed = Zeroizing::new(
        BASE64_STANDARD
            .decode(encrypted_dek_base64.as_bytes())
            .map_err(|_| CoreError::MalformedHeader)?,
    );
    if packed.len() != WRAPPED_DEK_TOTAL_LEN {
        return Err(CoreError::MalformedHeader);
    }

    let mut nonce = [0u8; NONCE_SIZE_BYTES];
    nonce.copy_from_slice(&packed[..NONCE_SIZE_BYTES]);
    let dek_bytes = unwrap_key_bytes(
        master_key.as_bytes(),
        &nonce,
        &packed[NONCE_SIZE_BYTES..],
        &file_dek_ad(file_id, blob_id),
        CoreError::AuthenticationFailed,
    )?;
    Ok(FileDek::from_bytes(*dek_bytes))
}
