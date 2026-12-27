//! Pure Rust cryptography implementation for CipherSilo Desktop (Milestone D1).
//!
//! Matches `docs/CRYPTO.md` (format version 1) and Android `v1.0.1` (`libsodium`) byte-for-byte.

pub mod blob;
pub mod envelope;
pub mod kdf;
pub mod keys;
pub mod manifest;
pub mod mnemonic;
pub mod thumb_gen;
pub mod thumbnail;

pub use blob::{
    build_blob_header, decrypt_blob_chunk, decrypt_blob_stream, encrypt_blob_stream,
    generate_blob_id, validate_blob_header, EncryptedStreamResult,
};
pub use envelope::{
    create_vault_envelope, evaluate_passphrase_strength, parse_vault_summary, rotate_passphrase,
    unlock_with_passphrase, unlock_with_recovery_key, unwrap_file_dek, wrap_file_dek,
    PassphraseStrength, VaultEnvelopeSummary, VaultInitializationResult,
};
pub use kdf::{
    derive_passphrase_kek, derive_recovery_kek, derive_thumbnail_key, hkdf_sha256_derive,
    normalize_passphrase_nfc,
};
pub use keys::{FileDek, MasterKey, SensitiveBytes, ThumbKey};
pub use manifest::{decrypt_manifest_record, encrypt_manifest_record};
pub use mnemonic::{
    entropy_to_mnemonic, generate_recovery_mnemonic, mnemonic_to_entropy,
    validate_recovery_mnemonic,
};
pub use thumb_gen::{
    generate_webp_thumbnail, is_thumbnail_candidate, THUMBNAIL_MAX_EDGE_PX, THUMBNAIL_WEBP_QUALITY,
};
pub use thumbnail::{decrypt_thumbnail, encrypt_thumbnail};
