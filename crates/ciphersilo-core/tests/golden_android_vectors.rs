//! Golden cross-platform parity tests decrypting real deterministic fixtures generated
//! directly by `/lib64/libsodium.so.26` (identical C ABI to Android's `lazysodium-android`).
//!
//! These fixtures are embedded statically so CI runs strictly in pure Rust without libsodium.

use std::io::Cursor;

use ciphersilo_core::crypto::{
    decrypt_blob_stream, decrypt_manifest_record, decrypt_thumbnail, derive_thumbnail_key,
    unlock_with_passphrase, unlock_with_recovery_key, unwrap_file_dek,
};
use ciphersilo_core::models::ManifestRecordType;

const VAULT_JSON: &str = "{\n  \"version\": 1,\n  \"vaultId\": \"550e8400-e29b-41d4-a716-446655440000\",\n  \"cipherSuite\": \"xchacha20poly1305-argon2id-blake3-v1\",\n  \"chunkSizeBytes\": 4194304,\n  \"createdAtEpochMs\": 1797838800000,\n  \"kdf\": {\n    \"algorithm\": \"argon2id13\",\n    \"opsLimit\": 3,\n    \"memLimitBytes\": 67108864,\n    \"parallelism\": 1,\n    \"saltBase64\": \"AQIDBAUGBwgJCgsMDQ4PEA==\"\n  },\n  \"passphraseWrap\": {\n    \"nonceBase64\": \"ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4\",\n    \"ciphertextBase64\": \"QtFQe2sj6SnwYEJjUvsjsc33ZmXb3SGaRwDr32NTuOmvebNIBGKMqK/zxc6XyjRa\"\n  },\n  \"recoveryWrap\": {\n    \"kdf\": \"hkdf-sha256-bip39-entropy-v1\",\n    \"saltBase64\": \"QUJDREVGR0hJSktMTU5PUA==\",\n    \"nonceBase64\": \"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4\",\n    \"ciphertextBase64\": \"qXEfIHp1gURAE+kzT23D2oUvAfnLKW+/yzIkB+VbOvIkEzQ/xxaeruPYGeas9ITN\"\n  }\n}";

const EXPECTED_MK_HEX: &str = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
const EXPECTED_FILE_DEK_HEX: &str =
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
const EXPECTED_THUMB_KEY_HEX: &str =
    "7f991d678e66688144844713980dae74574e71b2f0dd55b3661b3bdf210b3d98";

const GOLDEN_FILE_ID: &str = "golden-file-001";
const GOLDEN_BLOB_ID: &str = "0123456789abcdef0123456789abcdef";
const GOLDEN_WRAPPED_DEK_B64: &str =
    "gYKDhIWGh4iJiouMjY6PkJGSk5SVlpeY3rH5dHnVjzbC8Um7Eh/Z4OY2bDxLmzRU8hGmeIsbj3U9SF5byc7VONCuB6N9V6MU";

const GOLDEN_BLOB_EMPTY_HEX: &str =
    "43534c310101004000000123456789abcdef0123456789abcdef00000000000087ef10e4abdef305b51933cd4b3ce74b";
const GOLDEN_BLOB_SMALL_HEX: &str =
    "43534c310101004000000123456789abcdef0123456789abcdef000000000000ea431dd11a20d0e6a749ec0e80fba5907cebc08650ed64e1b83a3d3fc3ca32b8c2d0b7fd6f26095ca0eb9e17ca18997e304ed58486d27d29c7a6a6c666c822ba1a0e8d6fcc193a45714c865167fd7bcd73d1a0cf8e3efd";
const GOLDEN_BLOB_SMALL_PLAINTEXT: &[u8] =
    b"Hello from Android libsodium v1.0.1! CipherSilo cross-platform parity.\n";

const GOLDEN_JOURNAL_KEY: &str = "manifests/journals/android-pixel-9/000000000007.enc";
const GOLDEN_JOURNAL_JSON: &str = r#"{"version":1,"deviceId":"android-pixel-9","seq":7,"createdAtEpochMs":1797838800123,"ops":[]}"#;
const GOLDEN_CSM_RAW_HEX: &str =
    "43534d31010200b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c714e6a4df8e83a0804cac66300075f452bbcb136b44445960a677b10115ad0d54ac58312fed95a2a4241928fd128a3230277dfd09f14e49eafb91f50acef194c0973d78833a9216e80598b789538d20f22dbfa4e32eb663fe4b6ccd42505848e23cf4fa20a9b49e26c7327f65";
const GOLDEN_CSM_GZ_HEX: &str =
    "43534d31010201c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7bc65b4448ea1d284a6bd6ae0ebac730ad216b9e7c71e5875be454361e98b5db2784924a7ea4eff62fef40781c339825346ccdda7391ebacf00a075b222a9e17172b44e6d707fcc12c83705ed23fb6e1b61d158201175fcc9a881afb011418638b787ed45d8224dad291ef475459abb9fc5bc216d3caa08713c7f97d1cbc9";

const GOLDEN_CST_THUMB_HEX: &str =
    "435354310101d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7637b0afefaf9a11ac37f7dfbfbc3f0246e47dfab31f6794e5f1f6bcaf58998cfd932a57232a130cf9a6452cff162e8035532be";
const GOLDEN_THUMB_PLAINTEXT: &[u8] =
    b"RIFF\x1a\x00\x00\x00WEBPVP8 \x0e\x00\x00\x00golden-thumb-v1";

fn recovery_words_7f() -> Vec<String> {
    "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[test]
fn decrypts_libsodium_vault_json_nfc_nfd_and_recovery_key() {
    let mk_nfc = unlock_with_passphrase(VAULT_JSON, "caf\u{00e9}-silo-2026!").unwrap();
    let mk_nfd = unlock_with_passphrase(VAULT_JSON, "cafe\u{0301}-silo-2026!").unwrap();
    let mk_rec = unlock_with_recovery_key(VAULT_JSON, &recovery_words_7f()).unwrap();

    assert_eq!(hex::encode(mk_nfc.as_bytes()), EXPECTED_MK_HEX);
    assert_eq!(hex::encode(mk_nfd.as_bytes()), EXPECTED_MK_HEX);
    assert_eq!(hex::encode(mk_rec.as_bytes()), EXPECTED_MK_HEX);
}

#[test]
fn decrypts_libsodium_wrapped_dek_blobs_manifests_and_thumbnail() {
    let mk = unlock_with_recovery_key(VAULT_JSON, &recovery_words_7f()).unwrap();

    // Wrapped DEK
    let file_dek =
        unwrap_file_dek(&mk, GOLDEN_FILE_ID, GOLDEN_BLOB_ID, GOLDEN_WRAPPED_DEK_B64).unwrap();
    assert_eq!(hex::encode(file_dek.as_bytes()), EXPECTED_FILE_DEK_HEX);

    // 0-byte CSL1 blob
    let empty_ct = hex::decode(GOLDEN_BLOB_EMPTY_HEX).unwrap();
    let mut empty_out = Vec::new();
    let empty_len = decrypt_blob_stream(
        GOLDEN_BLOB_ID,
        &file_dek,
        &mut Cursor::new(&empty_ct),
        &mut empty_out,
    )
    .unwrap();
    assert_eq!(empty_len, 0);
    assert!(empty_out.is_empty());

    // Multi-byte CSL1 blob + BLAKE3 parity
    let small_ct = hex::decode(GOLDEN_BLOB_SMALL_HEX).unwrap();
    let mut small_out = Vec::new();
    let small_len = decrypt_blob_stream(
        GOLDEN_BLOB_ID,
        &file_dek,
        &mut Cursor::new(&small_ct),
        &mut small_out,
    )
    .unwrap();
    assert_eq!(small_len, GOLDEN_BLOB_SMALL_PLAINTEXT.len() as u64);
    assert_eq!(small_out, GOLDEN_BLOB_SMALL_PLAINTEXT);
    assert_eq!(
        blake3::hash(&small_out).to_hex().to_string(),
        blake3::hash(GOLDEN_BLOB_SMALL_PLAINTEXT)
            .to_hex()
            .to_string()
    );

    // CSM1 journal (uncompressed + GZIP)
    let csm_raw = hex::decode(GOLDEN_CSM_RAW_HEX).unwrap();
    let raw_json = decrypt_manifest_record(
        &mk,
        ManifestRecordType::Journal,
        GOLDEN_JOURNAL_KEY,
        &csm_raw,
    )
    .unwrap();
    assert_eq!(raw_json, GOLDEN_JOURNAL_JSON);

    let csm_gz = hex::decode(GOLDEN_CSM_GZ_HEX).unwrap();
    let gz_json = decrypt_manifest_record(
        &mk,
        ManifestRecordType::Journal,
        GOLDEN_JOURNAL_KEY,
        &csm_gz,
    )
    .unwrap();
    assert_eq!(gz_json, GOLDEN_JOURNAL_JSON);

    // CST1 thumbnail & derived key
    let thumb_key = derive_thumbnail_key(&file_dek).unwrap();
    assert_eq!(hex::encode(thumb_key.as_bytes()), EXPECTED_THUMB_KEY_HEX);

    let cst_thumb = hex::decode(GOLDEN_CST_THUMB_HEX).unwrap();
    let thumb_plain = decrypt_thumbnail(GOLDEN_BLOB_ID, &file_dek, &cst_thumb).unwrap();
    assert_eq!(thumb_plain.as_slice(), GOLDEN_THUMB_PLAINTEXT);
}
