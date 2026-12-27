//! Comprehensive unit and integration tests for `ciphersilo-core::crypto` (Milestone D1).

use std::io::Cursor;

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use ciphersilo_core::constants::{
    compute_chunk_byte_range, compute_encrypted_blob_size, BLOB_HEADER_SIZE_BYTES,
    ENCRYPTED_CHUNK_STRIDE_BYTES, PLAINTEXT_CHUNK_SIZE_BYTES,
};
use ciphersilo_core::crypto::{
    build_blob_header, create_vault_envelope, decrypt_blob_chunk, decrypt_blob_stream,
    decrypt_manifest_record, decrypt_thumbnail, derive_thumbnail_key, encrypt_blob_stream,
    encrypt_manifest_record, encrypt_thumbnail, entropy_to_mnemonic, evaluate_passphrase_strength,
    generate_blob_id, generate_webp_thumbnail, hkdf_sha256_derive, is_thumbnail_candidate,
    mnemonic_to_entropy, parse_vault_summary, rotate_passphrase, unlock_with_passphrase,
    unlock_with_recovery_key, unwrap_file_dek, validate_blob_header, validate_recovery_mnemonic,
    wrap_file_dek, FileDek, MasterKey, PassphraseStrength, SensitiveBytes, ThumbKey,
};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::models::ManifestRecordType;
use serde_json::Value;

const TEST_BLOB_ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_BLOB_ID: &str = "fedcba9876543210fedcba9876543210";

#[test]
fn bip39_official_trezor_vectors_and_validation() {
    // All 0x00 entropy
    let entropy_00 = [0x00u8; 32];
    let words_00 = entropy_to_mnemonic(&entropy_00).unwrap();
    assert_eq!(words_00.len(), 24);
    assert_eq!(
        words_00.join(" "),
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
    );
    assert!(validate_recovery_mnemonic(&words_00));
    assert_eq!(
        mnemonic_to_entropy(&words_00).unwrap().as_ref(),
        &entropy_00
    );

    // All 0x7F entropy
    let entropy_7f = [0x7fu8; 32];
    let words_7f = entropy_to_mnemonic(&entropy_7f).unwrap();
    assert_eq!(
        words_7f.join(" "),
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
    );
    assert_eq!(
        mnemonic_to_entropy(&words_7f).unwrap().as_ref(),
        &entropy_7f
    );

    // Whitespace and uppercase normalization
    let messy: Vec<String> = words_7f
        .iter()
        .map(|w| format!("  {} \t", w.to_ascii_uppercase()))
        .collect();
    assert!(validate_recovery_mnemonic(&messy));
    assert_eq!(mnemonic_to_entropy(&messy).unwrap().as_ref(), &entropy_7f);

    // Invalid checksum
    let mut bad_checksum = words_00.clone();
    bad_checksum[23] = "abandon".to_owned();
    assert!(!validate_recovery_mnemonic(&bad_checksum));
    assert_eq!(
        mnemonic_to_entropy(&bad_checksum),
        Err(CoreError::InvalidMnemonic)
    );

    // Wrong word count (12 words)
    assert_eq!(
        mnemonic_to_entropy(&words_00[..12]),
        Err(CoreError::InvalidMnemonic)
    );
}

#[test]
fn hkdf_sha256_rfc5869_test_vector_1() {
    let ikm = [0x0bu8; 22];
    let salt = hex::decode("000102030405060708090a0b0c").unwrap();
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
    let expected_okm =
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";

    let okm = hkdf_sha256_derive(&ikm, &salt, &info, 42).unwrap();
    assert_eq!(hex::encode(okm.as_slice()), expected_okm);

    // Empty salt MUST behave identically to 32 zero bytes per RFC 5869 Section 2.2
    let empty_salt = hkdf_sha256_derive(&ikm, &[], b"ctx", 32).unwrap();
    let zero_salt = hkdf_sha256_derive(&ikm, &[0u8; 32], b"ctx", 32).unwrap();
    assert_eq!(empty_salt.as_slice(), zero_salt.as_slice());
}

#[test]
fn vault_envelope_lifecycle_nfc_nfd_and_rotation() {
    let vault_id = "11111111-2222-4333-8444-555555555555";
    let pass_nfc = "r\u{00e9}sum\u{00e9}-vault-2026!";
    let pass_nfd = "re\u{0301}sume\u{0301}-vault-2026!";
    let created_at = 1_797_838_800_000;

    let init = create_vault_envelope(vault_id, pass_nfc, created_at).unwrap();
    assert_eq!(init.recovery_mnemonic_words.len(), 24);
    assert!(validate_recovery_mnemonic(&init.recovery_mnemonic_words));

    let summary = parse_vault_summary(&init.vault_json_utf8).unwrap();
    assert_eq!(summary, init.summary);
    assert_eq!(summary.vault_id, vault_id);
    assert_eq!(summary.created_at_epoch_ms, created_at);

    // Unlock with NFC, NFD, and 24-word recovery key
    let mk_nfc = unlock_with_passphrase(&init.vault_json_utf8, pass_nfc).unwrap();
    let mk_nfd = unlock_with_passphrase(&init.vault_json_utf8, pass_nfd).unwrap();
    let mk_rec =
        unlock_with_recovery_key(&init.vault_json_utf8, &init.recovery_mnemonic_words).unwrap();
    assert_eq!(mk_nfc.as_bytes(), init.master_key.as_bytes());
    assert_eq!(mk_nfd.as_bytes(), init.master_key.as_bytes());
    assert_eq!(mk_rec.as_bytes(), init.master_key.as_bytes());

    // Wrong passphrase and invalid mnemonic rejected
    assert_eq!(
        unlock_with_passphrase(&init.vault_json_utf8, "wrong-passphrase"),
        Err(CoreError::WrongPassphraseOrKey)
    );
    let mut bad_words = init.recovery_mnemonic_words.clone();
    bad_words[0] = "notaword".to_owned();
    assert_eq!(
        unlock_with_recovery_key(&init.vault_json_utf8, &bad_words),
        Err(CoreError::InvalidMnemonic)
    );

    // Wrap a file DEK before rotation
    let file_dek = FileDek::generate();
    let wrapped_dek = wrap_file_dek(&init.master_key, "file-1", TEST_BLOB_ID, &file_dek).unwrap();

    // Rotate passphrase
    let orig_json: Value = serde_json::from_str(&init.vault_json_utf8).unwrap();
    let rotated_json_str = rotate_passphrase(
        &init.vault_json_utf8,
        &init.master_key,
        "new-strong-Pass#99",
    )
    .unwrap();
    let rotated_json: Value = serde_json::from_str(&rotated_json_str).unwrap();

    assert_eq!(rotated_json["vaultId"], orig_json["vaultId"]);
    assert_eq!(
        rotated_json["createdAtEpochMs"],
        orig_json["createdAtEpochMs"]
    );
    assert_eq!(rotated_json["recoveryWrap"], orig_json["recoveryWrap"]);
    assert_ne!(
        rotated_json["kdf"]["saltBase64"],
        orig_json["kdf"]["saltBase64"]
    );

    // Old passphrase fails, new passphrase and recovery key succeed with identical MK
    assert_eq!(
        unlock_with_passphrase(&rotated_json_str, pass_nfc),
        Err(CoreError::WrongPassphraseOrKey)
    );
    let mk_new = unlock_with_passphrase(&rotated_json_str, "new-strong-Pass#99").unwrap();
    let mk_rec_after =
        unlock_with_recovery_key(&rotated_json_str, &init.recovery_mnemonic_words).unwrap();
    assert_eq!(mk_new.as_bytes(), init.master_key.as_bytes());
    assert_eq!(mk_rec_after.as_bytes(), init.master_key.as_bytes());

    // Previously wrapped DEK still unwraps cleanly after rotation
    let unwrapped_after = unwrap_file_dek(&mk_new, "file-1", TEST_BLOB_ID, &wrapped_dek).unwrap();
    assert_eq!(unwrapped_after.as_bytes(), file_dek.as_bytes());
}

#[test]
fn strict_vault_json_validation_rejects_invalid_envelopes() {
    let base = create_vault_envelope("v-strict", "passphrase-123", 1_000).unwrap();
    let base_val: Value = serde_json::from_str(&base.vault_json_utf8).unwrap();

    // Unknown field
    let mut v = base_val.clone();
    v["unexpected"] = Value::Bool(true);
    assert_eq!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::MalformedHeader)
    );

    // Unsupported version
    let mut v = base_val.clone();
    v["version"] = Value::from(2);
    assert_eq!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::UnsupportedVaultVersion(2))
    );

    // Wrong cipherSuite
    let mut v = base_val.clone();
    v["cipherSuite"] = Value::from("aes-gcm-v1");
    assert_eq!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::MalformedHeader)
    );

    // Wrong chunkSizeBytes
    let mut v = base_val.clone();
    v["chunkSizeBytes"] = Value::from(1024);
    assert_eq!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::MalformedHeader)
    );

    // Non-multiple-of-1024 memLimitBytes
    let mut v = base_val.clone();
    v["kdf"]["memLimitBytes"] = Value::from(67_108_865);
    assert!(matches!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::InvalidArgon2Params(_))
    ));

    // Wrong kdf algorithm
    let mut v = base_val.clone();
    v["kdf"]["algorithm"] = Value::from("argon2i13");
    assert!(matches!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::InvalidArgon2Params(_))
    ));

    // Wrong kdf parallelism
    let mut v = base_val.clone();
    v["kdf"]["parallelism"] = Value::from(2);
    assert!(matches!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::InvalidArgon2Params(_))
    ));

    // Bad Base64 length for salt / nonce / ciphertext
    let mut v = base_val.clone();
    v["kdf"]["saltBase64"] = Value::from(BASE64_STANDARD.encode([0u8; 15]));
    assert_eq!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::MalformedHeader)
    );
    let mut v = base_val.clone();
    v["passphraseWrap"]["nonceBase64"] = Value::from(BASE64_STANDARD.encode([0u8; 23]));
    assert_eq!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::MalformedHeader)
    );
    let mut v = base_val.clone();
    v["passphraseWrap"]["ciphertextBase64"] = Value::from(BASE64_STANDARD.encode([0u8; 47]));
    assert_eq!(
        parse_vault_summary(&v.to_string()),
        Err(CoreError::MalformedHeader)
    );

    // Wrong recoveryWrap.kdf on recovery unlock
    let mut v = base_val;
    v["recoveryWrap"]["kdf"] = Value::from("unknown-kdf-v0");
    assert_eq!(
        unlock_with_recovery_key(&v.to_string(), &base.recovery_mnemonic_words),
        Err(CoreError::MalformedHeader)
    );
}

#[test]
fn file_dek_wrap_unwrap_and_ad_binding() {
    let mk = MasterKey::generate();
    let dek = FileDek::generate();
    let wrapped = wrap_file_dek(&mk, "file-a", TEST_BLOB_ID, &dek).unwrap();
    assert_eq!(BASE64_STANDARD.decode(&wrapped).unwrap().len(), 72);

    let unwrapped = unwrap_file_dek(&mk, "file-a", TEST_BLOB_ID, &wrapped).unwrap();
    assert_eq!(unwrapped.as_bytes(), dek.as_bytes());

    // Cross-fileId swap rejected
    assert_eq!(
        unwrap_file_dek(&mk, "file-b", TEST_BLOB_ID, &wrapped),
        Err(CoreError::AuthenticationFailed)
    );
    // Cross-blobId swap rejected
    assert_eq!(
        unwrap_file_dek(&mk, "file-a", OTHER_BLOB_ID, &wrapped),
        Err(CoreError::AuthenticationFailed)
    );
    // Wrong decoded length rejected
    assert_eq!(
        unwrap_file_dek(
            &mk,
            "file-a",
            TEST_BLOB_ID,
            &BASE64_STANDARD.encode([0u8; 71])
        ),
        Err(CoreError::MalformedHeader)
    );
}

#[test]
fn blob_streaming_round_trip_and_seek_decrypt() {
    let chunk_size = PLAINTEXT_CHUNK_SIZE_BYTES as usize;
    let sizes = [0usize, 1, chunk_size, chunk_size + 1, 2 * chunk_size + 100];

    for size in sizes {
        let blob_id = generate_blob_id().unwrap();
        let file_dek = FileDek::generate();
        let plaintext: Vec<u8> = (0..size)
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect();

        let mut ciphertext = Vec::new();
        let enc_res = encrypt_blob_stream(
            &blob_id,
            &file_dek,
            &mut Cursor::new(&plaintext),
            &mut ciphertext,
        )
        .unwrap();

        assert_eq!(enc_res.blob_id, blob_id);
        assert_eq!(enc_res.plain_size_bytes, size as u64);
        assert_eq!(
            enc_res.encrypted_size_bytes,
            compute_encrypted_blob_size(size as u64).unwrap()
        );
        assert_eq!(ciphertext.len() as u64, enc_res.encrypted_size_bytes);
        assert_eq!(
            enc_res.blake3_hash_hex,
            blake3::hash(&plaintext).to_hex().to_string()
        );

        let mut decrypted = Vec::new();
        let dec_len = decrypt_blob_stream(
            &blob_id,
            &file_dek,
            &mut Cursor::new(&ciphertext),
            &mut decrypted,
        )
        .unwrap();
        assert_eq!(dec_len, size as u64);
        assert_eq!(decrypted, plaintext);

        // Random-access chunk decrypt verification
        let header = &ciphertext[..BLOB_HEADER_SIZE_BYTES];
        let total_chunks = u64::from(enc_res.chunk_count);
        for chunk_idx in 0..total_chunks {
            let range = compute_chunk_byte_range(chunk_idx, ciphertext.len() as u64).unwrap();
            let enc_chunk =
                &ciphertext[range.start_inclusive as usize..=range.end_inclusive as usize];
            let is_final = chunk_idx == total_chunks - 1;

            let plain_chunk =
                decrypt_blob_chunk(header, &blob_id, &file_dek, chunk_idx, is_final, enc_chunk)
                    .unwrap();
            let plain_start = (chunk_idx as usize) * chunk_size;
            let plain_end = (plain_start + chunk_size).min(size);
            assert_eq!(plain_chunk.as_slice(), &plaintext[plain_start..plain_end]);

            // Wrong is_final flag rejected
            assert_eq!(
                decrypt_blob_chunk(header, &blob_id, &file_dek, chunk_idx, !is_final, enc_chunk),
                Err(CoreError::AuthenticationFailed)
            );
            // Wrong chunk_index rejected
            assert_eq!(
                decrypt_blob_chunk(
                    header,
                    &blob_id,
                    &file_dek,
                    chunk_idx + 1,
                    is_final,
                    enc_chunk
                ),
                Err(CoreError::AuthenticationFailed)
            );
        }
    }
}

#[test]
fn blob_tamper_truncation_and_trailing_byte_rejection() {
    let raw_id: [u8; 16] = hex::decode(TEST_BLOB_ID).unwrap().try_into().unwrap();
    let valid_header = build_blob_header(&raw_id);
    assert!(validate_blob_header(&valid_header, &raw_id));

    // Mutate magic, version, suite, chunkSize, blobId, reserved byte
    for offset in [0, 4, 5, 6, 10, 26, 31] {
        let mut bad = valid_header;
        bad[offset] ^= 0x01;
        assert!(!validate_blob_header(&bad, &raw_id));
    }

    let file_dek = FileDek::generate();
    let plaintext = vec![0x42u8; 1024];
    let mut ct = Vec::new();
    encrypt_blob_stream(
        TEST_BLOB_ID,
        &file_dek,
        &mut Cursor::new(&plaintext),
        &mut ct,
    )
    .unwrap();

    // Non-zero reserved byte fails stream decrypt
    let mut bad_reserved = ct.clone();
    bad_reserved[31] = 0x01;
    assert_eq!(
        decrypt_blob_stream(
            TEST_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&bad_reserved),
            &mut Vec::new()
        ),
        Err(CoreError::MalformedHeader)
    );

    // Wrong expected blobId rejected
    assert_eq!(
        decrypt_blob_stream(
            OTHER_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&ct),
            &mut Vec::new()
        ),
        Err(CoreError::MalformedHeader)
    );

    // Flipped ciphertext/tag byte rejected
    let mut flipped = ct.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x80;
    assert_eq!(
        decrypt_blob_stream(
            TEST_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&flipped),
            &mut Vec::new()
        ),
        Err(CoreError::AuthenticationFailed)
    );

    // Truncated mid-header & mid-tag
    assert_eq!(
        decrypt_blob_stream(
            TEST_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&ct[..16]),
            &mut Vec::new()
        ),
        Err(CoreError::UnexpectedTruncation)
    );
    assert_eq!(
        decrypt_blob_stream(
            TEST_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&ct[..40]),
            &mut Vec::new()
        ),
        Err(CoreError::UnexpectedTruncation)
    );

    // Trailing byte after final chunk (short final chunk)
    let mut trailing = ct.clone();
    trailing.push(0x00);
    assert_eq!(
        decrypt_blob_stream(
            TEST_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&trailing),
            &mut Vec::new()
        ),
        Err(CoreError::AuthenticationFailed)
    );

    // Exact 4 MiB + 1 byte (2 chunks): test exact boundary truncation and trailing byte
    let large_plain = vec![0x55u8; PLAINTEXT_CHUNK_SIZE_BYTES as usize + 1];
    let mut large_ct = Vec::new();
    encrypt_blob_stream(
        TEST_BLOB_ID,
        &file_dek,
        &mut Cursor::new(&large_plain),
        &mut large_ct,
    )
    .unwrap();
    let boundary = BLOB_HEADER_SIZE_BYTES + ENCRYPTED_CHUNK_STRIDE_BYTES as usize;
    assert_eq!(
        decrypt_blob_stream(
            TEST_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&large_ct[..boundary]),
            &mut Vec::new()
        ),
        Err(CoreError::UnexpectedTruncation)
    );

    // Trailing byte after exact 4 MiB single-chunk blob
    let exact_plain = vec![0x33u8; PLAINTEXT_CHUNK_SIZE_BYTES as usize];
    let mut exact_ct = Vec::new();
    encrypt_blob_stream(
        TEST_BLOB_ID,
        &file_dek,
        &mut Cursor::new(&exact_plain),
        &mut exact_ct,
    )
    .unwrap();
    exact_ct.push(0xAA);
    assert_eq!(
        decrypt_blob_stream(
            TEST_BLOB_ID,
            &file_dek,
            &mut Cursor::new(&exact_ct),
            &mut Vec::new()
        ),
        Err(CoreError::AuthenticationFailed)
    );
}

#[test]
fn manifest_csm1_round_trip_and_tamper_checks() {
    let mk = MasterKey::generate();
    let cases = [
        (
            ManifestRecordType::Snapshot,
            "manifests/snapshots/1797838800000-dev1.enc",
        ),
        (
            ManifestRecordType::Journal,
            "manifests/journals/dev1/000000000001.enc",
        ),
        (ManifestRecordType::DeviceProfile, "devices/dev1.enc"),
    ];
    let payload = r#"{"ok":true,"note":"CipherSilo manifest test payload"}"#;

    for (rec_type, key) in cases {
        for compress in [false, true] {
            let env = encrypt_manifest_record(&mk, rec_type, key, payload, compress).unwrap();
            assert_eq!(&env[0..4], b"CSM1");
            assert_eq!(env[5], rec_type.wire_byte());
            assert_eq!(env[6], u8::from(compress));

            let dec = decrypt_manifest_record(&mk, rec_type, key, &env).unwrap();
            assert_eq!(dec, payload);

            // Cross-key substitution rejected
            assert_eq!(
                decrypt_manifest_record(&mk, rec_type, "other/key.enc", &env),
                Err(CoreError::AuthenticationFailed)
            );

            // Wrong record type rejected
            let other_type = if rec_type == ManifestRecordType::Journal {
                ManifestRecordType::Snapshot
            } else {
                ManifestRecordType::Journal
            };
            assert_eq!(
                decrypt_manifest_record(&mk, other_type, key, &env),
                Err(CoreError::MalformedHeader)
            );

            // Tampered ciphertext rejected (before gunzip!)
            let mut tampered = env.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert_eq!(
                decrypt_manifest_record(&mk, rec_type, key, &tampered),
                Err(CoreError::AuthenticationFailed)
            );
        }
    }
}

#[test]
fn thumbnail_cst1_round_trip_and_isolation() {
    let file_dek = FileDek::generate();
    let thumb_key = derive_thumbnail_key(&file_dek).unwrap();
    assert_ne!(thumb_key.as_bytes(), file_dek.as_bytes());

    let webp = b"RIFF\x10\x00\x00\x00WEBPVP8 mock-webp-bytes";
    let enc = encrypt_thumbnail(TEST_BLOB_ID, &file_dek, webp).unwrap();
    assert_eq!(&enc[0..4], b"CST1");

    let dec = decrypt_thumbnail(TEST_BLOB_ID, &file_dek, &enc).unwrap();
    assert_eq!(dec.as_slice(), webp);

    // Cross-blobId rejected
    assert_eq!(
        decrypt_thumbnail(OTHER_BLOB_ID, &file_dek, &enc),
        Err(CoreError::AuthenticationFailed)
    );

    // Tampered ciphertext rejected
    let mut tampered = enc.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x40;
    assert_eq!(
        decrypt_thumbnail(TEST_BLOB_ID, &file_dek, &tampered),
        Err(CoreError::AuthenticationFailed)
    );
}

#[test]
fn secret_types_redact_debug_output() {
    let mk = MasterKey::from_bytes([0xab; 32]);
    let dek = FileDek::from_bytes([0xcd; 32]);
    let thumb = ThumbKey::from_bytes([0xef; 32]);
    let sens = SensitiveBytes::from_bytes(b"TOP_SECRET_BYTES".to_vec());

    assert!(!format!("{mk:?}").contains("ab"));
    assert!(!format!("{dek:?}").contains("cd"));
    assert!(!format!("{thumb:?}").contains("ef"));
    assert!(!format!("{sens:?}").contains("TOP_SECRET_BYTES"));
    assert!(format!("{mk:?}").contains("<redacted>"));
    assert!(format!("{dek:?}").contains("<redacted>"));
    assert!(format!("{thumb:?}").contains("<redacted>"));
    assert!(format!("{sens:?}").contains("<redacted>"));
    assert_eq!(sens.len(), 16);
    assert!(!sens.is_empty());

    let init = create_vault_envelope("dbg-vault", "Passphrase#1234", 1).unwrap();
    let init_dbg = format!("{init:?}");
    let expected_init_dbg = format!(
        "VaultInitializationResult {{ summary: {:?}, master_key: \"<redacted>\", recovery_mnemonic_words: \"<redacted>\" }}",
        init.summary
    );
    assert_eq!(init_dbg, expected_init_dbg);
}

#[test]
fn passphrase_strength_classification() {
    assert_eq!(
        evaluate_passphrase_strength("abc"),
        PassphraseStrength::Weak
    );
    assert_eq!(
        evaluate_passphrase_strength("password"),
        PassphraseStrength::Weak
    );
    assert_eq!(
        evaluate_passphrase_strength("Password1"),
        PassphraseStrength::Fair
    );
    assert_eq!(
        evaluate_passphrase_strength("Long-Passphrase-2026"),
        PassphraseStrength::VeryStrong
    );
    assert_eq!(
        evaluate_passphrase_strength("my very long passphrase words"),
        PassphraseStrength::Strong
    );
}

#[test]
fn generate_webp_thumbnail_resizes_rgba_png_honors_exif_and_round_trips_cst1() {
    use std::path::Path;

    assert!(is_thumbnail_candidate(Path::new("photo.HEIC"), ""));
    assert!(is_thumbnail_candidate(
        Path::new("clip.unknown"),
        "video/mp4"
    ));
    assert!(!is_thumbnail_candidate(
        Path::new("report.pdf"),
        "application/pdf"
    ));

    let temp = tempfile::TempDir::new().unwrap();

    // 1. Synthetic 600x400 RGBA gradient PNG -> WebP <= 256px preserving aspect ratio
    let png_path = temp.path().join("gradient.png");
    let mut img_buf = image::RgbaImage::new(600, 400);
    for (x, y, pixel) in img_buf.enumerate_pixels_mut() {
        *pixel = image::Rgba([(x % 256) as u8, (y % 256) as u8, 129, 255]);
    }
    img_buf.save(&png_path).unwrap();

    let webp_bytes = generate_webp_thumbnail(&png_path, "image/png").unwrap();
    assert!(webp_bytes.len() >= 12);
    assert_eq!(&webp_bytes[0..4], b"RIFF");
    assert_eq!(&webp_bytes[8..12], b"WEBP");

    let decoded = image::load_from_memory(&webp_bytes).unwrap();
    assert_eq!(decoded.width(), 256);
    assert!(decoded.height() == 170 || decoded.height() == 171);

    // 2. Synthetic 400x200 JPEG with EXIF Orientation=6 (rotate 90 CW -> portrait 128x256)
    let raw_jpg_path = temp.path().join("raw.jpg");
    let mut rgb_buf = image::RgbImage::new(400, 200);
    for (x, y, pixel) in rgb_buf.enumerate_pixels_mut() {
        *pixel = image::Rgb([(x % 256) as u8, (y % 256) as u8, 80]);
    }
    rgb_buf.save(&raw_jpg_path).unwrap();
    let raw_jpg = std::fs::read(&raw_jpg_path).unwrap();
    assert_eq!(&raw_jpg[0..2], &[0xFF, 0xD8]);

    // Minimal APP1 EXIF segment (TIFF little-endian, 1 IFD0 entry: Orientation tag 0x0112 = 6)
    let mut exif_payload = Vec::new();
    exif_payload.extend_from_slice(b"Exif\0\0");
    exif_payload.extend_from_slice(b"II"); // little-endian
    exif_payload.extend_from_slice(&42u16.to_le_bytes());
    exif_payload.extend_from_slice(&8u32.to_le_bytes()); // offset to IFD0
    exif_payload.extend_from_slice(&1u16.to_le_bytes()); // 1 entry
    exif_payload.extend_from_slice(&0x0112u16.to_le_bytes()); // Orientation
    exif_payload.extend_from_slice(&3u16.to_le_bytes()); // SHORT
    exif_payload.extend_from_slice(&1u32.to_le_bytes()); // count
    exif_payload.extend_from_slice(&6u16.to_le_bytes()); // Rotate 90 CW
    exif_payload.extend_from_slice(&0u16.to_le_bytes()); // padding
    exif_payload.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0

    let mut exif_jpg = Vec::with_capacity(raw_jpg.len() + exif_payload.len() + 4);
    exif_jpg.extend_from_slice(&raw_jpg[0..2]); // SOI
    exif_jpg.extend_from_slice(&[0xFF, 0xE1]); // APP1 marker
    exif_jpg.extend_from_slice(&((exif_payload.len() + 2) as u16).to_be_bytes());
    exif_jpg.extend_from_slice(&exif_payload);
    exif_jpg.extend_from_slice(&raw_jpg[2..]);

    let exif_jpg_path = temp.path().join("rotated.jpg");
    std::fs::write(&exif_jpg_path, &exif_jpg).unwrap();

    let rot_webp = generate_webp_thumbnail(&exif_jpg_path, "image/jpeg").unwrap();
    let rot_dec = image::load_from_memory(&rot_webp).unwrap();
    assert_eq!(rot_dec.width(), 128);
    assert_eq!(rot_dec.height(), 256);

    // 3. CST1 encryption round-trip and key/nonce independence from blob chunk 0
    let file_dek = FileDek::generate();
    let thumb_key = derive_thumbnail_key(&file_dek).unwrap();
    assert_ne!(thumb_key.as_bytes(), file_dek.as_bytes());

    let enc_thumb = encrypt_thumbnail(TEST_BLOB_ID, &file_dek, &webp_bytes).unwrap();
    assert_eq!(&enc_thumb[0..4], b"CST1");
    assert_eq!(enc_thumb[4], 0x01);
    assert_eq!(enc_thumb[5], 0x01);
    let thumb_nonce = &enc_thumb[6..30];

    let mut enc_blob = Vec::new();
    encrypt_blob_stream(
        TEST_BLOB_ID,
        &file_dek,
        &mut Cursor::new(&webp_bytes),
        &mut enc_blob,
    )
    .unwrap();
    let blob_nonce_prefix = &enc_blob[10..26];
    assert_ne!(&thumb_nonce[..16], blob_nonce_prefix);

    let dec_thumb = decrypt_thumbnail(TEST_BLOB_ID, &file_dek, &enc_thumb).unwrap();
    assert_eq!(dec_thumb.as_slice(), webp_bytes.as_slice());
}
