//! Parity tests verifying frozen constants, object key layout, chunk math, and wire JSON
//! compatibility against `caleb-ms/ciphersilo` (`ad855ce317744f00fc8d7325b096396b040e2ed0`).

use std::collections::BTreeSet;

use ciphersilo_core::constants::{
    blob_object_key, compute_chunk_byte_range, compute_chunk_count, compute_encrypted_blob_size,
    device_profile_object_key, file_dek_ad, is_valid_blob_id, journal_object_key,
    passphrase_wrap_ad, recovery_kek_info, recovery_wrap_ad, should_use_single_put,
    snapshot_object_key, thumb_ad, thumb_object_key, ARGON2_ALGORITHM, ARGON2_MEM_LIMIT_BYTES,
    ARGON2_MEM_LIMIT_KIB, ARGON2_OPS_LIMIT, ARGON2_PARALLELISM, BLOB_HEADER_SIZE_BYTES, BLOB_MAGIC,
    CIPHER_SUITE_BYTE, CIPHER_SUITE_ID, ENCRYPTED_CHUNK_STRIDE_BYTES, MANIFEST_HEADER_SIZE_BYTES,
    MANIFEST_MAGIC, MULTIPART_CHUNKS_PER_PART, PLAINTEXT_CHUNK_SIZE_BYTES, POLY1305_TAG_SIZE_BYTES,
    RECOVERY_KDF_ID, S3_MULTIPART_MIN_PART_BYTES, SINGLE_PUT_MAX_ENCRYPTED_BYTES,
    THUMB_HEADER_SIZE_BYTES, THUMB_HKDF_INFO, THUMB_MAGIC, VAULT_FORMAT_VERSION,
    VAULT_FORMAT_VERSION_BYTE,
};
use ciphersilo_core::error::CoreError;
use ciphersilo_core::models::{
    AddressingStyle, BucketConfig, ByteRange, DeviceProfileDto, JournalBatchDto, JournalOpDto,
    ManifestRecordType, ProviderPreset, StorageCredentials, VaultEnvelopeDto, VaultSnapshotDto,
};
use serde_json::Value;

#[test]
fn frozen_constants_match_android_spec() {
    assert_eq!(VAULT_FORMAT_VERSION, 1);
    assert_eq!(VAULT_FORMAT_VERSION_BYTE, 0x01);
    assert_eq!(CIPHER_SUITE_ID, "xchacha20poly1305-argon2id-blake3-v1");
    assert_eq!(CIPHER_SUITE_BYTE, 0x01);
    assert_eq!(&BLOB_MAGIC, b"CSL1");
    assert_eq!(&MANIFEST_MAGIC, b"CSM1");
    assert_eq!(&THUMB_MAGIC, b"CST1");
    assert_eq!(BLOB_HEADER_SIZE_BYTES, 32);
    assert_eq!(MANIFEST_HEADER_SIZE_BYTES, 31);
    assert_eq!(THUMB_HEADER_SIZE_BYTES, 30);
    assert_eq!(PLAINTEXT_CHUNK_SIZE_BYTES, 4_194_304);
    assert_eq!(ENCRYPTED_CHUNK_STRIDE_BYTES, 4_194_320);
    assert_eq!(POLY1305_TAG_SIZE_BYTES, 16);
    assert_eq!(SINGLE_PUT_MAX_ENCRYPTED_BYTES, 8_388_672);
    assert_eq!(S3_MULTIPART_MIN_PART_BYTES, 5_242_880);
    assert_eq!(MULTIPART_CHUNKS_PER_PART, 2);
    assert_eq!(ARGON2_ALGORITHM, "argon2id13");
    assert_eq!(ARGON2_OPS_LIMIT, 3);
    assert_eq!(ARGON2_MEM_LIMIT_BYTES, 67_108_864);
    assert_eq!(ARGON2_MEM_LIMIT_KIB, 65_536);
    assert_eq!(
        u64::from(ARGON2_MEM_LIMIT_KIB) * 1024,
        ARGON2_MEM_LIMIT_BYTES
    );
    assert_eq!(ARGON2_PARALLELISM, 1);
    assert_eq!(RECOVERY_KDF_ID, "hkdf-sha256-bip39-entropy-v1");
    assert_eq!(THUMB_HKDF_INFO, "ciphersilo-thumb-v1");
}

#[test]
fn chunk_math_and_upload_strategy_match_android() {
    let four_mib = u64::from(PLAINTEXT_CHUNK_SIZE_BYTES);
    let eight_mib = 2 * four_mib;

    assert_eq!(compute_chunk_count(0), Ok(1));
    assert_eq!(compute_encrypted_blob_size(0), Ok(48));

    assert_eq!(compute_chunk_count(1), Ok(1));
    assert_eq!(compute_encrypted_blob_size(1), Ok(49));

    assert_eq!(compute_chunk_count(four_mib), Ok(1));
    assert_eq!(compute_encrypted_blob_size(four_mib), Ok(4_194_352));

    assert_eq!(compute_chunk_count(four_mib + 1), Ok(2));
    assert_eq!(compute_encrypted_blob_size(four_mib + 1), Ok(4_194_369));

    let enc_eight_mib = compute_encrypted_blob_size(eight_mib).unwrap();
    assert_eq!(enc_eight_mib, SINGLE_PUT_MAX_ENCRYPTED_BYTES);
    assert_eq!(should_use_single_put(enc_eight_mib), Ok(true));

    let enc_over_eight_mib = compute_encrypted_blob_size(eight_mib + 1).unwrap();
    assert_eq!(should_use_single_put(enc_over_eight_mib), Ok(false));

    assert_eq!(
        should_use_single_put(47),
        Err(CoreError::InvalidEncryptedSize(47))
    );
}

#[test]
fn chunk_byte_ranges_match_android() {
    assert_eq!(
        compute_chunk_byte_range(0, 48),
        Ok(ByteRange {
            start_inclusive: 32,
            end_inclusive: 47,
        })
    );
    assert_eq!(
        compute_chunk_byte_range(1, 48),
        Err(CoreError::ChunkIndexOutOfBounds {
            chunk_index: 1,
            total_size: 48,
        })
    );

    let two_chunk_total = compute_encrypted_blob_size(4_194_304 + 100).unwrap();
    assert_eq!(
        compute_chunk_byte_range(0, two_chunk_total),
        Ok(ByteRange {
            start_inclusive: 32,
            end_inclusive: 4_194_351,
        })
    );
    assert_eq!(
        compute_chunk_byte_range(1, two_chunk_total),
        Ok(ByteRange {
            start_inclusive: 4_194_352,
            end_inclusive: two_chunk_total - 1,
        })
    );
}

#[test]
fn object_keys_and_ad_strings_match_android() {
    let valid_id = "0123456789abcdef0123456789abcdef";
    assert!(is_valid_blob_id(valid_id));
    assert!(!is_valid_blob_id("0123456789ABCDEF0123456789abcdef"));
    assert!(!is_valid_blob_id("too-short"));

    assert_eq!(
        blob_object_key(valid_id),
        Ok(format!("blobs/01/{valid_id}.enc"))
    );
    assert_eq!(
        thumb_object_key(valid_id),
        Ok(format!("thumbs/01/{valid_id}.enc"))
    );
    assert_eq!(blob_object_key("bad"), Err(CoreError::InvalidBlobId));

    assert_eq!(
        journal_object_key("dev-1", 42),
        Ok("manifests/journals/dev-1/000000000042.enc".to_owned())
    );
    assert_eq!(
        snapshot_object_key(1_797_838_800_000, "dev-1"),
        Ok("manifests/snapshots/1797838800000-dev-1.enc".to_owned())
    );
    assert_eq!(
        device_profile_object_key("dev-1"),
        Ok("devices/dev-1.enc".to_owned())
    );
    assert_eq!(
        journal_object_key("bad/id", 1),
        Err(CoreError::InvalidDeviceId)
    );
    assert_eq!(
        device_profile_object_key("   "),
        Err(CoreError::InvalidDeviceId)
    );

    assert_eq!(
        passphrase_wrap_ad("vault-1"),
        b"ciphersilo:v1:mk-wrap:passphrase:vault-1"
    );
    assert_eq!(
        recovery_wrap_ad("vault-1"),
        b"ciphersilo:v1:mk-wrap:recovery:vault-1"
    );
    assert_eq!(
        recovery_kek_info("vault-1"),
        b"ciphersilo:v1:recovery-kek:vault-1"
    );
    assert_eq!(
        file_dek_ad("file-1", valid_id),
        format!("ciphersilo:v1:dek:file-1:{valid_id}").into_bytes()
    );
    assert_eq!(
        thumb_ad(valid_id),
        format!("ciphersilo:v1:thumb:{valid_id}").into_bytes()
    );
}

#[test]
fn manifest_record_types_round_trip() {
    assert_eq!(ManifestRecordType::Snapshot.wire_byte(), 0x01);
    assert_eq!(ManifestRecordType::Journal.wire_byte(), 0x02);
    assert_eq!(ManifestRecordType::DeviceProfile.wire_byte(), 0x03);
    assert_eq!(
        ManifestRecordType::from_wire_byte(0x02),
        Ok(ManifestRecordType::Journal)
    );
    assert_eq!(
        ManifestRecordType::from_wire_byte(0x99),
        Err(CoreError::UnknownRecordType(0x99))
    );
}

#[test]
fn vault_envelope_json_emits_exact_keys() {
    let raw = r#"{
        "version": 1,
        "vaultId": "550e8400-e29b-41d4-a716-446655440000",
        "cipherSuite": "xchacha20poly1305-argon2id-blake3-v1",
        "chunkSizeBytes": 4194304,
        "createdAtEpochMs": 1797838800000,
        "kdf": {
            "algorithm": "argon2id13",
            "opsLimit": 3,
            "memLimitBytes": 67108864,
            "parallelism": 1,
            "saltBase64": "AAAAAAAAAAAAAAAAAAAAAA=="
        },
        "passphraseWrap": {
            "nonceBase64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "ciphertextBase64": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        },
        "recoveryWrap": {
            "kdf": "hkdf-sha256-bip39-entropy-v1",
            "saltBase64": "CCCCCCCCCCCCCCCCCCCCCC==",
            "nonceBase64": "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
            "ciphertextBase64": "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
        }
    }"#;

    let dto: VaultEnvelopeDto = serde_json::from_str(raw).unwrap();
    let reencoded: Value = serde_json::to_value(&dto).unwrap();
    let top_keys: BTreeSet<&str> = reencoded
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let expected_top: BTreeSet<&str> = [
        "version",
        "vaultId",
        "cipherSuite",
        "chunkSizeBytes",
        "createdAtEpochMs",
        "kdf",
        "passphraseWrap",
        "recoveryWrap",
    ]
    .into_iter()
    .collect();
    assert_eq!(top_keys, expected_top);

    let kdf_keys: BTreeSet<&str> = reencoded["kdf"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        kdf_keys,
        [
            "algorithm",
            "opsLimit",
            "memLimitBytes",
            "parallelism",
            "saltBase64"
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn journal_batch_wire_compatibility_and_unknown_fields() {
    let android_json = r#"{
        "version": 1,
        "deviceId": "android-1",
        "seq": 7,
        "createdAtEpochMs": 1797838800123,
        "futureTopField": true,
        "ops": [
            {
                "type": "folder",
                "entityId": "root",
                "parentId": null,
                "name": "Main",
                "isMainRoot": true,
                "createdAtEpochMs": 1000,
                "updatedAtEpochMs": 1000,
                "isDeleted": false,
                "modifiedByDeviceId": "android-1"
            },
            {
                "type": "file",
                "entityId": "file-1",
                "folderId": "root",
                "blobId": "0123456789abcdef0123456789abcdef",
                "encryptedDekBase64": "AAAA",
                "displayName": "photo.jpg",
                "mimeType": "image/jpeg",
                "plainSizeBytes": 1234,
                "encryptedSizeBytes": 1282,
                "chunkSizeBytes": 4194304,
                "contentHashHex": "abcd",
                "originalCreatedAtEpochMs": 1000,
                "updatedAtEpochMs": 2000,
                "isDeleted": false,
                "modifiedByDeviceId": "android-1",
                "unknownOpField": "ignored"
            }
        ]
    }"#;

    let batch: JournalBatchDto = serde_json::from_str(android_json).unwrap();
    assert_eq!(batch.version, 1);
    assert_eq!(batch.seq, 7);
    assert_eq!(batch.ops.len(), 2);

    match &batch.ops[0] {
        JournalOpDto::UpsertFolder(f) => {
            assert!(f.is_main_root);
            assert!(!f.has_thumbnail);
            assert_eq!(f.thumb_encrypted_size_bytes, None);
        }
        JournalOpDto::UpsertFile(_) => panic!("expected folder op"),
    }
    match &batch.ops[1] {
        JournalOpDto::UpsertFile(f) => {
            assert_eq!(f.display_name, "photo.jpg");
            assert!(!f.has_thumbnail);
        }
        JournalOpDto::UpsertFolder(_) => panic!("expected file op"),
    }

    let reencoded = serde_json::to_value(&batch).unwrap();
    assert_eq!(reencoded["ops"][0]["type"], "folder");
    assert_eq!(reencoded["ops"][1]["type"], "file");
}

#[test]
fn snapshot_dto_omits_type_discriminator() {
    let raw = r#"{
        "version": 1,
        "snapshotId": "1797838800000-android-1",
        "createdAtEpochMs": 1797838800000,
        "createdByDeviceId": "android-1",
        "watermarks": { "android-1": 7 },
        "folders": [
            {
                "entityId": "root",
                "parentId": null,
                "name": "Main",
                "isMainRoot": true,
                "createdAtEpochMs": 1000,
                "updatedAtEpochMs": 1000,
                "isDeleted": false,
                "modifiedByDeviceId": "android-1"
            }
        ],
        "files": []
    }"#;

    let snap: VaultSnapshotDto = serde_json::from_str(raw).unwrap();
    let reencoded = serde_json::to_value(&snap).unwrap();
    assert!(reencoded["folders"][0].get("type").is_none());
    assert_eq!(reencoded["watermarks"]["android-1"], 7);
}

#[test]
fn device_profile_defaults_and_linux_platform() {
    let minimal = r#"{
        "deviceId": "android-1",
        "friendlyName": "Pixel",
        "appVersion": "1.0.1",
        "lastSyncEpochMs": 1797838800000
    }"#;
    let parsed: DeviceProfileDto = serde_json::from_str(minimal).unwrap();
    assert_eq!(parsed.platform, "Android");
    assert_eq!(parsed.total_class_a_ops, 0);
    assert_eq!(parsed.total_class_b_ops, 0);
    assert_eq!(parsed.first_connected_at_epoch_ms, 0);

    let linux = DeviceProfileDto {
        platform: "Linux".to_owned(),
        ..parsed
    };
    let encoded = serde_json::to_value(&linux).unwrap();
    assert_eq!(encoded["platform"], "Linux");
    assert_eq!(encoded["totalClassAOps"], 0);
    assert_eq!(encoded["totalClassBOps"], 0);
}

#[test]
fn credentials_and_bucket_config_redact_secrets_in_debug() {
    let creds = StorageCredentials {
        access_key_id: "SUPER_SECRET_KEY_ID".to_owned(),
        secret_access_key: "SUPER_SECRET_ACCESS_KEY".to_owned(),
        session_token: Some("SUPER_SECRET_TOKEN".to_owned()),
    };
    let cfg = BucketConfig {
        preset: ProviderPreset::CloudflareR2,
        endpoint_url: "https://acct.r2.cloudflarestorage.com".to_owned(),
        bucket_name: "my-vault".to_owned(),
        region: "auto".to_owned(),
        addressing_style: AddressingStyle::PathStyle,
        credentials: creds.clone(),
    };

    let creds_dbg = format!("{creds:?}");
    let cfg_dbg = format!("{cfg:?}");
    for secret in [
        "SUPER_SECRET_KEY_ID",
        "SUPER_SECRET_ACCESS_KEY",
        "SUPER_SECRET_TOKEN",
    ] {
        assert!(!creds_dbg.contains(secret));
        assert!(!cfg_dbg.contains(secret));
    }
    assert!(creds_dbg.contains("has_session_token: true"));
    assert_eq!(cfg.credential_manager_id(), "ciphersilo:my-vault");
}
