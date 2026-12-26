# CipherSilo Desktop — Verified Parity Specification

**Source of Truth:** `caleb-ms/ciphersilo` @ commit `ad855ce317744f00fc8d7325b096396b040e2ed0` (`v1.0.1`)
**Companion Spec:** [CRYPTO.md](CRYPTO.md) (frozen format version `1`)

All values below were inspected directly from the Android source files in `caleb-ms/ciphersilo`:
- `core/model/src/main/kotlin/com/calebms/ciphersilo/core/model/CryptoConstants.kt`
- `core/model/src/main/kotlin/com/calebms/ciphersilo/core/model/VaultModels.kt`
- `core/model/src/main/kotlin/com/calebms/ciphersilo/core/model/ProviderConfig.kt`
- `core/model/src/main/kotlin/com/calebms/ciphersilo/core/model/CryptoEngine.kt`
- `core/crypto/src/main/kotlin/com/calebms/ciphersilo/core/crypto/VaultEnvelopeDtos.kt`
- `core/crypto/src/main/kotlin/com/calebms/ciphersilo/core/crypto/CipherSiloCryptoEngine.kt`
- `core/crypto/src/main/kotlin/com/calebms/ciphersilo/core/crypto/HkdfSha256.kt`
- `core/crypto/src/main/kotlin/com/calebms/ciphersilo/core/crypto/Bip39Mnemonic.kt`
- `core/sync/src/main/kotlin/com/calebms/ciphersilo/core/sync/JournalDtos.kt`
- `core/sync/src/main/kotlin/com/calebms/ciphersilo/core/sync/LwwMergePolicy.kt`
- `core/storage/src/main/kotlin/com/calebms/ciphersilo/core/storage/AwsSigV4Signer.kt`
- `core/storage/src/main/kotlin/com/calebms/ciphersilo/core/storage/ProviderPresets.kt`
- `core/storage/src/test/kotlin/com/calebms/ciphersilo/core/storage/AwsSigV4SignerTest.kt`
- `app/src/main/kotlin/com/calebms/ciphersilo/ui/theme/CipherSiloTheme.kt`

---

## 1. Frozen Constants & Binary Framing

| Constant | Exact Value | Notes |
| :--- | :--- | :--- |
| `VAULT_FORMAT_VERSION` | `1` (`0x01`) | Stored in `vault.json` and binary headers |
| `CIPHER_SUITE_ID` | `"xchacha20poly1305-argon2id-blake3-v1"` | Exact string in `vault.json` |
| `CIPHER_SUITE_BYTE` | `0x01` | Binary ID in `CSL1` and `CST1` headers |
| `BLOB_MAGIC` | `[0x43, 0x53, 0x4C, 0x31]` (`"CSL1"`) | Encrypted media/file blobs |
| `MANIFEST_MAGIC` | `[0x43, 0x53, 0x4D, 0x31]` (`"CSM1"`) | Snapshot / journal / device envelopes |
| `THUMB_MAGIC` | `[0x43, 0x53, 0x54, 0x31]` (`"CST1"`) | Encrypted WebP thumbnails |
| `KEY_SIZE_BYTES` | `32` | MK, KEKs, and per-file DEKs |
| `NONCE_SIZE_BYTES` | `24` | XChaCha20-Poly1305-IETF extended nonce |
| `POLY1305_TAG_SIZE_BYTES` | `16` | Auth tag appended per chunk / envelope |
| `BLOB_ID_SIZE_BYTES` | `16` | 32 lowercase hex chars (`^[0-9a-f]{32}$`) |
| `BLOB_HEADER_SIZE_BYTES` | `32` | `"CSL1" \|\| ver(1) \|\| suite(1) \|\| chunkSize_be(4) \|\| blobId(16) \|\| reserved(6 zeros)` |
| `MANIFEST_HEADER_SIZE_BYTES` | `31` | `"CSM1" \|\| ver(1) \|\| recordType(1) \|\| compression(1) \|\| nonce(24)` |
| `THUMB_HEADER_SIZE_BYTES` | `30` | `"CST1" \|\| ver(1) \|\| suite(1) \|\| nonce(24)` |
| `PLAINTEXT_CHUNK_SIZE_BYTES` | `4_194_304` (`4 MiB`) | `0x00400000` |
| `ENCRYPTED_CHUNK_STRIDE_BYTES` | `4_194_320` (`4 MiB + 16 B`) | Non-final encrypted chunk size |
| `SINGLE_PUT_MAX_ENCRYPTED_BYTES` | `8_388_672` | `32 + 2 * 4_194_320` |
| `S3_MULTIPART_MIN_PART_BYTES` | `5_242_880` (`5 MiB`) | S3/R2/B2 minimum non-final part size |
| `MULTIPART_CHUNKS_PER_PART` | `2` | `~8 MiB` per part (`>= 5 MiB`) |
| `ARGON2_ALGORITHM` | `"argon2id13"` | Argon2id v0x13 |
| `ARGON2_OPS_LIMIT` | `3` | Iterations / time cost (`t_cost`) |
| `ARGON2_MEM_LIMIT_BYTES` | `67_108_864` (`64 MiB`) | Stored in bytes in `vault.json` |
| `ARGON2_MEM_LIMIT_KIB` | `65_536` | **`67_108_864 / 1024` — required by Rust `argon2::Params`** |
| `ARGON2_PARALLELISM` | `1` | `p_cost` / lanes |
| `ARGON2_SALT_SIZE_BYTES` | `16` | CSPRNG salt |
| `BIP39_WORD_COUNT` | `24` | 256-bit entropy + 8-bit SHA-256 checksum |
| `RECOVERY_KDF_ID` | `"hkdf-sha256-bip39-entropy-v1"` | Exact string in `vault.json` |
| `THUMB_HKDF_INFO` | `"ciphersilo-thumb-v1"` | HKDF-SHA256 `info` for thumbnails |

All multi-byte integer fields in binary headers, nonces, and AD are **big-endian**.
All Base64 strings use **standard Base64 without line wraps (RFC 4648 Section 4)**.

### Object Key Layout
- Vault metadata: `vault.json`
- Encrypted blobs: `blobs/<first-2-hex>/<blobId>.enc`
- Encrypted thumbnails: `thumbs/<first-2-hex>/<blobId>.enc`
- Snapshots: `manifests/snapshots/<timestampEpochMs>-<deviceId>.enc` (`recordType = 0x01`)
- Per-device journals: `manifests/journals/<deviceId>/<zeroPadded12Seq>.enc` (`recordType = 0x02`)
- Device profiles: `devices/<deviceId>.enc` (`recordType = 0x03`)

---

## 2. Key Hierarchy, AD Bindings & Rust Implementation Pitfalls

1. **Passphrase NFC Normalization (critical):** Before running Argon2id, passphrases MUST be normalized to **UTF-8 NFC** (use the `unicode-normalization` crate in D1). Android calls `Normalizer.normalize(passphrase, Normalizer.Form.NFC)` before UTF-8 encoding.
2. **Argon2id Memory Unit Mismatch (critical):** `vault.json` stores `kdf.memLimitBytes` in **bytes** (`67_108_864`). Rust's `argon2::Params::new(m_cost, t_cost, p_cost, output_len)` expects `m_cost` in **KiB** (`mem_limit_bytes / 1024 = 65_536`). Also reject non-multiple-of-1024 values and enforce `Version::V0x13` and `Algorithm::Argon2id`.
3. **Passphrase Wrap:**
   - AD: `"ciphersilo:v1:mk-wrap:passphrase:" + vaultId` (UTF-8)
   - Ciphertext length: `32 + 16 = 48` bytes (Base64 encoded), separate `nonceBase64` (24 bytes).
4. **Recovery Key Wrap (BIP39 24-word):**
   - Decode 24 English words -> validate 8-bit SHA-256 checksum -> 32-byte raw entropy.
   - `recoveryKek = HKDF-SHA256(ikm = entropy32, salt = recoverySalt16, info = "ciphersilo:v1:recovery-kek:" + vaultId, len = 32)`.
   - AD: `"ciphersilo:v1:mk-wrap:recovery:" + vaultId` (UTF-8).
   - Ciphertext length: `32 + 16 = 48` bytes, separate `nonceBase64` (24 bytes).
5. **Per-File DEK Wrap (inside snapshots/journals):**
   - Packed raw bytes: `nonce24 || ciphertext32 || tag16` = **72 bytes**, Base64 encoded.
   - AD: `"ciphersilo:v1:dek:" + fileId + ":" + blobId` (UTF-8).
6. **Blob Chunk Stream (`CSL1`):**
   - Nonce (24 bytes): `blobId_raw[0..16] || uint64_be(chunkIndex)`.
   - AD (41 bytes): `header[0..32] || uint64_be(chunkIndex) || isFinalByte` (`0x00` or `0x01`).
   - Zero-byte file: 1 chunk (`chunkIndex = 0`, `isFinal = 0x01`, empty plaintext) -> `32 + 16 = 48` bytes total.
   - Decoders MUST reject non-zero reserved bytes (`header[26..32]`), trailing bytes after `isFinal = 0x01`, and premature EOF without `isFinal = 0x01`.
7. **Manifest/Journal/Device Envelope (`CSM1`):**
   - Header (31 bytes): `"CSM1" || 0x01 || recordType(0x01|0x02|0x03) || compression(0x00|0x01) || nonce24`.
   - `0x00` = raw UTF-8 JSON; `0x01` = GZIP UTF-8 JSON.
   - AD: `header[0..7] || UTF8(objectKey)`.
   - **Authenticate BEFORE gunzipping** to prevent unauthenticated decompression bugs.
8. **Cloud Thumbnail (`CST1`):**
   - `thumbKey = HKDF-SHA256(ikm = fileDek, salt = empty (32 zero bytes per RFC 5869), info = "ciphersilo-thumb-v1", len = 32)`.
   - Header (30 bytes): `"CST1" || 0x01 || 0x01 || nonce24` (fresh random 24-byte nonce).
   - AD: `"ciphersilo:v1:thumb:" + blobId` (UTF-8).
   - Note: `salt = &[]` in HKDF-SHA256 uses 32 zero bytes per RFC 5869 Section 2.2 (same as `HkdfSha256.kt`).

---

## 3. Exact JSON Wire Schemas

### 3.1 `vault.json` (`VaultEnvelopeDto`)

> **Important:** Android parses `vault.json` with `ignoreUnknownKeys = false`. Desktop MUST emit ONLY these exact 8 top-level camelCase keys and exact nested keys.

```json
{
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
    "saltBase64": "<16 bytes Base64>"
  },
  "passphraseWrap": {
    "nonceBase64": "<24 bytes Base64>",
    "ciphertextBase64": "<48 bytes Base64>"
  },
  "recoveryWrap": {
    "kdf": "hkdf-sha256-bip39-entropy-v1",
    "saltBase64": "<16 bytes Base64>",
    "nonceBase64": "<24 bytes Base64>",
    "ciphertextBase64": "<48 bytes Base64>"
  }
}
```

### 3.2 `JournalBatchDto` (`manifests/journals/<deviceId>/<zeroPadded12Seq>.enc`)

- Top-level keys: `version` (default `1`), `deviceId`, `seq`, `createdAtEpochMs`, `ops`.
- Each element of `ops` is tagged with `"type": "folder"` or `"type": "file"`:
  - `"folder"` (`UpsertFolderDto`): `entityId`, `parentId` (`String | null`), `name`, `isMainRoot`, `createdAtEpochMs`, `updatedAtEpochMs`, `isDeleted`, `modifiedByDeviceId`, `hasThumbnail` (default `false`), `thumbEncryptedSizeBytes` (default `null`).
  - `"file"` (`UpsertFileDto`): `entityId`, `folderId`, `blobId`, `encryptedDekBase64`, `displayName`, `mimeType`, `plainSizeBytes`, `encryptedSizeBytes`, `chunkSizeBytes`, `contentHashHex`, `originalCreatedAtEpochMs`, `updatedAtEpochMs`, `isDeleted`, `modifiedByDeviceId`, `hasThumbnail` (default `false`), `thumbEncryptedSizeBytes` (default `null`).
- Android parses journals/snapshots with `ignoreUnknownKeys = true` and `encodeDefaults = true`.

### 3.3 `VaultSnapshotDto` (`manifests/snapshots/<timestamp>-<deviceId>.enc`)

- Top-level keys: `version` (default `1`), `snapshotId`, `createdAtEpochMs`, `createdByDeviceId`, `watermarks` (`Map<String, Long>`), `folders`, `files`.
- **Important:** Elements inside `folders` and `files` are concrete `UpsertFolderDto` / `UpsertFileDto` objects **WITHOUT** the `"type"` discriminator field.

### 3.4 `DeviceProfileDto` (`devices/<deviceId>.enc`)

- Keys: `deviceId`, `friendlyName`, `appVersion`, `lastSyncEpochMs`, `totalClassAOps` (default `0`), `totalClassBOps` (default `0`), `totalBytesUp` (default `0`), `totalBytesDown` (default `0`), `platform` (default `"Android"` when absent), `firstConnectedAtEpochMs` (default `0`).
- Desktop writes `platform = "Linux"` (or `"Windows"` / `"macOS"`). Never delete `devices/` on passphrase rotation.

---

## 4. LWW Merge Semantics (`LwwMergePolicy.kt`)

- Deterministic, commutative, associative, and idempotent across any replay order.
- Tie-breaker: `(updatedAtEpochMs, modifiedByDeviceId)` compared lexicographically.
- Permanent delete tombstones: `isDeleted = true` always beats `isDeleted = false` (never resurrect deleted files/folders).
- Exception: the `Main` root folder (`isMainRoot = true`) can **never** be tombstoned.
- Device-local fields (`localUri`, `localPresenceState`, `localLastCheckedAtEpochMs`) are always preserved when remote metadata updates a file record.

---

## 5. S3 SigV4 Rules, Provider Presets & Test Vectors

### Protocol Invariants
- Forbidden signed headers: `range`, `if-match`, `if-none-match` (NEVER signed; NEVER send `If-Match` / `If-None-Match` on `PUT` or multipart uploads).
- Ranged blob `GET` requests MUST send `Range: bytes=<start>-<end>` **unsigned** and `Accept-Encoding: identity`.
- Streaming `PUT` / `UploadPart` use `x-amz-content-sha256: UNSIGNED-PAYLOAD`.
- Empty payload SHA-256: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- Preserve `/` when canonicalizing URI paths (`encodeSlash = false`); encode `/` in query params (`encodeSlash = true`).
- Batch `DeleteObjects` sends Base64 `Content-MD5` and falls back to individual deletes if rejected.
- Default ports (`80` for HTTP, `443` for HTTPS) are omitted from `Host`; non-default ports (e.g. `:9000` for MinIO) are preserved.

### Provider Presets
| Preset | Endpoint Pattern | Default Region | Addressing Style |
| :--- | :--- | :--- | :--- |
| `CLOUDFLARE_R2` | `https://<accountId>.r2.cloudflarestorage.com` | `auto` | `PATH_STYLE` |
| `AWS_S3` | `https://s3.<region>.amazonaws.com` | `us-east-1` | `VIRTUAL_HOSTED` |
| `BACKBLAZE_B2` | user-supplied (`s3.<region>.backblazeb2.com`) | extracted or `us-west-004` | `VIRTUAL_HOSTED` |
| `CUSTOM_S3` | user-supplied | `us-east-1` | `PATH_STYLE` |

### Official AWS SigV4 Test Vectors (from `AwsSigV4SignerTest.kt`)
Shared credentials:
- `accessKeyId`: `AKIAIOSFODNN7EXAMPLE`
- `secretAccessKey`: `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`
- `region`: `us-east-1`, `service`: `s3`, `timestampUtc`: `2013-05-24T00:00:00Z`

| Case | Method & URI | Query Params | Extra Headers | Expected Signature |
| :--- | :--- | :--- | :--- | :--- |
| ListObjects | `GET /` | `max-keys=2`, `prefix=J` | `host: examplebucket.s3.amazonaws.com` | `34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7` |
| PutObject | `PUT /test$file.text` | none | `host: examplebucket.s3.amazonaws.com`, `date: Fri, 24 May 2013 00:00:00 GMT`, `x-amz-storage-class: REDUCED_REDUNDANCY`, payload `"Welcome to Amazon S3."` | `98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd` |
| GetBucketLifecycle | `GET /` | `lifecycle=` | `host: examplebucket.s3.amazonaws.com` | `fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543` |

---

## 6. Theme Tokens (Emerald / Teal Dark + Light from `CipherSiloTheme.kt`)

| Token | Dark Theme | Light Theme |
| :--- | :--- | :--- |
| `primary` | `#2DD4BF` | `#0F766E` |
| `onPrimary` | `#032823` | `#FFFFFF` |
| `primaryContainer` | `#0F3D36` | `#CCFBF1` |
| `onPrimaryContainer` | `#99F6E4` | `#042F2E` |
| `secondary` | `#34D399` | `#059669` |
| `onSecondary` | `#022C1E` | `#FFFFFF` |
| `secondaryContainer` | `#0D3B2B` | `#D1FAE5` |
| `onSecondaryContainer` | `#A7F3D0` | `#022C22` |
| `tertiary` | `#F59E0B` | `#B45309` |
| `onTertiary` | `#2B1800` | `#FFFFFF` |
| `tertiaryContainer` | `#3F2A08` | `#FEF3C7` |
| `onTertiaryContainer` | `#FDE68A` | `#451A03` |
| `background` / `surface` | `#080D0C` | `#F5F8F7` |
| `onBackground` / `onSurface` | `#E6EFED` | `#0F1A18` |
| `onSurfaceVariant` | `#9AB0AA` | `#485E59` |
| `surfaceContainerLowest` | `#050908` | `#FFFFFF` |
| `surfaceContainerLow` | `#0F1615` | `#EFF4F2` |
| `surfaceContainer` | `#131C1A` | `#FFFFFF` |
| `surfaceContainerHigh` | `#192422` | `#E8F0ED` |
| `surfaceContainerHighest` | `#212F2C` | `#DDE7E3` |
| `outline` | `#354944` | `#6E8580` |
| `outlineVariant` | `#22312E` | `#D0DDD9` |
| `error` | `#F87171` | `#DC2626` |
| `onError` | `#3B0A0A` | `#FFFFFF` |
| `errorContainer` | `#4A1717` | `#FEE2E2` |
| `onErrorContainer` | `#FECACA` | `#450A0A` |
