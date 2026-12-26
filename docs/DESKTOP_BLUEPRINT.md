# CipherSilo Desktop — Blueprint (Rust + Tauri v2, Linux-First)

**Status:** Pre-Code Specification (v1.0)
**Stack:** **Rust** (`ciphersilo-core` workspace) + **Tauri v2** (thin desktop shell + system tray) + lightweight web UI (TypeScript / React or Svelte / vanilla — zero Android dependencies)
**Target Order:** **Linux first** (`AppImage` → `Flatpak`) → **Windows** (built automatically via GitHub Actions `windows-latest` runner — no local Windows PC required) → macOS (optional later)
**Vault Compatibility:** **100% byte-for-byte compatible** with **CipherSilo Android `v1.0.1`** (`caleb-ms/ciphersilo`, commit `ad855ce`+)

---

## 1. Core Design Principle: Read the Spec, Never Guess Wire Bytes

This desktop app shares the **exact same S3-compatible bucket** as CipherSilo Android (`vault.json`, `blobs/<shard>/<blobId>.enc`, `thumbs/<shard>/<blobId>.enc`, `manifests/snapshots/`, `manifests/journals/<deviceId>/`, and `devices/<deviceId>.enc`).

Before implementing any crypto, sync, or signing code, the desktop coding agent **must** inspect the source-of-truth files from the Android repo (`caleb-ms/ciphersilo`):
* `docs/CRYPTO.md` — Frozen wire-level binary framing, chunk headers, AD binding, and thumbnail spec.
* `core/model/.../CryptoConstants.kt` — Exact byte lengths, magic bytes, chunk size (`$4\text{ MiB}$`), and cipher IDs.
* `core/crypto/.../CipherSiloCryptoEngine.kt` & `HkdfSha256.kt` & `Bip39Mnemonic.kt` — Exact Argon2id parameters, KEK wrapping, HKDF `info` strings, and BIP39 derivation.
* `core/sync/.../JournalDtos.kt` & `LwwMergePolicy.kt` — Exact JSON field names, LWW tie-breaking, tombstone semantics, and device profile schema.
* `core/storage/.../AwsSigV4Signer.kt` & `ProviderPresets.kt` — Exact SigV4 canonicalization, unsigned `Range`, `Accept-Encoding: identity`, `Content-MD5` batch delete, and R2/B2/AWS S3 endpoint quirks.

---

## 2. Non-Negotiable Architecture Principles

1. **Zero Developer Infrastructure:** No backend, no telemetry, no geo-IP lookups, no analytics. Every HTTP call goes strictly between the user's computer and their bucket.
2. **True Zero-Knowledge:** Encrypt everything locally before upload (contents, filenames, folder names, hierarchy, and thumbnails). Never log passphrases, keys, authorization headers, or decrypted filenames.
3. **Pure Rust Core Crate (`ciphersilo-core`):** All cryptography, S3 SigV4 transport, SQLite indexing, journal merging, and filesystem watching live in a UI-agnostic Rust crate. Tauri v2 is purely a thin desktop shell calling `ciphersilo-core` commands—so a future headless CLI / `systemd` daemon is trivial to add.
4. **No Untrusted Document Rendering in WebView:** Tauri's OS WebView (`WebKitGTK` on Linux, `WebView2` on Windows) renders **only** CipherSilo's own trusted app UI. Never render untrusted `.docx`, `.pptx`, or `.html` vault files inside Tauri's WebView (use native PDF/Markdown/plain-text rendering or OS `Open with...` hand-off).
5. **Dual-Device Coexistence:** Every desktop install generates its own UUID `deviceId` and writes strictly under `manifests/journals/<deviceId>/<zeroPaddedSeq>.enc` and `devices/<deviceId>.enc` with `platform = "Linux"` (or `"Windows"` / `"macOS"`). Zero shared-key writes, zero locks, 100% Backblaze B2 safe.

---

## 3. Recommended Rust Workspace Layout

```text
ciphersilo-desktop/
├── Cargo.toml                  # Workspace root
├── crates/
│   ├── ciphersilo-core/        # Pure Rust: crypto, S3 SigV4, SQLite, journal sync, watcher
│   │   └── src/
│   │       ├── crypto/         # XChaCha20-Poly1305, Argon2id, HKDF-SHA256, BIP39, BLAKE3
│   │       ├── storage/        # reqwest + AWS SigV4, multipart (~8 MiB parts), Range GET
│   │       ├── db/             # rusqlite (XDG ~/.local/share/ciphersilo/vault.db)
│   │       ├── sync/           # Journals, snapshots, LWW merge, device profiles, fs scanner
│   │       └── keyring/        # OS secret store wrapper (libsecret / Credential Manager)
│   └── ciphersilo-cli/         # Optional headless CLI for parity testing & NAS/server users
├── src-tauri/                  # Tauri v2 shell: commands, tray icon, notifications, window
├── ui/                         # Lightweight Emerald/Teal Dark+Light frontend (matching Android)
├── docs/
│   ├── DESKTOP_BLUEPRINT.md
│   └── DESKTOP_AGENT_PLAYBOOK.md
└── .github/workflows/
    ├── ci.yml                  # cargo test + clippy + UI build on ubuntu-latest
    └── release.yml             # AppImage (+ .deb) on Linux; .msi/.exe on windows-latest
```

---

## 4. Recommended Rust Crates (Audited & Minimal)

| Concern | Rust Crate | Notes |
| :--- | :--- | :--- |
| **AEAD Cipher** | `chacha20poly1305` | `XChaCha20Poly1305` matching Libsodium's 24-byte nonce & 16-byte tag. |
| **KDF** | `argon2` | Must honor exact `m`, `t`, `p` params read from `vault.json`. |
| **Sub-key Derivation** | `hkdf` + `sha2` | `HKDF-SHA256` for `thumbs/` (`info = "ciphersilo-thumb-v1"`). |
| **Content Hash** | `blake3` | Single-pass streaming hash during encryption and local reconciliation. |
| **Recovery Mnemonic** | `bip39` | 24-word English mnemonic matching Android `Bip39Mnemonic.kt`. |
| **HTTP & Streaming** | `reqwest` (`rustls-tls`, `stream`) + `tokio` | Avoid OpenSSL linking headaches on Linux AppImages! |
| **Local Index DB** | `rusqlite` (`bundled`) | Bundles SQLite cleanly across Linux/Windows with zero system lib mismatch. |
| **OS Keyring** | `keyring` | Linux Secret Service (`libsecret` / GNOME Keyring / KWallet), Windows Credential Manager. |
| **File Watching** | `notify` | Cross-platform `inotify` (Linux) / `ReadDirectoryChangesW` (Windows). |
| **OS Paths** | `directories` | Proper XDG paths (`~/.local/share/ciphersilo`, `~/.config/ciphersilo`, `~/.cache/ciphersilo`). |
| **Memory Zeroing** | `zeroize` | Zero out Master Key, DEKs, and passphrases on lock / drop. |
| **Serialization** | `serde` + `serde_json` | `#[serde(default)]` + unknown-field tolerance for forward/backward compatibility. |

---

## 5. OS-Level Mapping (Android → Linux Desktop)

| Android (`v1.0.1`) | Linux Desktop |
| :--- | :--- |
| **Android Keystore** | Secret Service / `libsecret` (`keyring` crate) |
| **Room (`files`, `folders`, `transfer_queue`, `usage_ledger`)** | SQLite in `~/.local/share/ciphersilo/vault.db` |
| **MediaStore / SAF Scanner** | Direct filesystem walk + `notify` (`inotify`) — no Scoped Storage limits! |
| **WorkManager (periodic sync)** | Background Tokio task in tray app (plus optional `systemd --user` timer for CLI) |
| **Notifications** | Tauri notification plugin (`org.freedesktop.Notifications` via D-Bus) |
| **Default Download Folder** | `~/Downloads/CipherSilo` (user-configurable in Settings) |
| **Ephemeral Preview Cache** | `~/.cache/ciphersilo/media_preview` (wiped on close/lock) |
| **Device Profile** | `devices/<deviceId>.enc` with `platform = "Linux"` |

---

## 6. Cross-Platform Parity Milestones (Exit Gates)

| Milestone | Scope | Exit Gate |
| :--- | :--- | :--- |
| **D0: Workspace & Parity Vectors** | Init Rust + Tauri v2 workspace; extract/port crypto constants, JSON DTOs, and SigV4 rules from `caleb-ms/ciphersilo`. | `cargo test` green on `ubuntu-latest`; documented byte-exact test vectors matching Android. |
| **D1: `ciphersilo-core` Crypto** | Envelope unwrap/wrap (`vault.json`), Argon2id, 24-word BIP39, `$4\text{ MiB}$` chunked XChaCha20-Poly1305, `thumbs/` HKDF decrypt, BLAKE3. | Round-trip + seek decrypt + tamper rejection + passphrase rotation tests pass. **Golden test:** decrypt a real `vault.json` + blob generated by Android. |
| **D2: S3 SigV4 Storage Layer** | `reqwest` + SigV4 signer (AWS test vectors), B2/R2/AWS S3/Custom presets, `~8 MiB` multipart resume, unsigned `Range`, `Accept-Encoding: identity`, `Content-MD5` batch delete, usage ledger hooks. | Integration tests pass against local MinIO container; asserts zero `If-Match`/`If-None-Match`. |
| **D3: Local SQLite & Journal Sync** | SQLite schema, `devices/<deviceId>.enc` (`platform = "Linux"`), append-only journals, LWW merge + tombstones, snapshot compaction, read-only local reconciliation. | Dual-device test (Linux + simulated Android) converges identically with zero lost data. |
| **D4: Headless CLI Smoke Test** | `ciphersilo-cli` connect → unlock → list folders → upload → download → verify bit-identical restore against a real B2/R2/S3 bucket created by Android. | Real phone ↔ Linux round-trip passes cleanly! |
| **D5: Tauri v2 Desktop GUI (Linux)** | Emerald/Teal Dark+Light UI matching Android: Onboarding, Unlock Gate, Dashboard (2×2 usage card + transfers), Vault (grid/list + search + filters + move/undo), Sync Rules (watch any Linux folder), Settings (Connected Devices modal, custom download dir, About). | Works cleanly as a packaged **AppImage** on Linux. |
| **D6: System Tray, Packaging & Windows CI** | Tray icon with background sync + Pause/Resume + D-Bus notifications; GitHub Actions producing **Linux AppImage** (`.deb` optional) and **Windows `.msi`/`.exe`** automatically. | Both Linux and Windows release artifacts build green in CI. |
