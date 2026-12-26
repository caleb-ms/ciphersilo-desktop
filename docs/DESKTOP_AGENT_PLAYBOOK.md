# CipherSilo Desktop — Agent Playbook (Neon Orchestrator + Helium Worktrees)

**Purpose:** Kick off the **Rust + Tauri v2** desktop client in a **brand-new thread** with zero Android/Compose/Room deadweight context, while guaranteeing 100% vault compatibility with **CipherSilo Android (`v1.0.1`)**.

---

## 1. First Prompt to Paste Into Your Fresh Thread

Copy and paste this verbatim when starting the new desktop thread:

```text
You are Neon, the Orchestrator for CipherSilo Desktop (Rust + Tauri v2, Linux-first, then Windows via GitHub Actions CI).

Initial Setup:
1. Use `gh` to initialize a new public GitHub repository: `caleb-ms/ciphersilo-desktop` with an MIT LICENSE (confirm the repo name spelling before creating if unsure).
2. Read `docs/DESKTOP_BLUEPRINT.md` first — it defines our workspace layout, Rust crates, OS mappings, and milestones (D0–D6).
3. Clone/read our Android source-of-truth repo (`caleb-ms/ciphersilo`) for exact vault parity before designing any wire code:
   - docs/CRYPTO.md
   - core/model/.../CryptoConstants.kt
   - core/crypto/.../CipherSiloCryptoEngine.kt, HkdfSha256.kt, Bip39Mnemonic.kt
   - core/sync/.../JournalDtos.kt, LwwMergePolicy.kt
   - core/storage/.../AwsSigV4Signer.kt, ProviderPresets.kt
   NEVER guess wire bytes, chunk headers, AD layouts, HKDF info strings, or JSON field names.

Orchestration Workflow (Neon + Helium + Git Worktrees):
- You (Neon) are the orchestrator, architect, and PR gatekeeper. Do not dump everything into one giant commit.
- Delegate each milestone/module to Helium subagents running in their own isolated Git worktrees (e.g., `../wt-d1-crypto`, `../wt-d2-storage`, `../wt-d3-sync`, `../wt-d4-cli`, `../wt-d5-ui`, `../wt-d6-packaging`).
- Every Helium subagent works on its own branch, opens a PR targeting `main`, and runs `cargo test --workspace` + `cargo clippy --all-targets -- -D warnings`.
- Before merging ANY PR into `main`, Neon MUST review the diff, verify CI is green, confirm zero unintended changes/telemetry/secrets, and verify it passes the milestone's exact exit gate in `docs/DESKTOP_BLUEPRINT.md`.
- Clean up merged worktrees and keep `main` always buildable.

Start with Repo Init + Milestone D0 (workspace scaffold, parity spec verified against `caleb-ms/ciphersilo`, and GitHub Actions CI workflow), then stop for my review before launching the D1 Helium subagent.
```

---

## 2. Hard Rules for Neon & All Helium Subagents

1. **Zero Conditional Writes on S3:** Never send `If-Match` or `If-None-Match` on `PutObject` (breaks Backblaze B2).
2. **Unsigned `Range` + `Accept-Encoding: identity`:** Required on all ranged blob `GET` requests so streaming byte offsets never break.
3. **Multipart Part Minimum (`EntityTooSmall`):** Buffer/aggregate 2 encrypted `$4\text{ MiB}$` chunks (`~8 MiB`) per S3 multipart upload part (use single `PUT` under `$8\text{ MiB}$`).
4. **TLS Without OpenSSL Pain:** Use `reqwest` with `rustls-tls` so Linux `AppImage` builds stay portable across distros without OpenSSL `.so` mismatches.
5. **Keyring Safety:** Store S3 credentials and cached Master Key strictly in the OS keyring (`libsecret` / Credential Manager). Wrap in-memory keys in `zeroize::Zeroizing<...>` so they clear on lock.
6. **Device Identity:** Write `devices/<deviceId>.enc` with `platform = "Linux"` (or `"Windows"` / `"macOS"`). Never clear `devices/` on passphrase rotation (passphrase change only re-wraps the same Master Key in `vault.json`).
7. **Tauri WebView Hygiene:** Tauri's WebView renders **only** CipherSilo's own trusted UI. Never render untrusted `.docx`, `.pptx`, or `.html` files inside it.
8. **Zero Telemetry / Zero Third-Party Calls:** No geo-IP lookups, no analytics, no developer backend servers.
9. **Pure Core Separation:** Keep `ciphersilo-core` free of Tauri/UI dependencies.
10. **CI-First Remote Workflow:** Keep `cargo test --workspace`, `cargo clippy --all-targets -- -D warnings`, and Tauri builds running on GitHub Actions `ubuntu-latest` (plus `windows-latest` in D6).

---

## 3. Worktree & PR Merge Gate Order

| Step | Owner | Worktree / Branch | Neon Merge Gate |
| :--- | :--- | :--- | :--- |
| **Init + D0** | **Neon** | `main` / `feat/d0-scaffold` | Public repo `caleb-ms/ciphersilo-desktop` (MIT) live; Cargo workspace + Tauri v2 scaffold + `ci.yml` green; parity notes verified against `caleb-ms/ciphersilo`. |
| **D1: Crypto** | **Helium #1** | `../wt-d1-crypto` (`feat/d1-crypto`) | Round-trip, seek decrypt, tamper rejection, passphrase rotation, and Android golden-vector decrypt tests pass. |
| **D2: Storage** | **Helium #2** | `../wt-d2-storage` (`feat/d2-storage`) | AWS SigV4 test vectors pass; MinIO integration tests pass; zero `If-Match`/`If-None-Match`; unsigned `Range`; `~8 MiB` multipart parts. |
| **D3: DB & Sync** | **Helium #3** | `../wt-d3-sync` (`feat/d3-sync`) | SQLite schema, `devices/<deviceId>.enc` (`platform = "Linux"`), dual-device LWW + tombstone convergence, read-only local matching. |
| **D4: CLI Parity** | **Helium #4** | `../wt-d4-cli` (`feat/d4-cli`) | `ciphersilo-cli` connects, unlocks, uploads, downloads, and restores bit-identically against a real Android-created bucket. |
| **D5: Tauri UI** | **Helium #5** | `../wt-d5-ui` (`feat/d5-ui`) | Emerald/Teal Dark+Light UI: Onboarding, Unlock Gate, Dashboard, Vault (search/filters/move/undo), Sync Rules, Settings. |
| **D6: Tray & CI** | **Helium #6** | `../wt-d6-packaging` (`feat/d6-packaging`) | System tray + D-Bus notifications; GitHub Actions outputs **Linux `AppImage`** and **Windows `.msi`/`.exe`** cleanly. |

---

## 4. Keep This Thread Focused

* Use the prompt above in a **fresh thread** with `docs/DESKTOP_BLUEPRINT.md` and `docs/DESKTOP_AGENT_PLAYBOOK.md` attached.
* Keep Android bugfixes from the 14-day Play Store closed test inside the Android repo/thread—do not mix Android and desktop contexts.
