# CipherSilo Desktop

Zero-knowledge, end-to-end encrypted cloud storage desktop client built with **Rust** and **Tauri v2**, byte-for-byte compatible with **CipherSilo Android (`v1.0.1`)**.

Every object written to your S3-compatible bucket (Cloudflare R2, Backblaze B2, AWS S3, or custom S3 / MinIO) is encrypted locally before upload. There is no developer backend, no telemetry, and no third-party tracking.

## Workspace Layout

```text
ciphersilo-desktop/
├── Cargo.toml                  # Workspace root
├── crates/
│   ├── ciphersilo-core/        # Pure Rust: constants, DTOs, crypto, S3 SigV4, SQLite, sync
│   └── ciphersilo-cli/         # Headless CLI for parity testing & server/NAS use
├── src-tauri/                  # Tauri v2 desktop shell
├── ui/                         # Lightweight React + TypeScript UI (Emerald/Teal Dark+Light)
├── docs/
│   ├── CRYPTO.md               # Frozen wire-level cryptographic specification (v1)
│   ├── PARITY_SPEC.md          # Parity verification notes vs caleb-ms/ciphersilo
│   ├── DESKTOP_BLUEPRINT.md    # Architecture & milestones (D0–D6)
│   └── DESKTOP_AGENT_PLAYBOOK.md
└── .github/workflows/ci.yml    # Formatting, clippy, unit tests, and UI build
```

## Documentation

- [CRYPTO.md](docs/CRYPTO.md) — Frozen wire-level binary framing, key hierarchy, and AD bindings.
- [PARITY_SPEC.md](docs/PARITY_SPEC.md) — Exact constants, JSON schemas, SigV4 vectors, and Rust pitfalls verified against `caleb-ms/ciphersilo`.
- [DESKTOP_BLUEPRINT.md](docs/DESKTOP_BLUEPRINT.md) — Workspace architecture, OS mappings, and milestone exit gates (D0–D6).
- [DESKTOP_AGENT_PLAYBOOK.md](docs/DESKTOP_AGENT_PLAYBOOK.md) — Orchestration rules and PR merge gates.

## Status

- **Milestone D0 (complete):** Repository scaffold, verified parity specification, frozen constants & wire DTOs with unit tests, minimal Tauri v2 + UI shell, and GitHub Actions CI.

## License

[MIT](LICENSE)
