# VaultNotes

Offline-first, cross-platform, zero-knowledge notes system designed to sync over
[Tailscale](https://tailscale.com/) (or any untrusted relay).

See [ARCHITECTURE.md](ARCHITECTURE.md) for the cryptographic key hierarchy, sync
protocol, and conflict model, and [SECURITY.md](SECURITY.md) for threat model
notes and vulnerability reporting.

## Workspace Layout

- `crates/vault-crypto` — Argon2id KDF, HKDF-SHA256 hierarchy, XChaCha20-Poly1305 AEAD, Ed25519 signing, 24-word recovery phrase wrapping.
- `crates/sync-proto` — Shared wire structs, monotonic cursor types, and canonical signing bytes.
- `crates/vault-core` — Local SQLite vault, FTS5 search index, CRDT delta helpers, offline outbox sync client, and `.vault` / `.md` export.
- `crates/sync-server` — Single-binary blind relay (`axum` + `tokio` + SQLite WAL).
- `apps/desktop` / `apps/mobile` — Client shell placeholders (Tauri v2 / native mobile).
- `bindings/uniffi` / `bindings/wasm` — FFI and browser worker placeholders.
- `docker/` — Multi-stage static server Dockerfile and Tailscale sidecar Compose example.
- `scripts/` — Blind-DB verification and smoke sync scripts.

## Quick Start

```bash
# Run tests across the entire workspace
cargo test

# Run the blind sync server locally
VAULTNOTES_BIND=127.0.0.1:8080 \
VAULTNOTES_DB=./sync-server.db \
VAULTNOTES_BLOB_DIR=./blobs \
cargo run -p sync-server
```