# VaultNotes

The project inside GlitchLab is called **VaultNotes**. It is a Rust workspace for offline-first encrypted notes, with a local SQLite vault and a relay designed to sync encrypted data. The desktop and mobile shells and the UniFFI and WebAssembly bindings are listed as placeholders.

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

## Homelab Tailscale Deployment & Backups

### Deploy with Tailscale Sidecar

Start the blind relay and its Tailscale sidecar using `TS_AUTHKEY`:

```bash
TS_AUTHKEY=tskey-auth-... docker compose -f docker/compose.tailscale.yml up -d --build
```

Once connected to your tailnet, reach the relay via its Tailscale MagicDNS hostname:

```text
http://vaultnotes-relay.<tailnet>.ts.net:8080
```

### Verify Sync & Blind Storage

Run the smoke sync test and blind-DB verification script:

```bash
./scripts/smoke-tailscale-sync.sh
./scripts/verify-blind-db.sh
```

### Backups

Back up both the SQLite WAL database and the blob directory consistently:

- **SQLite WAL**: Run `PRAGMA wal_checkpoint(TRUNCATE);` before copying the database file, or use `sqlite3 /data/sync-server.db ".backup '/backup/sync-server.db'"` for a hot consistent snapshot.
- **Blobs**: Copy `/data/blobs` alongside the database snapshot.
- **Zero-knowledge note**: Relay backups contain only opaque ciphertext and metadata; keep your 24-word recovery phrase offline to decrypt them.
