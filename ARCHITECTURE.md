# Architecture — VaultNotes

VaultNotes is an offline-first, cross-platform, zero-knowledge notes system.
The sync server is treated as untrusted infrastructure: it routes encrypted
operation logs and content-addressed blobs over Tailscale (or a future managed
relay) without ever holding plaintext keys, titles, or note bodies.

## Core Invariants
1. **Zero-knowledge server:** Note titles, tags, folder paths, bodies, and
   attachment names are encrypted inside client-side payloads before upload.
2. **Offline-first writes:** Local reads, edits, CRDT merges, and search work
   with zero network access. Mutations queue locally with exponential backoff.
3. **Domain-separated crypto:** Every blob/frame carries a version byte and
   associated data (AAD) binding `vault_id`, `item_id`, and `purpose`.
4. **No plaintext side-channels:** Search indexes live locally after unlock;
   temp files and crash dumps must never retain decrypted note fragments.
   Production clients should open the local SQLite database with SQLCipher keyed
   from the unlocked master key (or keep decrypted fields strictly in memory).

## Key Hierarchy
- **Passphrase + Vault Salt** -> `Argon2id` -> `KEK` (Key Encryption Key)
- **Vault Master Key (256-bit random)** -> wrapped with `KEK` (and separately
  wrapped with a 24-word BIP-39 offline recovery phrase)
- **Derived Subkeys (HKDF-SHA256 from Master Key):**
  - `enc_key`: `XChaCha20-Poly1305` for note/metadata/CRDT payloads
  - `blob_key`: keyed hash/encryption for attachment chunks
  - `device_signing_key` (`Ed25519`): signs every sync op for integrity &
    attribution

## Wire Frame Format (v1)
Every encrypted payload and wrapped key uses:
```text
version (1 byte, 0x01) || nonce (24 bytes) || ciphertext || poly1305_tag (16 bytes)
```

## Canonical Op Signing Format (v1)
Every op uploaded via `POST /v1/ops` is signed with the device's `Ed25519` key
over the length-delimited domain-separated message:
```text
b"vaultnotes-op-v1"
  || vault_id (len u32 BE || bytes)
  || op_id (len u32 BE || bytes)
  || device_id (len u32 BE || bytes)
  || key_epoch (u64 BE)
  || payload_cipher (len u32 BE || bytes)
```

## Sync Protocol (Minimal v1)
Transport: `http(s)://<homelab-magicdns-or-relay>:<port>` (Tailscale WireGuard
provides transport encryption & identity on self-hosted setups).

- `POST /v1/ops` — Append signed, encrypted CRDT/metadata ops; returns server
  assigned monotonic `cursor` values (deduplicated by `op_id`).
- `GET /v1/ops?since=<cursor>&limit=<n>` — Pull encrypted ops after `cursor`.
- `PUT /v1/blobs/{sha256}` — Upload encrypted attachment blob (idempotent;
  server verifies SHA-256 of body matches `{sha256}`).
- `GET /v1/blobs/{sha256}` — Download encrypted attachment blob.
- `POST /v1/devices/revoke` — Revoke a lost device's sync credential; remaining
  clients trigger key rotation + re-wrap.

## Conflict & Recovery Model
- **Text/body edits:** Merged via CRDT operations (`vault-core`).
- **Structural/metadata edge cases:** Renames/deletes/conflicts emit a visible
  conflict record rather than silently dropping user work.
- **Account recovery:** Offline 24-word recovery phrase unwraps the Master Key;
  there is no server-side password reset.
