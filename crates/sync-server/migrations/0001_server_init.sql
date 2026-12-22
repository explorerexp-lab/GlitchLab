PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS vaults (
    vault_id           BLOB PRIMARY KEY,
    created_at_ms      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS device_credentials (
    device_id          BLOB PRIMARY KEY,
    vault_id           BLOB NOT NULL REFERENCES vaults(vault_id),
    signing_pubkey     BLOB NOT NULL,
    token_hash_sha256  BLOB NOT NULL,               -- hashed bearer/device token
    revoked_at_ms      INTEGER,
    created_at_ms      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_creds_vault ON device_credentials(vault_id);
CREATE INDEX IF NOT EXISTS idx_creds_token_hash ON device_credentials(token_hash_sha256);

-- Monotonic append-only encrypted operation log
CREATE TABLE IF NOT EXISTS sync_ops (
    cursor             INTEGER PRIMARY KEY AUTOINCREMENT,
    vault_id           BLOB NOT NULL REFERENCES vaults(vault_id),
    op_id              BLOB NOT NULL,
    device_id          BLOB NOT NULL,
    key_epoch          INTEGER NOT NULL,
    payload_cipher     BLOB NOT NULL,               -- opaque ciphertext only
    signature_ed25519  BLOB NOT NULL,
    received_at_ms     INTEGER NOT NULL,
    UNIQUE (vault_id, op_id)
);

CREATE INDEX IF NOT EXISTS idx_ops_vault_cursor ON sync_ops(vault_id, cursor);

-- Content-addressed encrypted attachment storage
CREATE TABLE IF NOT EXISTS server_blobs (
    vault_id           BLOB NOT NULL REFERENCES vaults(vault_id),
    blob_hash          BLOB NOT NULL,
    size_bytes         INTEGER NOT NULL,
    storage_path       TEXT NOT NULL,               -- or inline/S3 key in later phases
    created_at_ms      INTEGER NOT NULL,
    PRIMARY KEY (vault_id, blob_hash)
);
