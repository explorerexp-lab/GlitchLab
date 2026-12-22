PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS vaults (
    vault_id           BLOB PRIMARY KEY,
    min_key_epoch      INTEGER NOT NULL DEFAULT 1,
    created_at_ms      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS device_credentials (
    vault_id           BLOB NOT NULL REFERENCES vaults(vault_id),
    device_id          BLOB NOT NULL,
    signing_pubkey     BLOB NOT NULL,
    token_hash_sha256  BLOB NOT NULL,               -- hashed bearer/device token
    is_admin           INTEGER NOT NULL DEFAULT 0,
    revoked_at_ms      INTEGER,
    created_at_ms      INTEGER NOT NULL,
    PRIMARY KEY (vault_id, device_id),
    UNIQUE (token_hash_sha256)
);

CREATE INDEX IF NOT EXISTS idx_creds_vault ON device_credentials(vault_id);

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
