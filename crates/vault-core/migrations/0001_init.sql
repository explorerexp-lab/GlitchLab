PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;

-- Vault identity & wrapped key material (never stores plaintext passphrase or master key)
CREATE TABLE IF NOT EXISTS vault_meta (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    vault_id           BLOB NOT NULL,               -- 16 or 32 byte UUID/random id
    kdf_alg            TEXT NOT NULL,               -- e.g. 'argon2id-v1'
    kdf_params_json    TEXT NOT NULL,               -- mem_kib, iterations, parallelism, salt_b64
    wrapped_master_key BLOB NOT NULL,               -- v1 || nonce || ciphertext || tag
    wrapped_recovery_key BLOB NOT NULL,             -- wrapped by 24-word recovery phrase
    key_epoch          INTEGER NOT NULL DEFAULT 1,
    last_server_cursor INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL
);

-- Known devices (encrypted metadata for UI; revocation state tracked locally & on server)
CREATE TABLE IF NOT EXISTS devices (
    device_id          BLOB PRIMARY KEY,
    signing_pubkey     BLOB NOT NULL,               -- Ed25519 public key
    label_ciphertext   BLOB NOT NULL,
    revoked_at_ms      INTEGER,
    created_at_ms      INTEGER NOT NULL
);

-- Logical notes; title/body/tags are AEAD-encrypted at rest in `content_cipher`.
-- Decrypted fields and FTS5 index are held strictly in memory while unlocked.
CREATE TABLE IF NOT EXISTS notes (
    note_id            BLOB PRIMARY KEY,
    key_epoch          INTEGER NOT NULL,
    content_cipher     BLOB NOT NULL,               -- v1 || nonce || ciphertext || tag (AAD binds vault_id, note_id, key_epoch, "note_row")
    is_deleted         INTEGER NOT NULL DEFAULT 0,
    conflict_of_id     BLOB,
    updated_at_ms      INTEGER NOT NULL,
    lamport_clock      INTEGER NOT NULL DEFAULT 0,
    last_device_id     BLOB NOT NULL DEFAULT X'',
    dirty_sync         INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_notes_updated ON notes(updated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_notes_dirty ON notes(dirty_sync) WHERE dirty_sync = 1;

-- Outbox queue for offline mutations waiting to be pushed over Tailscale
CREATE TABLE IF NOT EXISTS sync_outbox (
    op_id              BLOB PRIMARY KEY,            -- UUIDv7 / random 16-byte idempotency key
    entity_id          BLOB NOT NULL,
    key_epoch          INTEGER NOT NULL,
    payload_cipher     BLOB NOT NULL,               -- v1 || nonce || ciphertext || tag (includes op type + CRDT delta)
    signature_ed25519  BLOB NOT NULL,
    attempts           INTEGER NOT NULL DEFAULT 0,
    next_retry_ms      INTEGER NOT NULL DEFAULT 0,
    last_error         TEXT,
    dead_letter        INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_retry ON sync_outbox(dead_letter, next_retry_ms, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_outbox_entity ON sync_outbox(entity_id, dead_letter);

-- Content-addressed encrypted attachment blobs
CREATE TABLE IF NOT EXISTS blobs (
    blob_hash          BLOB PRIMARY KEY,            -- SHA-256 of ciphertext (or keyed blob id)
    cipher_blob        BLOB NOT NULL,
    size_bytes         INTEGER NOT NULL,
    upload_state       TEXT NOT NULL DEFAULT 'pending', -- pending | synced
    created_at_ms      INTEGER NOT NULL
);
