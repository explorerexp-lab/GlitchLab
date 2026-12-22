PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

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

-- Logical notes; decrypted fields are cached only while unlocked (or kept in memory/SQLCipher)
CREATE TABLE IF NOT EXISTS notes (
    note_id            BLOB PRIMARY KEY,
    key_epoch          INTEGER NOT NULL,
    title_plain        TEXT NOT NULL DEFAULT '',
    body_plain         TEXT NOT NULL DEFAULT '',
    tags_json          TEXT NOT NULL DEFAULT '[]',
    is_deleted         INTEGER NOT NULL DEFAULT 0,
    conflict_of_id     BLOB,
    updated_at_ms      INTEGER NOT NULL,
    dirty_sync         INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_notes_updated ON notes(updated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_notes_dirty ON notes(dirty_sync) WHERE dirty_sync = 1;

-- Local full-text search index (populate/rebuild only after vault unlock)
CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
    title_plain,
    body_plain,
    tags_json,
    content='notes',
    content_rowid='rowid'
);

-- Keep FTS5 content index synchronized with notes table
CREATE TRIGGER IF NOT EXISTS trg_notes_ai AFTER INSERT ON notes BEGIN
    INSERT INTO notes_fts(rowid, title_plain, body_plain, tags_json)
    VALUES (new.rowid, new.title_plain, new.body_plain, new.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS trg_notes_ad AFTER DELETE ON notes BEGIN
    INSERT INTO notes_fts(notes_fts, rowid, title_plain, body_plain, tags_json)
    VALUES ('delete', old.rowid, old.title_plain, old.body_plain, old.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS trg_notes_au AFTER UPDATE ON notes BEGIN
    INSERT INTO notes_fts(notes_fts, rowid, title_plain, body_plain, tags_json)
    VALUES ('delete', old.rowid, old.title_plain, old.body_plain, old.tags_json);
    INSERT INTO notes_fts(rowid, title_plain, body_plain, tags_json)
    VALUES (new.rowid, new.title_plain, new.body_plain, new.tags_json);
END;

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
    created_at_ms      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_retry ON sync_outbox(next_retry_ms, created_at_ms);

-- Content-addressed encrypted attachment blobs
CREATE TABLE IF NOT EXISTS blobs (
    blob_hash          BLOB PRIMARY KEY,            -- SHA-256 of ciphertext (or keyed blob id)
    cipher_blob        BLOB NOT NULL,
    size_bytes         INTEGER NOT NULL,
    upload_state       TEXT NOT NULL DEFAULT 'pending', -- pending | synced
    created_at_ms      INTEGER NOT NULL
);
