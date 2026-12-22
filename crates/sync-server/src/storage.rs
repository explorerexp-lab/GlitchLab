use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

const SERVER_INIT_SQL: &str = include_str!("../migrations/0001_server_init.sql");

pub const MAX_PULL_LIMIT: u32 = 500;

#[derive(Debug, Clone)]
pub struct AuthDevice {
    pub device_id: Vec<u8>,
    pub vault_id: Vec<u8>,
    pub signing_pubkey: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StoredOp {
    pub cursor: i64,
    pub op_id: Vec<u8>,
    pub device_id: Vec<u8>,
    pub key_epoch: u64,
    pub payload_cipher: Vec<u8>,
    pub signature_ed25519: Vec<u8>,
    pub received_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct PendingOp<'a> {
    pub op_id: &'a [u8],
    pub key_epoch: u64,
    pub payload_cipher: &'a [u8],
    pub signature_ed25519: &'a [u8],
}

#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
    blob_dir: PathBuf,
}

impl Storage {
    pub fn open(db_path: impl AsRef<Path>, blob_dir: impl Into<PathBuf>) -> rusqlite::Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(SERVER_INIT_SQL)?;
        let blob_dir = blob_dir.into();
        let _ = std::fs::create_dir_all(&blob_dir);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            blob_dir,
        })
    }

    pub fn open_in_memory(blob_dir: impl Into<PathBuf>) -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SERVER_INIT_SQL)?;
        let blob_dir = blob_dir.into();
        let _ = std::fs::create_dir_all(&blob_dir);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            blob_dir,
        })
    }

    pub fn blob_dir(&self) -> &Path {
        &self.blob_dir
    }

    pub fn register_device_for_vault(
        &self,
        vault_id: &[u8],
        device_id: &[u8],
        signing_pubkey: &[u8],
        token_sha256: &[u8; 32],
    ) -> rusqlite::Result<()> {
        let now = now_ms();
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO vaults (vault_id, created_at_ms) VALUES (?1, ?2)",
            params![vault_id, now],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO device_credentials (
                device_id, vault_id, signing_pubkey, token_hash_sha256, revoked_at_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![device_id, vault_id, signing_pubkey, token_sha256.as_slice(), now],
        )?;
        Ok(())
    }

    pub fn authenticate_token(&self, token_sha256: &[u8; 32]) -> rusqlite::Result<Option<AuthDevice>> {
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.query_row(
            "SELECT device_id, vault_id, signing_pubkey
             FROM device_credentials
             WHERE token_hash_sha256 = ?1 AND revoked_at_ms IS NULL",
            params![token_sha256.as_slice()],
            |r| {
                Ok(AuthDevice {
                    device_id: r.get(0)?,
                    vault_id: r.get(1)?,
                    signing_pubkey: r.get(2)?,
                })
            },
        )
        .optional()
    }

    pub fn append_ops_batch(
        &self,
        vault_id: &[u8],
        device_id: &[u8],
        ops: &[PendingOp<'_>],
    ) -> rusqlite::Result<Vec<(i64, bool)>> {
        let now = now_ms();
        let mut conn = self.conn.lock().expect("db lock poisoned");
        let tx = conn.transaction()?;
        let mut out = Vec::with_capacity(ops.len());

        for op in ops {
            if let Some(existing) = tx
                .query_row(
                    "SELECT cursor FROM sync_ops WHERE vault_id = ?1 AND op_id = ?2",
                    params![vault_id, op.op_id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            {
                out.push((existing, true));
                continue;
            }
            tx.execute(
                "INSERT INTO sync_ops (
                    vault_id, op_id, device_id, key_epoch, payload_cipher, signature_ed25519, received_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    vault_id,
                    op.op_id,
                    device_id,
                    op.key_epoch as i64,
                    op.payload_cipher,
                    op.signature_ed25519,
                    now
                ],
            )?;
            out.push((tx.last_insert_rowid(), false));
        }

        tx.commit()?;
        Ok(out)
    }

    pub fn pull_ops(&self, vault_id: &[u8], since: i64, limit: u32) -> rusqlite::Result<Vec<StoredOp>> {
        let conn = self.conn.lock().expect("db lock poisoned");
        // Allow up to MAX_PULL_LIMIT + 1 so callers can detect `has_more`.
        let capped = limit.clamp(1, MAX_PULL_LIMIT + 1) as i64;
        let mut stmt = conn.prepare(
            "SELECT cursor, op_id, device_id, key_epoch, payload_cipher, signature_ed25519, received_at_ms
             FROM sync_ops
             WHERE vault_id = ?1 AND cursor > ?2
             ORDER BY cursor ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![vault_id, since, capped], |r| {
            Ok(StoredOp {
                cursor: r.get(0)?,
                op_id: r.get(1)?,
                device_id: r.get(2)?,
                key_epoch: r.get::<_, i64>(3)? as u64,
                payload_cipher: r.get(4)?,
                signature_ed25519: r.get(5)?,
                received_at_ms: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn record_blob(
        &self,
        vault_id: &[u8],
        blob_hash: &[u8],
        size_bytes: usize,
        storage_path: &str,
    ) -> rusqlite::Result<()> {
        let now = now_ms();
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO server_blobs (vault_id, blob_hash, size_bytes, storage_path, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![vault_id, blob_hash, size_bytes as i64, storage_path, now],
        )?;
        Ok(())
    }

    pub fn lookup_blob_path(&self, vault_id: &[u8], blob_hash: &[u8]) -> rusqlite::Result<Option<String>> {
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.query_row(
            "SELECT storage_path FROM server_blobs WHERE vault_id = ?1 AND blob_hash = ?2",
            params![vault_id, blob_hash],
            |r| r.get(0),
        )
        .optional()
    }

    pub fn revoke_device(&self, vault_id: &[u8], device_id: &[u8]) -> rusqlite::Result<Option<i64>> {
        let now = now_ms();
        let conn = self.conn.lock().expect("db lock poisoned");
        let changed = conn.execute(
            "UPDATE device_credentials
             SET revoked_at_ms = ?1
             WHERE vault_id = ?2 AND device_id = ?3 AND revoked_at_ms IS NULL",
            params![now, vault_id, device_id],
        )?;
        if changed > 0 {
            Ok(Some(now))
        } else {
            Ok(None)
        }
    }
}

/// Validates that a blob filename is a single, relative, hex-addressed `.bin` filename
/// with no path separators or traversal segments.
pub fn is_safe_blob_filename(filename: &str) -> bool {
    if filename.is_empty() || filename.len() > 128 {
        return false;
    }
    if filename.contains('/') || filename.contains('\\') || filename.contains('\0') || filename.contains("..") {
        return false;
    }
    let mut components = Path::new(filename).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return false;
    }
    filename
        .strip_suffix(".bin")
        .is_some_and(|stem| stem.len() == 64 && stem.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
