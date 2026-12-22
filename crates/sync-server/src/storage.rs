use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, ErrorCode, OptionalExtension};
use sha2::{Digest, Sha256};

const SERVER_INIT_SQL: &str = include_str!("../migrations/0001_server_init.sql");

pub const MAX_PULL_LIMIT: u32 = 500;
pub const DEFAULT_MAX_VAULT_BLOB_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_GLOBAL_BLOB_BYTES: u64 = 4 * 1024 * 1024 * 1024;

static TEMP_BLOB_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("op conflict for existing op_id")]
    Conflict,
    #[error("key epoch too old; minimum allowed is {min_key_epoch}")]
    EpochTooOld { min_key_epoch: u64 },
    #[error("invalid key epoch {0}")]
    InvalidKeyEpoch(u64),
    #[error("device is revoked or unauthorized")]
    Revoked,
    #[error("device lacks admin privileges")]
    Forbidden,
    #[error("device already exists or token hash already registered")]
    DeviceConflict,
    #[error("resource not found")]
    NotFound,
    #[error("blob storage quota exceeded")]
    QuotaExceeded,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("database lock poisoned")]
    LockPoisoned,
    #[error("blocking task failed: {0}")]
    TaskJoin(String),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type OpAppendError = StorageError;

#[derive(Debug, Clone)]
pub struct AuthDevice {
    pub device_id: Vec<u8>,
    pub vault_id: Vec<u8>,
    pub signing_pubkey: Vec<u8>,
    pub is_admin: bool,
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

#[derive(Debug, Clone)]
struct OwnedPendingOp {
    op_id: Vec<u8>,
    key_epoch: u64,
    payload_cipher: Vec<u8>,
    signature_ed25519: Vec<u8>,
}

#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
    blob_dir: PathBuf,
    max_vault_blob_bytes: Arc<AtomicU64>,
    max_global_blob_bytes: Arc<AtomicU64>,
}

impl Storage {
    pub fn open(db_path: impl AsRef<Path>, blob_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let conn = Connection::open(db_path)?;
        Self::init_conn(conn, blob_dir)
    }

    pub fn open_in_memory(blob_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn, blob_dir)
    }

    fn init_conn(conn: Connection, blob_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.execute_batch(SERVER_INIT_SQL)?;
        let blob_dir = blob_dir.into();
        std::fs::create_dir_all(&blob_dir)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            blob_dir,
            max_vault_blob_bytes: Arc::new(AtomicU64::new(DEFAULT_MAX_VAULT_BLOB_BYTES)),
            max_global_blob_bytes: Arc::new(AtomicU64::new(DEFAULT_MAX_GLOBAL_BLOB_BYTES)),
        })
    }

    pub fn set_blob_quotas(&self, max_vault_bytes: u64, max_global_bytes: u64) {
        self.max_vault_blob_bytes
            .store(max_vault_bytes, Ordering::Relaxed);
        self.max_global_blob_bytes
            .store(max_global_bytes, Ordering::Relaxed);
    }

    pub fn blob_dir(&self) -> &Path {
        &self.blob_dir
    }

    async fn with_conn<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| StorageError::LockPoisoned)?;
            f(&mut guard)
        })
        .await
        .map_err(|e| StorageError::TaskJoin(e.to_string()))?
    }

    /// Registers a device for a vault synchronously (intended for provisioning and test setup).
    /// The first device registered in a vault defaults to `is_admin = true`; subsequent devices
    /// default to `is_admin = false`. Never silently un-revokes or moves a device across vaults.
    pub fn register_device_for_vault(
        &self,
        vault_id: &[u8],
        device_id: &[u8],
        signing_pubkey: &[u8],
        token_sha256: &[u8; 32],
    ) -> Result<(), StorageError> {
        self.register_device_internal(vault_id, device_id, signing_pubkey, token_sha256, None)
    }

    /// Registers a device for a vault with an explicit admin role.
    /// Never silently un-revokes or overwrites an existing `(vault_id, device_id)` or `token_sha256`.
    pub fn register_device_with_role(
        &self,
        vault_id: &[u8],
        device_id: &[u8],
        signing_pubkey: &[u8],
        token_sha256: &[u8; 32],
        is_admin: bool,
    ) -> Result<(), StorageError> {
        self.register_device_internal(
            vault_id,
            device_id,
            signing_pubkey,
            token_sha256,
            Some(is_admin),
        )
    }

    fn register_device_internal(
        &self,
        vault_id: &[u8],
        device_id: &[u8],
        signing_pubkey: &[u8],
        token_sha256: &[u8; 32],
        explicit_admin: Option<bool>,
    ) -> Result<(), StorageError> {
        if vault_id.is_empty() || device_id.is_empty() || signing_pubkey.is_empty() {
            return Err(StorageError::InvalidInput(
                "vault_id, device_id, and signing_pubkey must be non-empty".to_string(),
            ));
        }

        let now = now_ms();
        let mut conn = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = conn.transaction()?;

        tx.execute(
            "INSERT OR IGNORE INTO vaults (vault_id, created_at_ms) VALUES (?1, ?2)",
            params![vault_id, now],
        )?;

        let existing: Option<Option<i64>> = tx
            .query_row(
                "SELECT revoked_at_ms FROM device_credentials WHERE vault_id = ?1 AND device_id = ?2",
                params![vault_id, device_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(StorageError::DeviceConflict);
        }

        let is_admin = match explicit_admin {
            Some(flag) => flag,
            None => {
                let has_devices: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM device_credentials WHERE vault_id = ?1)",
                    params![vault_id],
                    |r| r.get::<_, i64>(0),
                )? != 0;
                !has_devices
            }
        };

        let insert_res = tx.execute(
            "INSERT INTO device_credentials (
                vault_id, device_id, signing_pubkey, token_hash_sha256, is_admin, revoked_at_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
            params![
                vault_id,
                device_id,
                signing_pubkey,
                token_sha256.as_slice(),
                if is_admin { 1i64 } else { 0i64 },
                now
            ],
        );

        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                return Err(StorageError::DeviceConflict);
            }
            Err(err) => return Err(StorageError::Sqlite(err)),
        }

        tx.commit()?;
        Ok(())
    }

    pub async fn authenticate_token(
        &self,
        token_sha256: &[u8; 32],
    ) -> Result<Option<AuthDevice>, StorageError> {
        let token_hash = *token_sha256;
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT device_id, vault_id, signing_pubkey, is_admin
                 FROM device_credentials
                 WHERE token_hash_sha256 = ?1 AND revoked_at_ms IS NULL",
                params![token_hash.as_slice()],
                |r| {
                    Ok(AuthDevice {
                        device_id: r.get(0)?,
                        vault_id: r.get(1)?,
                        signing_pubkey: r.get(2)?,
                        is_admin: r.get::<_, i64>(3)? != 0,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
        })
        .await
    }

    pub async fn append_ops_batch(
        &self,
        vault_id: &[u8],
        device_id: &[u8],
        ops: &[PendingOp<'_>],
    ) -> Result<Vec<(i64, bool)>, StorageError> {
        let vault_id = vault_id.to_vec();
        let device_id = device_id.to_vec();
        let owned_ops: Vec<OwnedPendingOp> = ops
            .iter()
            .map(|op| OwnedPendingOp {
                op_id: op.op_id.to_vec(),
                key_epoch: op.key_epoch,
                payload_cipher: op.payload_cipher.to_vec(),
                signature_ed25519: op.signature_ed25519.to_vec(),
            })
            .collect();

        self.with_conn(move |conn| {
            let now = now_ms();
            let tx = conn.transaction()?;

            // Re-verify caller is still active inside the mutating transaction.
            let revoked_state: Option<Option<i64>> = tx
                .query_row(
                    "SELECT revoked_at_ms FROM device_credentials WHERE vault_id = ?1 AND device_id = ?2",
                    params![&vault_id, &device_id],
                    |r| r.get(0),
                )
                .optional()?;
            match revoked_state {
                Some(None) => {}
                _ => return Err(StorageError::Revoked),
            }

            let min_epoch_i64: i64 = tx
                .query_row(
                    "SELECT min_key_epoch FROM vaults WHERE vault_id = ?1",
                    params![&vault_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StorageError::NotFound)?;
            let min_key_epoch = u64::try_from(min_epoch_i64).unwrap_or(1);

            let mut out = Vec::with_capacity(owned_ops.len());
            for op in &owned_ops {
                let key_epoch_i64 = i64::try_from(op.key_epoch)
                    .map_err(|_| StorageError::InvalidKeyEpoch(op.key_epoch))?;
                if op.key_epoch < min_key_epoch {
                    return Err(StorageError::EpochTooOld { min_key_epoch });
                }

                if let Some((
                    existing_cursor,
                    existing_device_id,
                    existing_key_epoch,
                    existing_payload_cipher,
                    existing_sig,
                )) = tx
                    .query_row(
                        "SELECT cursor, device_id, key_epoch, payload_cipher, signature_ed25519
                         FROM sync_ops
                         WHERE vault_id = ?1 AND op_id = ?2",
                        params![&vault_id, &op.op_id],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, Vec<u8>>(1)?,
                                r.get::<_, i64>(2)?,
                                r.get::<_, Vec<u8>>(3)?,
                                r.get::<_, Vec<u8>>(4)?,
                            ))
                        },
                    )
                    .optional()?
                {
                    if existing_device_id == device_id
                        && existing_key_epoch == key_epoch_i64
                        && existing_payload_cipher == op.payload_cipher
                        && existing_sig == op.signature_ed25519
                    {
                        out.push((existing_cursor, true));
                        continue;
                    }
                    return Err(StorageError::Conflict);
                }

                tx.execute(
                    "INSERT INTO sync_ops (
                        vault_id, op_id, device_id, key_epoch, payload_cipher, signature_ed25519, received_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        &vault_id,
                        &op.op_id,
                        &device_id,
                        key_epoch_i64,
                        &op.payload_cipher,
                        &op.signature_ed25519,
                        now
                    ],
                )?;
                out.push((tx.last_insert_rowid(), false));
            }

            tx.commit()?;
            Ok(out)
        })
        .await
    }

    pub async fn pull_ops(
        &self,
        vault_id: &[u8],
        since: i64,
        limit: u32,
    ) -> Result<Vec<StoredOp>, StorageError> {
        let vault_id = vault_id.to_vec();
        self.with_conn(move |conn| {
            // Allow up to MAX_PULL_LIMIT + 1 so callers can detect `has_more`.
            let capped = limit.clamp(1, MAX_PULL_LIMIT + 1) as i64;
            let mut stmt = conn.prepare(
                "SELECT cursor, op_id, device_id, key_epoch, payload_cipher, signature_ed25519, received_at_ms
                 FROM sync_ops
                 WHERE vault_id = ?1 AND cursor > ?2
                 ORDER BY cursor ASC
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![&vault_id, since, capped], |r| {
                let raw_epoch: i64 = r.get(3)?;
                let key_epoch = u64::try_from(raw_epoch).unwrap_or(0);
                Ok(StoredOp {
                    cursor: r.get(0)?,
                    op_id: r.get(1)?,
                    device_id: r.get(2)?,
                    key_epoch,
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
        })
        .await
    }

    pub async fn set_min_key_epoch(
        &self,
        vault_id: &[u8],
        min_epoch: u64,
    ) -> Result<u64, StorageError> {
        if min_epoch == 0 {
            return Err(StorageError::InvalidKeyEpoch(min_epoch));
        }
        let min_epoch_i64 =
            i64::try_from(min_epoch).map_err(|_| StorageError::InvalidKeyEpoch(min_epoch))?;
        let vault_id = vault_id.to_vec();

        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let current_i64: i64 = tx
                .query_row(
                    "SELECT min_key_epoch FROM vaults WHERE vault_id = ?1",
                    params![&vault_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StorageError::NotFound)?;
            let current = u64::try_from(current_i64).unwrap_or(1);

            if min_epoch < current {
                return Err(StorageError::EpochTooOld {
                    min_key_epoch: current,
                });
            }
            if min_epoch > current {
                tx.execute(
                    "UPDATE vaults SET min_key_epoch = ?1 WHERE vault_id = ?2",
                    params![min_epoch_i64, &vault_id],
                )?;
            }
            tx.commit()?;
            Ok(min_epoch)
        })
        .await
    }

    pub async fn record_blob(
        &self,
        vault_id: &[u8],
        device_id: &[u8],
        blob_hash: &[u8],
        size_bytes: usize,
        storage_path: &str,
    ) -> Result<(), StorageError> {
        if !is_safe_blob_filename(storage_path) {
            return Err(StorageError::InvalidInput(
                "unsafe blob filename".to_string(),
            ));
        }
        if blob_hash.len() != 32 {
            return Err(StorageError::InvalidInput(
                "blob_hash must be 32 bytes".to_string(),
            ));
        }
        let size_i64 = i64::try_from(size_bytes).map_err(|_| StorageError::QuotaExceeded)?;
        let size_u64 = size_bytes as u64;

        let vault_id = vault_id.to_vec();
        let device_id = device_id.to_vec();
        let blob_hash = blob_hash.to_vec();
        let storage_path = storage_path.to_string();
        let max_vault = self.max_vault_blob_bytes.load(Ordering::Relaxed);
        let max_global = self.max_global_blob_bytes.load(Ordering::Relaxed);

        self.with_conn(move |conn| {
            let now = now_ms();
            let tx = conn.transaction()?;

            // Re-verify caller is still active inside the mutating transaction.
            let revoked_state: Option<Option<i64>> = tx
                .query_row(
                    "SELECT revoked_at_ms FROM device_credentials WHERE vault_id = ?1 AND device_id = ?2",
                    params![&vault_id, &device_id],
                    |r| r.get(0),
                )
                .optional()?;
            match revoked_state {
                Some(None) => {}
                _ => return Err(StorageError::Revoked),
            }

            if let Some(existing_size) = tx
                .query_row(
                    "SELECT size_bytes FROM server_blobs WHERE vault_id = ?1 AND blob_hash = ?2",
                    params![&vault_id, &blob_hash],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            {
                if existing_size == size_i64 {
                    tx.commit()?;
                    return Ok(());
                }
                return Err(StorageError::Conflict);
            }

            let vault_used_i64: i64 = tx.query_row(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM server_blobs WHERE vault_id = ?1",
                params![&vault_id],
                |r| r.get(0),
            )?;
            let global_used_i64: i64 = tx.query_row(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM server_blobs",
                [],
                |r| r.get(0),
            )?;
            let vault_used = u64::try_from(vault_used_i64).unwrap_or(u64::MAX);
            let global_used = u64::try_from(global_used_i64).unwrap_or(u64::MAX);

            if vault_used.saturating_add(size_u64) > max_vault
                || global_used.saturating_add(size_u64) > max_global
            {
                return Err(StorageError::QuotaExceeded);
            }

            tx.execute(
                "INSERT INTO server_blobs (vault_id, blob_hash, size_bytes, storage_path, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![&vault_id, &blob_hash, size_i64, &storage_path, now],
            )?;

            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn lookup_blob_path(
        &self,
        vault_id: &[u8],
        blob_hash: &[u8],
    ) -> Result<Option<String>, StorageError> {
        let vault_id = vault_id.to_vec();
        let blob_hash = blob_hash.to_vec();
        self.with_conn(move |conn| {
            let path: Option<String> = conn
                .query_row(
                    "SELECT storage_path FROM server_blobs WHERE vault_id = ?1 AND blob_hash = ?2",
                    params![&vault_id, &blob_hash],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(ref p) = path {
                if !is_safe_blob_filename(p) {
                    return Err(StorageError::InvalidInput(
                        "unsafe blob filename stored".to_string(),
                    ));
                }
            }
            Ok(path)
        })
        .await
    }

    pub async fn revoke_device(
        &self,
        vault_id: &[u8],
        caller_device_id: &[u8],
        target_device_id: &[u8],
    ) -> Result<i64, StorageError> {
        let vault_id = vault_id.to_vec();
        let caller_device_id = caller_device_id.to_vec();
        let target_device_id = target_device_id.to_vec();

        self.with_conn(move |conn| {
            let now = now_ms();
            let tx = conn.transaction()?;

            // Re-verify caller is active AND admin inside the mutating transaction.
            let caller_row: Option<(i64, Option<i64>)> = tx
                .query_row(
                    "SELECT is_admin, revoked_at_ms
                     FROM device_credentials
                     WHERE vault_id = ?1 AND device_id = ?2",
                    params![&vault_id, &caller_device_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            match caller_row {
                Some((_, Some(_))) | None => return Err(StorageError::Revoked),
                Some((0, None)) => return Err(StorageError::Forbidden),
                Some((_, None)) => {}
            }

            let target_row: Option<Option<i64>> = tx
                .query_row(
                    "SELECT revoked_at_ms
                     FROM device_credentials
                     WHERE vault_id = ?1 AND device_id = ?2",
                    params![&vault_id, &target_device_id],
                    |r| r.get(0),
                )
                .optional()?;

            match target_row {
                None => Err(StorageError::NotFound),
                Some(Some(existing_revoked_at)) => {
                    tx.commit()?;
                    Ok(existing_revoked_at)
                }
                Some(None) => {
                    tx.execute(
                        "UPDATE device_credentials
                         SET revoked_at_ms = ?1
                         WHERE vault_id = ?2 AND device_id = ?3 AND revoked_at_ms IS NULL",
                        params![now, &vault_id, &target_device_id],
                    )?;
                    tx.commit()?;
                    Ok(now)
                }
            }
        })
        .await
    }

    /// Atomically writes `data` to `blob_dir/filename` by creating a unique temporary file in
    /// `blob_dir`, writing all bytes, calling `sync_all`, and renaming into place.
    /// Cleans up the temporary file on any error so corrupt `<sha256>.bin` files never appear.
    pub async fn write_blob_atomic(
        &self,
        blob_dir: &Path,
        filename: &str,
        data: &[u8],
    ) -> Result<(), StorageError> {
        if !is_safe_blob_filename(filename) {
            return Err(StorageError::InvalidInput(
                "unsafe blob filename".to_string(),
            ));
        }

        let blob_dir = blob_dir.to_path_buf();
        let filename = filename.to_string();
        let data = data.to_vec();

        tokio::task::spawn_blocking(move || write_blob_atomic_sync(&blob_dir, &filename, &data))
            .await
            .map_err(|e| StorageError::TaskJoin(e.to_string()))?
    }
}

fn write_blob_atomic_sync(blob_dir: &Path, filename: &str, data: &[u8]) -> Result<(), StorageError> {
    if !is_safe_blob_filename(filename) {
        return Err(StorageError::InvalidInput(
            "unsafe blob filename".to_string(),
        ));
    }

    std::fs::create_dir_all(blob_dir)?;
    let dest_path = blob_dir.join(filename);
    let seq = TEMP_BLOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp.{}.{}.{}.part", filename, std::process::id(), seq);
    let tmp_path = blob_dir.join(tmp_name);

    let result: std::io::Result<()> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, &dest_path)?;
        if let Ok(dir) = std::fs::File::open(blob_dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }
    Ok(())
}

/// Validates that a blob filename is a single, relative, hex-addressed `.bin` filename
/// with no path separators or traversal segments.
pub fn is_safe_blob_filename(filename: &str) -> bool {
    if filename.is_empty() || filename.len() > 128 {
        return false;
    }
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename.contains("..")
    {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_blob_dir(name: &str) -> PathBuf {
        let seq = TEMP_BLOB_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "sync_server_storage_unit_{}_{}_{}",
            name,
            std::process::id(),
            seq
        ))
    }

    #[tokio::test]
    async fn register_device_prevents_unrevoke_and_cross_vault_overwrite() {
        let dir = temp_blob_dir("reg");
        let storage = Storage::open_in_memory(&dir).unwrap();

        let tok1 = sha256_bytes(b"tok-1");
        let tok2 = sha256_bytes(b"tok-2");
        let tok3 = sha256_bytes(b"tok-3");

        // First device in vault-a becomes admin.
        storage
            .register_device_for_vault(b"vault-a", b"dev-1", b"pk-1", &tok1)
            .unwrap();
        let auth1 = storage.authenticate_token(&tok1).await.unwrap().unwrap();
        assert!(auth1.is_admin);

        // Second device in vault-a defaults to non-admin.
        storage
            .register_device_for_vault(b"vault-a", b"dev-2", b"pk-2", &tok2)
            .unwrap();
        let auth2 = storage.authenticate_token(&tok2).await.unwrap().unwrap();
        assert!(!auth2.is_admin);

        // Same device_id in vault-b is allowed and isolated (composite PK (vault_id, device_id)).
        storage
            .register_device_for_vault(b"vault-b", b"dev-1", b"pk-3", &tok3)
            .unwrap();
        assert!(storage.authenticate_token(&tok1).await.unwrap().is_some());
        assert!(storage.authenticate_token(&tok3).await.unwrap().is_some());

        // Revoke dev-2 in vault-a, then attempt to re-register -> must fail with DeviceConflict.
        storage
            .revoke_device(b"vault-a", b"dev-1", b"dev-2")
            .await
            .unwrap();
        let tok_new = sha256_bytes(b"tok-new");
        let err = storage
            .register_device_for_vault(b"vault-a", b"dev-2", b"pk-2", &tok_new)
            .unwrap_err();
        assert!(matches!(err, StorageError::DeviceConflict));
        assert!(storage.authenticate_token(&tok2).await.unwrap().is_none());

        // Duplicate token hash rejected.
        let err_tok = storage
            .register_device_with_role(b"vault-b", b"dev-9", b"pk-9", &tok1, false)
            .unwrap_err();
        assert!(matches!(err_tok, StorageError::DeviceConflict));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn append_ops_conflict_epoch_and_revocation_enforced_atomically() {
        let dir = temp_blob_dir("ops");
        let storage = Storage::open_in_memory(&dir).unwrap();
        let tok1 = sha256_bytes(b"tok-ops-1");
        let tok2 = sha256_bytes(b"tok-ops-2");
        storage
            .register_device_for_vault(b"vault-1", b"dev-1", b"pk-1", &tok1)
            .unwrap();
        storage
            .register_device_for_vault(b"vault-1", b"dev-2", b"pk-2", &tok2)
            .unwrap();

        let op1 = PendingOp {
            op_id: b"op-1",
            key_epoch: 1,
            payload_cipher: b"cipher-1",
            signature_ed25519: b"sig-1",
        };
        let res = storage
            .append_ops_batch(b"vault-1", b"dev-1", &[op1.clone()])
            .await
            .unwrap();
        assert_eq!(res.len(), 1);
        assert!(!res[0].1);

        // Identical op_id deduplicates.
        let res_dup = storage
            .append_ops_batch(b"vault-1", b"dev-1", &[op1])
            .await
            .unwrap();
        assert_eq!(res_dup, vec![(res[0].0, true)]);

        // Same op_id with different payload -> Conflict & atomic rollback of earlier op in batch.
        let fresh_op = PendingOp {
            op_id: b"op-fresh",
            key_epoch: 1,
            payload_cipher: b"fresh",
            signature_ed25519: b"sig-fresh",
        };
        let conflict_op = PendingOp {
            op_id: b"op-1",
            key_epoch: 1,
            payload_cipher: b"tampered-cipher",
            signature_ed25519: b"sig-1",
        };
        let err = storage
            .append_ops_batch(b"vault-1", b"dev-1", &[fresh_op, conflict_op])
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::Conflict));

        // Same op_id from different device -> Conflict.
        let other_dev_op = PendingOp {
            op_id: b"op-1",
            key_epoch: 1,
            payload_cipher: b"cipher-1",
            signature_ed25519: b"sig-1",
        };
        let err2 = storage
            .append_ops_batch(b"vault-1", b"dev-2", &[other_dev_op])
            .await
            .unwrap_err();
        assert!(matches!(err2, StorageError::Conflict));

        // Verify `op-fresh` was rolled back.
        let pulled = storage.pull_ops(b"vault-1", 0, 10).await.unwrap();
        assert_eq!(pulled.len(), 1);

        // Epoch enforcement (monotonic set_min_key_epoch + > i64::MAX check).
        assert_eq!(storage.set_min_key_epoch(b"vault-1", 3).await.unwrap(), 3);
        let dec_err = storage.set_min_key_epoch(b"vault-1", 2).await.unwrap_err();
        assert!(matches!(
            dec_err,
            StorageError::EpochTooOld { min_key_epoch: 3 }
        ));

        let old_op = PendingOp {
            op_id: b"op-old",
            key_epoch: 2,
            payload_cipher: b"c",
            signature_ed25519: b"s",
        };
        let old_err = storage
            .append_ops_batch(b"vault-1", b"dev-1", &[old_op])
            .await
            .unwrap_err();
        assert!(matches!(
            old_err,
            StorageError::EpochTooOld { min_key_epoch: 3 }
        ));

        let huge_op = PendingOp {
            op_id: b"op-huge",
            key_epoch: (i64::MAX as u64) + 1,
            payload_cipher: b"c",
            signature_ed25519: b"s",
        };
        let huge_err = storage
            .append_ops_batch(b"vault-1", b"dev-1", &[huge_op])
            .await
            .unwrap_err();
        assert!(matches!(huge_err, StorageError::InvalidKeyEpoch(_)));

        // Non-admin cannot revoke; admin can revoke; revoked cannot append.
        let forb = storage
            .revoke_device(b"vault-1", b"dev-2", b"dev-1")
            .await
            .unwrap_err();
        assert!(matches!(forb, StorageError::Forbidden));

        let ts1 = storage
            .revoke_device(b"vault-1", b"dev-1", b"dev-2")
            .await
            .unwrap();
        let ts2 = storage
            .revoke_device(b"vault-1", b"dev-1", b"dev-2")
            .await
            .unwrap();
        assert_eq!(ts1, ts2);

        let rev_op = PendingOp {
            op_id: b"op-rev",
            key_epoch: 3,
            payload_cipher: b"c",
            signature_ed25519: b"s",
        };
        let rev_err = storage
            .append_ops_batch(b"vault-1", b"dev-2", &[rev_op])
            .await
            .unwrap_err();
        assert!(matches!(rev_err, StorageError::Revoked));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn blob_quota_and_atomic_write_and_cleanup() {
        let dir = temp_blob_dir("blobs");
        let storage = Storage::open_in_memory(&dir).unwrap();
        storage.set_blob_quotas(10, 15);

        let tok_a = sha256_bytes(b"tok-blob-a");
        let tok_b = sha256_bytes(b"tok-blob-b");
        storage
            .register_device_for_vault(b"vault-a", b"dev-a", b"pk-a", &tok_a)
            .unwrap();
        storage
            .register_device_for_vault(b"vault-b", b"dev-b", b"pk-b", &tok_b)
            .unwrap();

        let data1 = b"12345678"; // 8 bytes
        let h1 = sha256_bytes(data1);
        let f1 = format!("{}.bin", hex::encode(h1));
        storage
            .write_blob_atomic(storage.blob_dir(), &f1, data1)
            .await
            .unwrap();
        storage
            .record_blob(b"vault-a", b"dev-a", &h1, data1.len(), &f1)
            .await
            .unwrap();
        assert_eq!(std::fs::read(dir.join(&f1)).unwrap(), data1);

        // No temp files left behind
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);

        // Idempotent re-record doesn't double-count quota
        storage
            .record_blob(b"vault-a", b"dev-a", &h1, data1.len(), &f1)
            .await
            .unwrap();

        // Exceed per-vault quota (8 + 5 > 10)
        let data2 = b"12345";
        let h2 = sha256_bytes(data2);
        let f2 = format!("{}.bin", hex::encode(h2));
        let err_vault = storage
            .record_blob(b"vault-a", b"dev-a", &h2, data2.len(), &f2)
            .await
            .unwrap_err();
        assert!(matches!(err_vault, StorageError::QuotaExceeded));

        // Exceed global quota from vault-b (8 + 8 > 15)
        let err_global = storage
            .record_blob(b"vault-b", b"dev-b", &h2, 8, &f2)
            .await
            .unwrap_err();
        assert!(matches!(err_global, StorageError::QuotaExceeded));

        // Unsafe filename rejected
        let err_unsafe = storage
            .write_blob_atomic(storage.blob_dir(), "../evil.bin", b"bad")
            .await
            .unwrap_err();
        assert!(matches!(err_unsafe, StorageError::InvalidInput(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
