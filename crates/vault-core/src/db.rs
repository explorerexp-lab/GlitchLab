use std::collections::HashMap;
use std::fmt;
use std::hint::black_box;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sync_proto::canonical_op_signing_bytes;
use uuid::Uuid;
use vault_crypto::{
    build_aad, decrypt_v1, encrypt_v1, sign_bytes, DerivedSubkeys, DeviceKeypair, MasterKey,
};

use crate::crdt::{decide_lww, MergeDecision, NoteCrdtOp, NoteOpKind};
use crate::CoreError;

const INIT_SQL: &str = include_str!("../migrations/0001_init.sql");

#[derive(Clone, PartialEq, Eq)]
pub struct NoteRecord {
    pub note_id: Vec<u8>,
    pub key_epoch: u64,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub is_deleted: bool,
    pub conflict_of_id: Option<Vec<u8>>,
    pub updated_at_ms: i64,
    pub dirty_sync: bool,
}

impl fmt::Debug for NoteRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoteRecord")
            .field("note_id", &self.note_id)
            .field("key_epoch", &self.key_epoch)
            .field("title", &"<redacted>")
            .field("body", &"<redacted>")
            .field("tags", &format_args!("<redacted count={}>", self.tags.len()))
            .field("is_deleted", &self.is_deleted)
            .field("conflict_of_id", &self.conflict_of_id)
            .field("updated_at_ms", &self.updated_at_ms)
            .field("dirty_sync", &self.dirty_sync)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct OutboxRow {
    pub op_id: Vec<u8>,
    pub entity_id: Vec<u8>,
    pub key_epoch: u64,
    pub payload_cipher: Vec<u8>,
    pub signature_ed25519: Vec<u8>,
    pub attempts: i64,
}

#[derive(Serialize, Deserialize)]
struct NoteRowPlaintext {
    title: String,
    body: String,
    tags: Vec<String>,
}

impl NoteRowPlaintext {
    fn scrub(mut self) {
        scrub_string(&mut self.title);
        scrub_string(&mut self.body);
        for mut tag in self.tags.drain(..) {
            scrub_string(&mut tag);
        }
    }
}

fn scrub_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    bytes.fill(0);
    black_box(&bytes);
}

fn scrub_note_record(rec: &mut NoteRecord) {
    scrub_string(&mut rec.title);
    scrub_string(&mut rec.body);
    for mut tag in rec.tags.drain(..) {
        scrub_string(&mut tag);
    }
}

struct UnlockedState {
    subkeys: DerivedSubkeys,
    notes: HashMap<Vec<u8>, NoteRecord>,
    fts_conn: Connection,
}

impl UnlockedState {
    fn scrub_in_memory(&mut self) {
        let _ = self.fts_conn.execute("DELETE FROM notes_fts", []);
        for (_, mut rec) in self.notes.drain() {
            scrub_note_record(&mut rec);
        }
    }
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        self.scrub_in_memory();
    }
}

struct Inner {
    conn: Connection,
    unlocked: Option<UnlockedState>,
}

pub struct VaultDb {
    inner: Mutex<Inner>,
}

fn note_row_aad(vault_id: &[u8], note_id: &[u8], key_epoch: u64) -> Vec<u8> {
    let mut item = Vec::with_capacity(note_id.len() + 8);
    item.extend_from_slice(note_id);
    item.extend_from_slice(&key_epoch.to_be_bytes());
    build_aad(vault_id, &item, "note_row")
}

fn encrypt_note_row(
    enc_key: &[u8; 32],
    vault_id: &[u8],
    note_id: &[u8],
    key_epoch: u64,
    title: &str,
    body: &str,
    tags: &[String],
) -> Result<Vec<u8>, CoreError> {
    let payload = NoteRowPlaintext {
        title: title.to_string(),
        body: body.to_string(),
        tags: tags.to_vec(),
    };
    let mut json = serde_json::to_vec(&payload)?;
    payload.scrub();
    let aad = note_row_aad(vault_id, note_id, key_epoch);
    let res = encrypt_v1(enc_key, &aad, &json);
    json.fill(0);
    black_box(&json);
    Ok(res?)
}

fn decrypt_note_row(
    enc_key: &[u8; 32],
    vault_id: &[u8],
    note_id: &[u8],
    key_epoch: u64,
    content_cipher: &[u8],
) -> Result<NoteRowPlaintext, CoreError> {
    let aad = note_row_aad(vault_id, note_id, key_epoch);
    let mut json = decrypt_v1(enc_key, &aad, content_cipher)?;
    let parsed = serde_json::from_slice::<NoteRowPlaintext>(&json);
    json.fill(0);
    black_box(&json);
    Ok(parsed?)
}

fn create_in_memory_fts() -> Result<Connection, CoreError> {
    let fts_conn = Connection::open_in_memory()?;
    fts_conn.execute_batch(
        "CREATE VIRTUAL TABLE notes_fts USING fts5(
            note_id_b64 UNINDEXED,
            title_plain,
            body_plain,
            tags_json
        );",
    )?;
    Ok(fts_conn)
}

fn sync_fts_entry(fts_conn: &Connection, rec: &NoteRecord) -> Result<(), CoreError> {
    let b64 = BASE64.encode(&rec.note_id);
    fts_conn.execute(
        "DELETE FROM notes_fts WHERE note_id_b64 = ?1",
        params![b64],
    )?;
    if !rec.is_deleted {
        let tags_json = serde_json::to_string(&rec.tags)?;
        fts_conn.execute(
            "INSERT INTO notes_fts(note_id_b64, title_plain, body_plain, tags_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![b64, rec.title, rec.body, tags_json],
        )?;
    }
    Ok(())
}

fn derive_conflict_note_id(note_id: &[u8], op_id: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"vaultnotes-conflict-v1\0");
    hasher.update((note_id.len() as u32).to_be_bytes());
    hasher.update(note_id);
    hasher.update((op_id.len() as u32).to_be_bytes());
    hasher.update(op_id);
    hasher.finalize()[..16].to_vec()
}

fn validate_epoch_and_clock(key_epoch: u64, lamport_clock: u64) -> Result<(), CoreError> {
    if key_epoch == 0 || key_epoch > i64::MAX as u64 {
        return Err(CoreError::Sync(format!("invalid key_epoch: {key_epoch}")));
    }
    if lamport_clock > i64::MAX as u64 {
        return Err(CoreError::Sync(format!(
            "invalid lamport_clock: {lamport_clock}"
        )));
    }
    Ok(())
}

impl VaultDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
        conn.execute_batch(INIT_SQL)?;
        Ok(Self {
            inner: Mutex::new(Inner {
                conn,
                unlocked: None,
            }),
        })
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
        conn.execute_batch(INIT_SQL)?;
        Ok(Self {
            inner: Mutex::new(Inner {
                conn,
                unlocked: None,
            }),
        })
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner
            .lock()
            .map(|guard| guard.unlocked.is_some())
            .unwrap_or(false)
    }

    /// Unlocks the vault in memory using `master_key`, decrypting stored note rows
    /// strictly into the in-memory note cache and in-memory FTS5 index.
    pub fn unlock(&mut self, master_key: &MasterKey) -> Result<(), CoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let subkeys = vault_crypto::derive_subkeys(master_key)?;
        let fts_conn = create_in_memory_fts()?;
        let mut notes = HashMap::new();

        let raw_rows: Vec<(Vec<u8>, i64, Vec<u8>, i64, Option<Vec<u8>>, i64, i64)> = {
            let mut stmt = inner.conn.prepare(
                "SELECT note_id, key_epoch, content_cipher, is_deleted, conflict_of_id,
                        updated_at_ms, dirty_sync
                 FROM notes",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?;
            let mut collected = Vec::new();
            for row in rows {
                collected.push(row?);
            }
            collected
        };

        if !raw_rows.is_empty() {
            let vault_id: Vec<u8> = inner.conn.query_row(
                "SELECT vault_id FROM vault_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )?;

            for (
                note_id,
                key_epoch_i64,
                content_cipher,
                is_deleted_i64,
                conflict_of_id,
                updated_at_ms,
                dirty_sync_i64,
            ) in raw_rows
            {
                let key_epoch = u64::try_from(key_epoch_i64)
                    .map_err(|_| CoreError::Sync("negative key_epoch in db".into()))?;
                let plain = decrypt_note_row(
                    &subkeys.enc_key,
                    &vault_id,
                    &note_id,
                    key_epoch,
                    &content_cipher,
                )?;
                let rec = NoteRecord {
                    note_id: note_id.clone(),
                    key_epoch,
                    title: plain.title,
                    body: plain.body,
                    tags: plain.tags,
                    is_deleted: is_deleted_i64 != 0,
                    conflict_of_id,
                    updated_at_ms,
                    dirty_sync: dirty_sync_i64 != 0,
                };
                sync_fts_entry(&fts_conn, &rec)?;
                notes.insert(note_id, rec);
            }
        }

        if let Some(mut prev) = inner.unlocked.take() {
            prev.scrub_in_memory();
        }
        inner.unlocked = Some(UnlockedState {
            subkeys,
            notes,
            fts_conn,
        });
        Ok(())
    }

    /// Locks the vault: scrubs in-memory FTS5 index, plaintext cache, and key material,
    /// truncates the SQLite WAL via `PRAGMA wal_checkpoint(TRUNCATE)`, and marks locked.
    pub fn lock(&mut self) -> Result<(), CoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        if let Some(mut state) = inner.unlocked.take() {
            state.scrub_in_memory();
        }
        inner.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn init_vault_meta(
        &self,
        vault_id: &[u8],
        kdf_alg: &str,
        kdf_params_json: &str,
        wrapped_master_key: &[u8],
        wrapped_recovery_key: &[u8],
        key_epoch: u64,
    ) -> Result<(), CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let now = now_ms();
        inner.conn.execute(
            "INSERT INTO vault_meta (
                id, vault_id, kdf_alg, kdf_params_json,
                wrapped_master_key, wrapped_recovery_key,
                key_epoch, last_server_cursor, created_at_ms
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            params![
                vault_id,
                kdf_alg,
                kdf_params_json,
                wrapped_master_key,
                wrapped_recovery_key,
                key_epoch as i64,
                now
            ],
        )?;
        Ok(())
    }

    pub fn vault_id(&self) -> Result<Vec<u8>, CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let id: Vec<u8> = inner
            .conn
            .query_row("SELECT vault_id FROM vault_meta WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        Ok(id)
    }

    pub fn last_server_cursor(&self) -> Result<i64, CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let c: i64 = inner.conn.query_row(
            "SELECT last_server_cursor FROM vault_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(c)
    }

    pub fn set_last_server_cursor(&self, cursor: i64) -> Result<(), CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        inner.conn.execute(
            "UPDATE vault_meta SET last_server_cursor = ?1 WHERE id = 1",
            params![cursor],
        )?;
        Ok(())
    }

    /// Saves an AEAD-encrypted note locally and queues a signed, encrypted op into `sync_outbox`
    /// inside a single atomic SQLite transaction.
    pub fn upsert_note_and_queue(
        &self,
        note_id: &[u8],
        title: &str,
        body: &str,
        tags: &[String],
        key_epoch: u64,
        vault_id: &[u8],
        device_id: &[u8],
        master_key: &MasterKey,
        signing_key: &DeviceKeypair,
        lamport_clock: u64,
    ) -> Result<Vec<u8>, CoreError> {
        validate_epoch_and_clock(key_epoch, lamport_clock)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let state_enc_key = match inner.unlocked.as_ref() {
            Some(state) => state.subkeys.enc_key,
            None => return Err(CoreError::Locked),
        };

        let now = now_ms();
        let content_cipher = encrypt_note_row(
            &state_enc_key,
            vault_id,
            note_id,
            key_epoch,
            title,
            body,
            tags,
        )?;

        let op_id = Uuid::now_v7().as_bytes().to_vec();
        let op = NoteCrdtOp::upsert(
            op_id.clone(),
            note_id.to_vec(),
            key_epoch,
            lamport_clock,
            device_id.to_vec(),
            title.to_string(),
            body.to_string(),
            tags.to_vec(),
            now,
        );
        let mut plain = serde_json::to_vec(&op)?;
        let op_subkeys = vault_crypto::derive_subkeys(master_key)?;
        let aad = build_aad(vault_id, note_id, "sync_op");
        let payload_cipher = encrypt_v1(&op_subkeys.enc_key, &aad, &plain)?;
        plain.fill(0);
        black_box(&plain);

        let sig_msg =
            canonical_op_signing_bytes(vault_id, &op_id, device_id, key_epoch, &payload_cipher);
        let sig = sign_bytes(signing_key, &sig_msg);

        {
            let tx = inner.conn.transaction()?;
            tx.execute(
                "INSERT INTO notes (
                    note_id, key_epoch, content_cipher,
                    is_deleted, updated_at_ms, lamport_clock, last_device_id, dirty_sync
                 ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, 1)
                 ON CONFLICT(note_id) DO UPDATE SET
                    key_epoch = excluded.key_epoch,
                    content_cipher = excluded.content_cipher,
                    is_deleted = 0,
                    updated_at_ms = excluded.updated_at_ms,
                    lamport_clock = excluded.lamport_clock,
                    last_device_id = excluded.last_device_id,
                    dirty_sync = 1",
                params![
                    note_id,
                    key_epoch as i64,
                    content_cipher,
                    now,
                    lamport_clock as i64,
                    device_id,
                ],
            )?;

            tx.execute(
                "INSERT INTO sync_outbox (
                    op_id, entity_id, key_epoch, payload_cipher, signature_ed25519,
                    attempts, next_retry_ms, last_error, dead_letter, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, NULL, 0, ?6)",
                params![
                    op_id,
                    note_id,
                    key_epoch as i64,
                    payload_cipher,
                    sig.as_slice(),
                    now
                ],
            )?;
            tx.commit()?;
        }

        let state = inner.unlocked.as_mut().ok_or(CoreError::Locked)?;
        let conflict_of_id = state
            .notes
            .get(note_id)
            .and_then(|existing| existing.conflict_of_id.clone());
        let rec = NoteRecord {
            note_id: note_id.to_vec(),
            key_epoch,
            title: title.to_string(),
            body: body.to_string(),
            tags: tags.to_vec(),
            is_deleted: false,
            conflict_of_id,
            updated_at_ms: now,
            dirty_sync: true,
        };
        sync_fts_entry(&state.fts_conn, &rec)?;
        state.notes.insert(note_id.to_vec(), rec);

        Ok(op_id)
    }

    pub fn search_notes(&self, fts_query: &str) -> Result<Vec<NoteRecord>, CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let state = inner.unlocked.as_ref().ok_or(CoreError::Locked)?;

        let mut stmt = state.fts_conn.prepare(
            "SELECT note_id_b64 FROM notes_fts WHERE notes_fts MATCH ?1 ORDER BY rank",
        )?;
        let rows = stmt.query_map(params![fts_query], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let b64 = row?;
            if let Ok(note_id) = BASE64.decode(&b64) {
                if let Some(rec) = state.notes.get(&note_id) {
                    if !rec.is_deleted {
                        out.push(rec.clone());
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn list_notes(&self) -> Result<Vec<NoteRecord>, CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let state = inner.unlocked.as_ref().ok_or(CoreError::Locked)?;
        let mut out: Vec<NoteRecord> = state
            .notes
            .values()
            .filter(|rec| !rec.is_deleted)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.note_id.cmp(&b.note_id))
        });
        Ok(out)
    }

    pub fn pending_outbox(&self, limit: u32) -> Result<Vec<OutboxRow>, CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let now = now_ms();
        let mut stmt = inner.conn.prepare(
            "SELECT op_id, entity_id, key_epoch, payload_cipher, signature_ed25519, attempts
             FROM sync_outbox
             WHERE dead_letter = 0 AND next_retry_ms <= ?1
             ORDER BY created_at_ms ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit as i64], |r| {
            Ok(OutboxRow {
                op_id: r.get(0)?,
                entity_id: r.get(1)?,
                key_epoch: r.get::<_, i64>(2)? as u64,
                payload_cipher: r.get(3)?,
                signature_ed25519: r.get(4)?,
                attempts: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Removes an acknowledged outbox op and clears `notes.dirty_sync = 0` when no
    /// remaining non-dead-letter outbox ops exist for that `entity_id`.
    pub fn remove_outbox_op(&self, op_id: &[u8]) -> Result<(), CoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;

        let cleared_entity_id: Option<Vec<u8>> = {
            let tx = inner.conn.transaction()?;
            let entity_id: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT entity_id FROM sync_outbox WHERE op_id = ?1",
                    params![op_id],
                    |r| r.get(0),
                )
                .optional()?;

            tx.execute("DELETE FROM sync_outbox WHERE op_id = ?1", params![op_id])?;

            let mut cleared = None;
            if let Some(ent_id) = entity_id {
                let remaining: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM sync_outbox WHERE entity_id = ?1 AND dead_letter = 0",
                    params![ent_id],
                    |r| r.get(0),
                )?;
                if remaining == 0 {
                    tx.execute(
                        "UPDATE notes SET dirty_sync = 0 WHERE note_id = ?1",
                        params![ent_id],
                    )?;
                    cleared = Some(ent_id);
                }
            }
            tx.commit()?;
            cleared
        };

        if let (Some(ent_id), Some(state)) = (cleared_entity_id, inner.unlocked.as_mut()) {
            if let Some(rec) = state.notes.get_mut(&ent_id) {
                rec.dirty_sync = false;
            }
        }
        Ok(())
    }

    pub fn mark_outbox_dead_letter(&self, op_id: &[u8], error: &str) -> Result<(), CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        inner.conn.execute(
            "UPDATE sync_outbox
             SET dead_letter = 1,
                 last_error = ?2
             WHERE op_id = ?1",
            params![op_id, error],
        )?;
        Ok(())
    }

    pub fn record_outbox_failure(
        &self,
        op_id: &[u8],
        error: &str,
        now_ms: i64,
        backoff_ms: i64,
        max_attempts: i64,
    ) -> Result<(), CoreError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let clamped_backoff = backoff_ms.max(0);
        let next_retry = now_ms.saturating_add(clamped_backoff);
        inner.conn.execute(
            "UPDATE sync_outbox
             SET attempts = attempts + 1,
                 next_retry_ms = ?2,
                 last_error = ?3,
                 dead_letter = CASE WHEN attempts + 1 >= ?4 THEN 1 ELSE dead_letter END
             WHERE op_id = ?1",
            params![op_id, next_retry, error, max_attempts],
        )?;
        Ok(())
    }

    pub fn decrypt_and_apply_op(
        &self,
        vault_id: &[u8],
        entity_id: &[u8],
        payload_cipher: &[u8],
        master_key: &MasterKey,
    ) -> Result<(), CoreError> {
        self.decrypt_and_apply_op_with_epoch(vault_id, entity_id, None, payload_cipher, master_key)
    }

    pub fn decrypt_and_apply_op_with_epoch(
        &self,
        vault_id: &[u8],
        entity_id: &[u8],
        envelope_key_epoch: Option<u64>,
        payload_cipher: &[u8],
        master_key: &MasterKey,
    ) -> Result<(), CoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| CoreError::Sync("vault db mutex poisoned".into()))?;
        let state_enc_key = match inner.unlocked.as_ref() {
            Some(state) => state.subkeys.enc_key,
            None => return Err(CoreError::Locked),
        };

        let op_subkeys = vault_crypto::derive_subkeys(master_key)?;
        let aad = build_aad(vault_id, entity_id, "sync_op");
        let mut plain = decrypt_v1(&op_subkeys.enc_key, &aad, payload_cipher)?;
        let op_res = serde_json::from_slice::<NoteCrdtOp>(&plain);
        plain.fill(0);
        black_box(&plain);
        let op = op_res?;

        if op.note_id != entity_id {
            return Err(CoreError::Sync(
                "decrypted op.note_id does not match entity_id".into(),
            ));
        }
        if let Some(expected_epoch) = envelope_key_epoch {
            if op.key_epoch != expected_epoch {
                return Err(CoreError::Sync(format!(
                    "op key_epoch {} does not match envelope key_epoch {}",
                    op.key_epoch, expected_epoch
                )));
            }
        }
        validate_epoch_and_clock(op.key_epoch, op.lamport_clock)?;

        struct LocalRowMeta {
            lamport_clock: u64,
            last_device_id: Vec<u8>,
            dirty_sync: bool,
            key_epoch: u64,
            content_cipher: Vec<u8>,
            is_deleted: bool,
            conflict_of_id: Option<Vec<u8>>,
            updated_at_ms: i64,
        }

        let local: Option<LocalRowMeta> = inner
            .conn
            .query_row(
                "SELECT lamport_clock, last_device_id, dirty_sync, key_epoch,
                        content_cipher, is_deleted, conflict_of_id, updated_at_ms
                 FROM notes
                 WHERE note_id = ?1",
                params![op.note_id],
                |r| {
                    let clock_i64: i64 = r.get(0)?;
                    let epoch_i64: i64 = r.get(3)?;
                    Ok(LocalRowMeta {
                        lamport_clock: clock_i64.max(0) as u64,
                        last_device_id: r.get(1)?,
                        dirty_sync: r.get::<_, i64>(2)? != 0,
                        key_epoch: epoch_i64.max(1) as u64,
                        content_cipher: r.get(4)?,
                        is_deleted: r.get::<_, i64>(5)? != 0,
                        conflict_of_id: r.get(6)?,
                        updated_at_ms: r.get(7)?,
                    })
                },
            )
            .optional()?;

        let mut cache_updates: Vec<NoteRecord> = Vec::new();

        match local {
            None => {
                let rec = match op.kind {
                    NoteOpKind::UpsertNote {
                        title,
                        body,
                        tags,
                        updated_at_ms,
                    } => {
                        let content_cipher = encrypt_note_row(
                            &state_enc_key,
                            vault_id,
                            &op.note_id,
                            op.key_epoch,
                            &title,
                            &body,
                            &tags,
                        )?;
                        inner.conn.execute(
                            "INSERT INTO notes (
                                note_id, key_epoch, content_cipher,
                                is_deleted, conflict_of_id, updated_at_ms,
                                lamport_clock, last_device_id, dirty_sync
                             ) VALUES (?1, ?2, ?3, 0, NULL, ?4, ?5, ?6, 0)",
                            params![
                                op.note_id,
                                op.key_epoch as i64,
                                content_cipher,
                                updated_at_ms,
                                op.lamport_clock as i64,
                                op.device_id
                            ],
                        )?;
                        NoteRecord {
                            note_id: op.note_id,
                            key_epoch: op.key_epoch,
                            title,
                            body,
                            tags,
                            is_deleted: false,
                            conflict_of_id: None,
                            updated_at_ms,
                            dirty_sync: false,
                        }
                    }
                    NoteOpKind::DeleteNote { deleted_at_ms } => {
                        let content_cipher = encrypt_note_row(
                            &state_enc_key,
                            vault_id,
                            &op.note_id,
                            op.key_epoch,
                            "",
                            "",
                            &[],
                        )?;
                        inner.conn.execute(
                            "INSERT INTO notes (
                                note_id, key_epoch, content_cipher,
                                is_deleted, conflict_of_id, updated_at_ms,
                                lamport_clock, last_device_id, dirty_sync
                             ) VALUES (?1, ?2, ?3, 1, NULL, ?4, ?5, ?6, 0)",
                            params![
                                op.note_id,
                                op.key_epoch as i64,
                                content_cipher,
                                deleted_at_ms,
                                op.lamport_clock as i64,
                                op.device_id
                            ],
                        )?;
                        NoteRecord {
                            note_id: op.note_id,
                            key_epoch: op.key_epoch,
                            title: String::new(),
                            body: String::new(),
                            tags: Vec::new(),
                            is_deleted: true,
                            conflict_of_id: None,
                            updated_at_ms: deleted_at_ms,
                            dirty_sync: false,
                        }
                    }
                    NoteOpKind::ConflictCopy {
                        original_note_id,
                        title,
                        body,
                        tags,
                        updated_at_ms,
                    } => {
                        let content_cipher = encrypt_note_row(
                            &state_enc_key,
                            vault_id,
                            &op.note_id,
                            op.key_epoch,
                            &title,
                            &body,
                            &tags,
                        )?;
                        inner.conn.execute(
                            "INSERT INTO notes (
                                note_id, key_epoch, content_cipher,
                                is_deleted, conflict_of_id, updated_at_ms,
                                lamport_clock, last_device_id, dirty_sync
                             ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, 0)",
                            params![
                                op.note_id,
                                op.key_epoch as i64,
                                content_cipher,
                                original_note_id,
                                updated_at_ms,
                                op.lamport_clock as i64,
                                op.device_id
                            ],
                        )?;
                        NoteRecord {
                            note_id: op.note_id,
                            key_epoch: op.key_epoch,
                            title,
                            body,
                            tags,
                            is_deleted: false,
                            conflict_of_id: Some(original_note_id),
                            updated_at_ms,
                            dirty_sync: false,
                        }
                    }
                };
                cache_updates.push(rec);
            }
            Some(loc) => {
                let decision = decide_lww(
                    op.lamport_clock,
                    &op.device_id,
                    loc.lamport_clock,
                    &loc.last_device_id,
                );
                let is_dirty_conflict = loc.dirty_sync
                    && !op.device_id.is_empty()
                    && op.device_id != loc.last_device_id;

                if !is_dirty_conflict && decision == MergeDecision::KeepLocal {
                    // Stale op on a clean (or same-device) row: ignore without overwriting.
                    return Ok(());
                }

                let tx = inner.conn.transaction()?;

                if is_dirty_conflict && decision == MergeDecision::KeepLocal {
                    // Local dirty edit wins LWW; preserve incoming remote edit as a conflict copy.
                    match op.kind {
                        NoteOpKind::UpsertNote {
                            title,
                            body,
                            tags,
                            updated_at_ms,
                        }
                        | NoteOpKind::ConflictCopy {
                            title,
                            body,
                            tags,
                            updated_at_ms,
                            ..
                        } => {
                            let conflict_id = derive_conflict_note_id(&op.note_id, &op.op_id);
                            let content_cipher = encrypt_note_row(
                                &state_enc_key,
                                vault_id,
                                &conflict_id,
                                op.key_epoch,
                                &title,
                                &body,
                                &tags,
                            )?;
                            tx.execute(
                                "INSERT INTO notes (
                                    note_id, key_epoch, content_cipher,
                                    is_deleted, conflict_of_id, updated_at_ms,
                                    lamport_clock, last_device_id, dirty_sync
                                 ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, 0)
                                 ON CONFLICT(note_id) DO NOTHING",
                                params![
                                    conflict_id,
                                    op.key_epoch as i64,
                                    content_cipher,
                                    op.note_id,
                                    updated_at_ms,
                                    op.lamport_clock as i64,
                                    op.device_id,
                                ],
                            )?;
                            cache_updates.push(NoteRecord {
                                note_id: conflict_id,
                                key_epoch: op.key_epoch,
                                title,
                                body,
                                tags,
                                is_deleted: false,
                                conflict_of_id: Some(op.note_id),
                                updated_at_ms,
                                dirty_sync: false,
                            });
                        }
                        NoteOpKind::DeleteNote { .. } => {
                            // Local edit is strictly newer than incoming remote delete; keep local live.
                        }
                    }
                } else {
                    // ApplyRemote (either clean/same-device LWW win, or dirty conflict where remote wins LWW).
                    if is_dirty_conflict && !loc.is_deleted {
                        let local_plain = decrypt_note_row(
                            &state_enc_key,
                            vault_id,
                            &op.note_id,
                            loc.key_epoch,
                            &loc.content_cipher,
                        )?;
                        let conflict_id = derive_conflict_note_id(&op.note_id, &op.op_id);
                        let conflict_cipher = encrypt_note_row(
                            &state_enc_key,
                            vault_id,
                            &conflict_id,
                            loc.key_epoch,
                            &local_plain.title,
                            &local_plain.body,
                            &local_plain.tags,
                        )?;
                        tx.execute(
                            "INSERT INTO notes (
                                note_id, key_epoch, content_cipher,
                                is_deleted, conflict_of_id, updated_at_ms,
                                lamport_clock, last_device_id, dirty_sync
                             ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, 1)
                             ON CONFLICT(note_id) DO NOTHING",
                            params![
                                conflict_id,
                                loc.key_epoch as i64,
                                conflict_cipher,
                                op.note_id,
                                loc.updated_at_ms,
                                loc.lamport_clock as i64,
                                loc.last_device_id,
                            ],
                        )?;
                        cache_updates.push(NoteRecord {
                            note_id: conflict_id,
                            key_epoch: loc.key_epoch,
                            title: local_plain.title,
                            body: local_plain.body,
                            tags: local_plain.tags,
                            is_deleted: false,
                            conflict_of_id: Some(op.note_id.clone()),
                            updated_at_ms: loc.updated_at_ms,
                            dirty_sync: true,
                        });
                    }

                    let rec = match op.kind {
                        NoteOpKind::UpsertNote {
                            title,
                            body,
                            tags,
                            updated_at_ms,
                        } => {
                            let content_cipher = encrypt_note_row(
                                &state_enc_key,
                                vault_id,
                                &op.note_id,
                                op.key_epoch,
                                &title,
                                &body,
                                &tags,
                            )?;
                            tx.execute(
                                "UPDATE notes
                                 SET key_epoch = ?2,
                                     content_cipher = ?3,
                                     is_deleted = 0,
                                     updated_at_ms = ?4,
                                     lamport_clock = ?5,
                                     last_device_id = ?6,
                                     dirty_sync = 0
                                 WHERE note_id = ?1",
                                params![
                                    op.note_id,
                                    op.key_epoch as i64,
                                    content_cipher,
                                    updated_at_ms,
                                    op.lamport_clock as i64,
                                    op.device_id
                                ],
                            )?;
                            NoteRecord {
                                note_id: op.note_id,
                                key_epoch: op.key_epoch,
                                title,
                                body,
                                tags,
                                is_deleted: false,
                                conflict_of_id: loc.conflict_of_id,
                                updated_at_ms,
                                dirty_sync: false,
                            }
                        }
                        NoteOpKind::DeleteNote { deleted_at_ms } => {
                            let content_cipher = encrypt_note_row(
                                &state_enc_key,
                                vault_id,
                                &op.note_id,
                                op.key_epoch,
                                "",
                                "",
                                &[],
                            )?;
                            tx.execute(
                                "UPDATE notes
                                 SET key_epoch = ?2,
                                     content_cipher = ?3,
                                     is_deleted = 1,
                                     updated_at_ms = ?4,
                                     lamport_clock = ?5,
                                     last_device_id = ?6,
                                     dirty_sync = 0
                                 WHERE note_id = ?1",
                                params![
                                    op.note_id,
                                    op.key_epoch as i64,
                                    content_cipher,
                                    deleted_at_ms,
                                    op.lamport_clock as i64,
                                    op.device_id
                                ],
                            )?;
                            NoteRecord {
                                note_id: op.note_id,
                                key_epoch: op.key_epoch,
                                title: String::new(),
                                body: String::new(),
                                tags: Vec::new(),
                                is_deleted: true,
                                conflict_of_id: loc.conflict_of_id,
                                updated_at_ms: deleted_at_ms,
                                dirty_sync: false,
                            }
                        }
                        NoteOpKind::ConflictCopy {
                            original_note_id,
                            title,
                            body,
                            tags,
                            updated_at_ms,
                        } => {
                            let content_cipher = encrypt_note_row(
                                &state_enc_key,
                                vault_id,
                                &op.note_id,
                                op.key_epoch,
                                &title,
                                &body,
                                &tags,
                            )?;
                            tx.execute(
                                "UPDATE notes
                                 SET key_epoch = ?2,
                                     content_cipher = ?3,
                                     is_deleted = 0,
                                     conflict_of_id = ?4,
                                     updated_at_ms = ?5,
                                     lamport_clock = ?6,
                                     last_device_id = ?7,
                                     dirty_sync = 0
                                 WHERE note_id = ?1",
                                params![
                                    op.note_id,
                                    op.key_epoch as i64,
                                    content_cipher,
                                    original_note_id,
                                    updated_at_ms,
                                    op.lamport_clock as i64,
                                    op.device_id
                                ],
                            )?;
                            NoteRecord {
                                note_id: op.note_id,
                                key_epoch: op.key_epoch,
                                title,
                                body,
                                tags,
                                is_deleted: false,
                                conflict_of_id: Some(original_note_id),
                                updated_at_ms,
                                dirty_sync: false,
                            }
                        }
                    };
                    cache_updates.push(rec);
                }

                tx.commit()?;
            }
        }

        let state = inner.unlocked.as_mut().ok_or(CoreError::Locked)?;
        for rec in cache_updates {
            sync_fts_entry(&state.fts_conn, &rec)?;
            state.notes.insert(rec.note_id.clone(), rec);
        }
        Ok(())
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use vault_crypto::{generate_master_key, generate_signing_keypair, CryptoError};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::now_v7()));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return false;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn encrypt_op(vault_id: &[u8], master_key: &MasterKey, op: &NoteCrdtOp) -> Vec<u8> {
        let plain = serde_json::to_vec(op).unwrap();
        let subkeys = vault_crypto::derive_subkeys(master_key).unwrap();
        let aad = build_aad(vault_id, &op.note_id, "sync_op");
        encrypt_v1(&subkeys.enc_key, &aad, &plain).unwrap()
    }

    #[test]
    fn offline_write_search_and_outbox_queue() {
        let master = generate_master_key();
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock(&master).unwrap();
        let vault_id = b"vault-test-id";
        let device_id = b"device-laptop";
        db.init_vault_meta(vault_id, "argon2id-v1", "{}", b"wmk", b"wrk", 1)
            .unwrap();

        let signing = generate_signing_keypair();
        let note_id = b"note-alpha";

        let op_id = db
            .upsert_note_and_queue(
                note_id,
                "Tailscale Notes",
                "Zero knowledge sync works offline first.",
                &["crypto".into()],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                1,
            )
            .unwrap();

        let hits = db.search_notes("Tailscale").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Tailscale Notes");

        let outbox = db.pending_outbox(10).unwrap();
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].op_id, op_id);

        // Plaintext must not appear in encrypted outbox payload.
        assert!(!String::from_utf8_lossy(&outbox[0].payload_cipher).contains("Zero knowledge"));
    }

    #[test]
    fn in_memory_fts5_stays_in_sync_on_insert_update_and_delete() {
        let master = generate_master_key();
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock(&master).unwrap();
        let vault_id = b"vault-fts";
        let device_id = b"device-1";
        let signing = generate_signing_keypair();
        let note_id = b"note-fts-1";

        // INSERT
        db.upsert_note_and_queue(
            note_id,
            "Original Alpha",
            "First body content",
            &["tagone".into()],
            1,
            vault_id,
            device_id,
            &master,
            &signing,
            1,
        )
        .unwrap();

        assert_eq!(db.search_notes("Alpha").unwrap().len(), 1);
        assert_eq!(db.search_notes("tagone").unwrap().len(), 1);

        // UPDATE
        db.upsert_note_and_queue(
            note_id,
            "Updated Beta",
            "Second body content",
            &["tagtwo".into()],
            1,
            vault_id,
            device_id,
            &master,
            &signing,
            2,
        )
        .unwrap();

        assert!(db.search_notes("Alpha").unwrap().is_empty());
        assert!(db.search_notes("First").unwrap().is_empty());
        assert!(db.search_notes("tagone").unwrap().is_empty());
        let beta_hits = db.search_notes("Beta").unwrap();
        assert_eq!(beta_hits.len(), 1);
        assert_eq!(beta_hits[0].body, "Second body content");
        assert_eq!(db.search_notes("tagtwo").unwrap().len(), 1);

        // Soft-DELETE via DeleteNote op excludes from search_notes and list_notes
        let del_op = NoteCrdtOp {
            op_id: Uuid::now_v7().as_bytes().to_vec(),
            note_id: note_id.to_vec(),
            key_epoch: 1,
            lamport_clock: 3,
            device_id: device_id.to_vec(),
            kind: NoteOpKind::DeleteNote {
                deleted_at_ms: 9999,
            },
        };
        let cipher = encrypt_op(vault_id, &master, &del_op);
        db.decrypt_and_apply_op(vault_id, note_id, &cipher, &master)
            .unwrap();

        assert!(db.search_notes("Beta").unwrap().is_empty());
        assert!(db.list_notes().unwrap().is_empty());
    }

    #[test]
    fn file_backed_db_and_wal_contain_zero_plaintext_secrets_after_lock() {
        let temp_dir = TempDirGuard::new("vaultnotes_at_rest");
        let db_path = temp_dir.path.join("vault.db");
        let wal_path = temp_dir.path.join("vault.db-wal");

        let vault_id = b"vault-at-rest-id";
        let device_id = b"device-disk";
        let master = generate_master_key();
        let signing = generate_signing_keypair();
        let note_id = b"note-secret-1";

        let secret_title = "TOP_SECRET_TITLE_9c4e1a8b";
        let secret_body = "CLASSIFIED_BODY_CONTENT_7f2d6e01_DO_NOT_LEAK";
        let secret_tag = "ULTRA_PRIVATE_TAG_3b9f5c";

        {
            let mut db = VaultDb::open(&db_path).unwrap();
            {
                let inner = db.inner.lock().unwrap();
                let secure_del: i64 = inner
                    .conn
                    .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(secure_del, 1);

                let fts_or_trigger_count: i64 = inner
                    .conn
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master
                         WHERE name LIKE '%fts%' OR type = 'trigger'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(fts_or_trigger_count, 0);
            }
            db.init_vault_meta(vault_id, "argon2id-v1", "{}", b"wmk", b"wrk", 1)
                .unwrap();
            db.unlock(&master).unwrap();

            db.upsert_note_and_queue(
                note_id,
                secret_title,
                secret_body,
                &[secret_tag.to_string()],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                1,
            )
            .unwrap();

            assert_eq!(db.search_notes(secret_title).unwrap().len(), 1);
            assert_eq!(db.search_notes(secret_tag).unwrap().len(), 1);

            db.lock().unwrap();
            assert!(!db.is_unlocked());
        }

        // Verify no on-disk notes_fts table exists and raw bytes in BOTH <db> and <db>-wal
        // contain ZERO occurrences of the secret title, body, or tag.
        let db_bytes = std::fs::read(&db_path).unwrap();
        assert!(!contains_subslice(&db_bytes, secret_title.as_bytes()));
        assert!(!contains_subslice(&db_bytes, secret_body.as_bytes()));
        assert!(!contains_subslice(&db_bytes, secret_tag.as_bytes()));

        if wal_path.exists() {
            let wal_bytes = std::fs::read(&wal_path).unwrap();
            assert!(!contains_subslice(&wal_bytes, secret_title.as_bytes()));
            assert!(!contains_subslice(&wal_bytes, secret_body.as_bytes()));
            assert!(!contains_subslice(&wal_bytes, secret_tag.as_bytes()));
        }

        // Reopen from disk and unlock with wrong key must fail, right key must decrypt cleanly.
        let wrong_master = generate_master_key();
        let mut reopened = VaultDb::open(&db_path).unwrap();
        assert!(matches!(
            reopened.unlock(&wrong_master),
            Err(CoreError::Crypto(CryptoError::Decrypt))
        ));
        assert!(!reopened.is_unlocked());

        reopened.unlock(&master).unwrap();
        assert!(reopened.is_unlocked());
        let notes = reopened.list_notes().unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].title, secret_title);
        assert_eq!(notes[0].body, secret_body);
        assert_eq!(notes[0].tags, vec![secret_tag.to_string()]);
        assert_eq!(reopened.search_notes(secret_title).unwrap().len(), 1);
    }

    #[test]
    fn note_record_debug_redacts_plaintext() {
        let rec = NoteRecord {
            note_id: b"note-dbg".to_vec(),
            key_epoch: 1,
            title: "Sensitive Title 123".into(),
            body: "Sensitive Body 456".into(),
            tags: vec!["SensitiveTag789".into()],
            is_deleted: false,
            conflict_of_id: None,
            updated_at_ms: 42,
            dirty_sync: true,
        };
        let dbg = format!("{rec:?}");
        assert!(!dbg.contains("Sensitive Title 123"));
        assert!(!dbg.contains("Sensitive Body 456"));
        assert!(!dbg.contains("SensitiveTag789"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn decrypt_and_apply_op_handles_all_kinds_and_rejects_tamper_or_wrong_aad() {
        let master = generate_master_key();
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock(&master).unwrap();
        let vault_id = b"vault-apply";
        let device_id = b"device-remote";
        let note_id = b"note-remote-1";
        let conflict_id = b"note-remote-1-conflict";

        // 1. UpsertNote
        let upsert_op = NoteCrdtOp {
            op_id: Uuid::now_v7().as_bytes().to_vec(),
            note_id: note_id.to_vec(),
            key_epoch: 1,
            lamport_clock: 10,
            device_id: device_id.to_vec(),
            kind: NoteOpKind::UpsertNote {
                title: "Remote Title".into(),
                body: "Remote Body".into(),
                tags: vec!["sync".into()],
                updated_at_ms: 1000,
            },
        };
        let upsert_cipher = encrypt_op(vault_id, &master, &upsert_op);
        db.decrypt_and_apply_op(vault_id, note_id, &upsert_cipher, &master)
            .unwrap();

        let notes = db.list_notes().unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].title, "Remote Title");
        assert!(!notes[0].dirty_sync);
        assert!(!notes[0].is_deleted);
        assert_eq!(db.search_notes("Remote").unwrap().len(), 1);

        // 2. ConflictCopy
        let conflict_op = NoteCrdtOp {
            op_id: Uuid::now_v7().as_bytes().to_vec(),
            note_id: conflict_id.to_vec(),
            key_epoch: 1,
            lamport_clock: 11,
            device_id: device_id.to_vec(),
            kind: NoteOpKind::ConflictCopy {
                original_note_id: note_id.to_vec(),
                title: "Conflict Copy Title".into(),
                body: "Divergent Body".into(),
                tags: vec!["conflict".into()],
                updated_at_ms: 1100,
            },
        };
        let conflict_cipher = encrypt_op(vault_id, &master, &conflict_op);
        db.decrypt_and_apply_op(vault_id, conflict_id, &conflict_cipher, &master)
            .unwrap();

        let notes = db.list_notes().unwrap();
        assert_eq!(notes.len(), 2);
        let conflict_note = notes.iter().find(|n| n.note_id == conflict_id).unwrap();
        assert_eq!(
            conflict_note.conflict_of_id.as_deref(),
            Some(note_id.as_slice())
        );
        assert_eq!(db.search_notes("Divergent").unwrap().len(), 1);

        // 3. DeleteNote
        let delete_op = NoteCrdtOp {
            op_id: Uuid::now_v7().as_bytes().to_vec(),
            note_id: note_id.to_vec(),
            key_epoch: 1,
            lamport_clock: 12,
            device_id: device_id.to_vec(),
            kind: NoteOpKind::DeleteNote {
                deleted_at_ms: 1200,
            },
        };
        let delete_cipher = encrypt_op(vault_id, &master, &delete_op);
        db.decrypt_and_apply_op(vault_id, note_id, &delete_cipher, &master)
            .unwrap();

        let notes = db.list_notes().unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].note_id, conflict_id);
        assert!(db.search_notes("Remote").unwrap().is_empty());

        // 4. Reject tampered ciphertext
        let mut tampered = upsert_cipher.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            db.decrypt_and_apply_op(vault_id, note_id, &tampered, &master),
            Err(CoreError::Crypto(_))
        ));

        // 5. Reject wrong AAD (wrong vault_id or wrong entity_id)
        assert!(matches!(
            db.decrypt_and_apply_op(b"wrong-vault", note_id, &upsert_cipher, &master),
            Err(CoreError::Crypto(_))
        ));
        assert!(matches!(
            db.decrypt_and_apply_op(vault_id, b"wrong-entity", &upsert_cipher, &master),
            Err(CoreError::Crypto(_))
        ));
    }

    #[test]
    fn decrypt_and_apply_op_rejects_entity_and_epoch_mismatch_and_enforces_lww_and_dirty_conflicts()
    {
        let master = generate_master_key();
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock(&master).unwrap();
        let vault_id = b"vault-lww";
        let dev_a = b"device-a";
        let dev_b = b"device-b";
        let signing = generate_signing_keypair();
        let note_id = b"note-lww-1";

        // Mismatched op.note_id != entity_id (even when encrypted with entity_id AAD) -> CoreError::Sync
        let bad_note_op = NoteCrdtOp {
            op_id: Uuid::now_v7().as_bytes().to_vec(),
            note_id: b"different-note-id".to_vec(),
            key_epoch: 1,
            lamport_clock: 1,
            device_id: dev_b.to_vec(),
            kind: NoteOpKind::UpsertNote {
                title: "Spoof".into(),
                body: "Body".into(),
                tags: vec![],
                updated_at_ms: 100,
            },
        };
        let subkeys = vault_crypto::derive_subkeys(&master).unwrap();
        let mismatch_aad = build_aad(vault_id, note_id, "sync_op");
        let mismatch_cipher =
            encrypt_v1(&subkeys.enc_key, &mismatch_aad, &serde_json::to_vec(&bad_note_op).unwrap())
                .unwrap();
        assert!(matches!(
            db.decrypt_and_apply_op(vault_id, note_id, &mismatch_cipher, &master),
            Err(CoreError::Sync(_))
        ));

        // Mismatched envelope_key_epoch -> CoreError::Sync
        let valid_op_epoch2 = NoteCrdtOp::upsert(
            Uuid::now_v7().as_bytes().to_vec(),
            note_id.to_vec(),
            2,
            10,
            dev_b.to_vec(),
            "Epoch 2".into(),
            "Clean body".into(),
            vec![],
            1000,
        );
        let cipher_epoch2 = encrypt_op(vault_id, &master, &valid_op_epoch2);
        assert!(matches!(
            db.decrypt_and_apply_op_with_epoch(vault_id, note_id, Some(1), &cipher_epoch2, &master),
            Err(CoreError::Sync(_))
        ));
        db.decrypt_and_apply_op_with_epoch(vault_id, note_id, Some(2), &cipher_epoch2, &master)
            .unwrap();

        // Stale lamport_clock on clean row must NOT overwrite newer state
        let stale_op = NoteCrdtOp::upsert(
            Uuid::now_v7().as_bytes().to_vec(),
            note_id.to_vec(),
            2,
            5,
            b"device-z".to_vec(),
            "Stale Title".into(),
            "Stale Body".into(),
            vec![],
            2000,
        );
        let stale_cipher = encrypt_op(vault_id, &master, &stale_op);
        db.decrypt_and_apply_op(vault_id, note_id, &stale_cipher, &master)
            .unwrap();

        let notes = db.list_notes().unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].title, "Epoch 2");

        // Dirty local edit from dev_a at clock 15 vs remote edit from dev_b at clock 20 ->
        // remote wins main note, local dirty edit is preserved as a ConflictCopy!
        let dirty_note = b"note-dirty-conflict";
        db.upsert_note_and_queue(
            dirty_note,
            "Local Dirty Title",
            "Local Dirty Body",
            &["local".into()],
            1,
            vault_id,
            dev_a,
            &master,
            &signing,
            15,
        )
        .unwrap();

        let winning_remote = NoteCrdtOp::upsert(
            Uuid::now_v7().as_bytes().to_vec(),
            dirty_note.to_vec(),
            1,
            20,
            dev_b.to_vec(),
            "Remote Winning Title".into(),
            "Remote Winning Body".into(),
            vec!["remote".into()],
            3000,
        );
        let winning_cipher = encrypt_op(vault_id, &master, &winning_remote);
        db.decrypt_and_apply_op(vault_id, dirty_note, &winning_cipher, &master)
            .unwrap();

        let all_notes = db.list_notes().unwrap();
        let main = all_notes.iter().find(|n| n.note_id == dirty_note).unwrap();
        assert_eq!(main.title, "Remote Winning Title");
        let conflict = all_notes
            .iter()
            .find(|n| n.conflict_of_id.as_deref() == Some(dirty_note.as_slice()))
            .expect("local dirty edit should be preserved as conflict copy");
        assert_eq!(conflict.title, "Local Dirty Title");
        assert_eq!(conflict.body, "Local Dirty Body");

        // Also test when local dirty edit wins LWW (local clock 25 > remote clock 18):
        // main note stays local dirty, losing remote edit is preserved as conflict copy.
        let dirty_note_2 = b"note-dirty-local-wins";
        db.upsert_note_and_queue(
            dirty_note_2,
            "Local Newer Title",
            "Local Newer Body",
            &[],
            1,
            vault_id,
            dev_a,
            &master,
            &signing,
            25,
        )
        .unwrap();

        let losing_remote = NoteCrdtOp::upsert(
            Uuid::now_v7().as_bytes().to_vec(),
            dirty_note_2.to_vec(),
            1,
            18,
            dev_b.to_vec(),
            "Remote Older Title".into(),
            "Remote Older Body".into(),
            vec![],
            3100,
        );
        let losing_cipher = encrypt_op(vault_id, &master, &losing_remote);
        db.decrypt_and_apply_op(vault_id, dirty_note_2, &losing_cipher, &master)
            .unwrap();

        let all_notes = db.list_notes().unwrap();
        let main2 = all_notes.iter().find(|n| n.note_id == dirty_note_2).unwrap();
        assert_eq!(main2.title, "Local Newer Title");
        assert!(main2.dirty_sync);
        let conflict2 = all_notes
            .iter()
            .find(|n| n.conflict_of_id.as_deref() == Some(dirty_note_2.as_slice()))
            .expect("remote concurrent edit should be preserved as conflict copy");
        assert_eq!(conflict2.title, "Remote Older Title");
    }

    #[test]
    fn sync_outbox_queue_fetch_remove_and_dirty_sync_reset() {
        let master = generate_master_key();
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock(&master).unwrap();
        let vault_id = b"vault-outbox";
        let device_id = b"device-1";
        let signing = generate_signing_keypair();

        let op1 = db
            .upsert_note_and_queue(
                b"note-1",
                "Note 1",
                "Body 1",
                &[],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                1,
            )
            .unwrap();
        let op1_second = db
            .upsert_note_and_queue(
                b"note-1",
                "Note 1 v2",
                "Body 1 v2",
                &[],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                2,
            )
            .unwrap();
        let op2 = db
            .upsert_note_and_queue(
                b"note-2",
                "Note 2",
                "Body 2",
                &[],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                3,
            )
            .unwrap();

        assert_eq!(db.pending_outbox(1).unwrap().len(), 1);
        let all = db.pending_outbox(10).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].op_id, op1);
        assert_eq!(all[1].op_id, op1_second);
        assert_eq!(all[2].op_id, op2);

        // Removing op1 leaves op1_second for note-1 -> dirty_sync remains true
        db.remove_outbox_op(&op1).unwrap();
        let n1 = db
            .list_notes()
            .unwrap()
            .into_iter()
            .find(|n| n.note_id == b"note-1")
            .unwrap();
        assert!(n1.dirty_sync);

        // Removing op1_second clears dirty_sync on note-1
        db.remove_outbox_op(&op1_second).unwrap();
        let n1 = db
            .list_notes()
            .unwrap()
            .into_iter()
            .find(|n| n.note_id == b"note-1")
            .unwrap();
        assert!(!n1.dirty_sync);

        let remaining = db.pending_outbox(10).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].op_id, op2);

        db.remove_outbox_op(&op2).unwrap();
        assert!(db.pending_outbox(10).unwrap().is_empty());
    }

    #[test]
    fn locked_vault_rejects_search_and_writes_and_unlock_rebuilds_fts() {
        let master = generate_master_key();
        let mut db = VaultDb::open_in_memory().unwrap();
        let vault_id = b"vault-lock";
        let device_id = b"device-1";
        let signing = generate_signing_keypair();
        db.init_vault_meta(vault_id, "argon2id-v1", "{}", b"wmk", b"wrk", 1)
            .unwrap();

        assert!(!db.is_unlocked());
        assert!(matches!(db.search_notes("anything"), Err(CoreError::Locked)));
        assert!(matches!(db.list_notes(), Err(CoreError::Locked)));
        assert!(matches!(
            db.upsert_note_and_queue(
                b"n1",
                "Secret",
                "Hidden",
                &[],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                1,
            ),
            Err(CoreError::Locked)
        ));

        db.unlock(&master).unwrap();
        assert!(db.is_unlocked());
        db.upsert_note_and_queue(
            b"n1",
            "Secret",
            "Hidden",
            &[],
            1,
            vault_id,
            device_id,
            &master,
            &signing,
            1,
        )
        .unwrap();
        assert_eq!(db.search_notes("Secret").unwrap().len(), 1);

        // Locking clears in-memory FTS5 index/cache and blocks search
        db.lock().unwrap();
        assert!(!db.is_unlocked());
        assert!(matches!(db.search_notes("Secret"), Err(CoreError::Locked)));

        // Unlocking decrypts note rows and rebuilds in-memory FTS5 index
        db.unlock(&master).unwrap();
        assert_eq!(db.search_notes("Secret").unwrap().len(), 1);
    }

    #[test]
    fn outbox_failure_and_dead_letter_filtering() {
        let master = generate_master_key();
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock(&master).unwrap();
        let vault_id = b"vault-backoff";
        let device_id = b"device-1";
        let signing = generate_signing_keypair();

        let op1 = db
            .upsert_note_and_queue(
                b"note-retry",
                "Retry Note",
                "Body",
                &[],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                1,
            )
            .unwrap();
        let op2 = db
            .upsert_note_and_queue(
                b"note-dlq",
                "DLQ Note",
                "Body 2",
                &[],
                1,
                vault_id,
                device_id,
                &master,
                &signing,
                2,
            )
            .unwrap();

        let now = now_ms();
        // Negative backoff is clamped to 0, attempt 1 < max_attempts(2) -> still eligible
        db.record_outbox_failure(&op1, "HTTP 503", now, -500, 2)
            .unwrap();
        assert_eq!(db.pending_outbox(10).unwrap().len(), 2);

        // Future backoff hides op1 until next_retry_ms passes, and hitting max_attempts(2) dead-letters it
        db.record_outbox_failure(&op1, "HTTP 503 again", now, 60_000, 2)
            .unwrap();
        let pending = db.pending_outbox(10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].op_id, op2);

        // Direct mark_outbox_dead_letter filters op2 out of pending_outbox even with next_retry_ms = 0
        db.mark_outbox_dead_letter(&op2, "HTTP 400 malformed")
            .unwrap();
        assert!(db.pending_outbox(10).unwrap().is_empty());

        let inner = db.inner.lock().unwrap();
        let (attempts, dead_letter, last_error): (i64, i64, Option<String>) = inner
            .conn
            .query_row(
                "SELECT attempts, dead_letter, last_error FROM sync_outbox WHERE op_id = ?1",
                params![op1],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(dead_letter, 1);
        assert_eq!(last_error.as_deref(), Some("HTTP 503 again"));
    }
}
