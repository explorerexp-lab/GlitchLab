use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use sync_proto::canonical_op_signing_bytes;
use uuid::Uuid;
use vault_crypto::{
    build_aad, decrypt_v1, encrypt_v1, sign_bytes, DeviceKeypair, MasterKey,
};

use crate::crdt::{NoteCrdtOp, NoteOpKind};
use crate::CoreError;

const INIT_SQL: &str = include_str!("../migrations/0001_init.sql");

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone)]
pub struct OutboxRow {
    pub op_id: Vec<u8>,
    pub entity_id: Vec<u8>,
    pub key_epoch: u64,
    pub payload_cipher: Vec<u8>,
    pub signature_ed25519: Vec<u8>,
    pub attempts: i64,
}

pub struct VaultDb {
    conn: Connection,
    unlocked: bool,
}

impl VaultDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(INIT_SQL)?;
        Ok(Self {
            conn,
            unlocked: false,
        })
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(INIT_SQL)?;
        Ok(Self {
            conn,
            unlocked: false,
        })
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    pub fn unlock(&mut self) -> Result<(), CoreError> {
        self.conn
            .execute("INSERT INTO notes_fts(notes_fts) VALUES('rebuild')", [])?;
        self.unlocked = true;
        Ok(())
    }

    pub fn lock(&mut self) -> Result<(), CoreError> {
        self.conn
            .execute("INSERT INTO notes_fts(notes_fts) VALUES('delete-all')", [])?;
        self.unlocked = false;
        Ok(())
    }

    fn ensure_unlocked(&self) -> Result<(), CoreError> {
        if !self.unlocked {
            return Err(CoreError::Locked);
        }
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
        let now = now_ms();
        self.conn.execute(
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
        let id: Vec<u8> = self
            .conn
            .query_row("SELECT vault_id FROM vault_meta WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        Ok(id)
    }

    pub fn last_server_cursor(&self) -> Result<i64, CoreError> {
        let c: i64 = self.conn.query_row(
            "SELECT last_server_cursor FROM vault_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(c)
    }

    pub fn set_last_server_cursor(&self, cursor: i64) -> Result<(), CoreError> {
        self.conn.execute(
            "UPDATE vault_meta SET last_server_cursor = ?1 WHERE id = 1",
            params![cursor],
        )?;
        Ok(())
    }

    /// Saves a note locally and queues a signed, encrypted op into `sync_outbox`.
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
        self.ensure_unlocked()?;
        let now = now_ms();
        let tags_json = serde_json::to_string(tags)?;

        self.conn.execute(
            "INSERT INTO notes (
                note_id, key_epoch, title_plain, body_plain, tags_json,
                is_deleted, updated_at_ms, dirty_sync
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, 1)
             ON CONFLICT(note_id) DO UPDATE SET
                key_epoch = excluded.key_epoch,
                title_plain = excluded.title_plain,
                body_plain = excluded.body_plain,
                tags_json = excluded.tags_json,
                is_deleted = 0,
                updated_at_ms = excluded.updated_at_ms,
                dirty_sync = 1",
            params![note_id, key_epoch as i64, title, body, tags_json, now],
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
        let plain = serde_json::to_vec(&op)?;
        let subkeys = vault_crypto::derive_subkeys(master_key)?;
        let aad = build_aad(vault_id, note_id, "sync_op");
        let payload_cipher = encrypt_v1(&subkeys.enc_key, &aad, &plain)?;

        let sig_msg =
            canonical_op_signing_bytes(vault_id, &op_id, device_id, key_epoch, &payload_cipher);
        let sig = sign_bytes(signing_key, &sig_msg);

        self.conn.execute(
            "INSERT INTO sync_outbox (
                op_id, entity_id, key_epoch, payload_cipher, signature_ed25519,
                attempts, next_retry_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6)",
            params![op_id, note_id, key_epoch as i64, payload_cipher, sig.as_slice(), now],
        )?;

        Ok(op_id)
    }

    pub fn search_notes(&self, fts_query: &str) -> Result<Vec<NoteRecord>, CoreError> {
        self.ensure_unlocked()?;
        let mut stmt = self.conn.prepare(
            "SELECT n.note_id, n.key_epoch, n.title_plain, n.body_plain, n.tags_json,
                    n.is_deleted, n.conflict_of_id, n.updated_at_ms, n.dirty_sync
             FROM notes_fts f
             JOIN notes n ON n.rowid = f.rowid
             WHERE notes_fts MATCH ?1 AND n.is_deleted = 0
             ORDER BY rank",
        )?;
        let rows = stmt.query_map(params![fts_query], map_note_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_notes(&self) -> Result<Vec<NoteRecord>, CoreError> {
        self.ensure_unlocked()?;
        let mut stmt = self.conn.prepare(
            "SELECT note_id, key_epoch, title_plain, body_plain, tags_json,
                    is_deleted, conflict_of_id, updated_at_ms, dirty_sync
             FROM notes
             WHERE is_deleted = 0
             ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], map_note_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn pending_outbox(&self, limit: u32) -> Result<Vec<OutboxRow>, CoreError> {
        let now = now_ms();
        let mut stmt = self.conn.prepare(
            "SELECT op_id, entity_id, key_epoch, payload_cipher, signature_ed25519, attempts
             FROM sync_outbox
             WHERE next_retry_ms <= ?1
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

    pub fn remove_outbox_op(&self, op_id: &[u8]) -> Result<(), CoreError> {
        self.conn
            .execute("DELETE FROM sync_outbox WHERE op_id = ?1", params![op_id])?;
        Ok(())
    }

    pub fn record_outbox_failure(
        &self,
        op_id: &[u8],
        error: &str,
        now_ms: i64,
        backoff_ms: i64,
    ) -> Result<(), CoreError> {
        self.conn.execute(
            "UPDATE sync_outbox
             SET attempts = attempts + 1,
                 next_retry_ms = ?2,
                 last_error = ?3
             WHERE op_id = ?1",
            params![op_id, now_ms.saturating_add(backoff_ms), error],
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
        self.ensure_unlocked()?;
        let subkeys = vault_crypto::derive_subkeys(master_key)?;
        let aad = build_aad(vault_id, entity_id, "sync_op");
        let plain = decrypt_v1(&subkeys.enc_key, &aad, payload_cipher)?;
        let op: NoteCrdtOp = serde_json::from_slice(&plain)?;
        match op.kind {
            NoteOpKind::UpsertNote {
                title,
                body,
                tags,
                updated_at_ms,
            } => {
                let tags_json = serde_json::to_string(&tags)?;
                self.conn.execute(
                    "INSERT INTO notes (
                        note_id, key_epoch, title_plain, body_plain, tags_json,
                        is_deleted, updated_at_ms, dirty_sync
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, 0)
                     ON CONFLICT(note_id) DO UPDATE SET
                        key_epoch = excluded.key_epoch,
                        title_plain = excluded.title_plain,
                        body_plain = excluded.body_plain,
                        tags_json = excluded.tags_json,
                        is_deleted = 0,
                        updated_at_ms = excluded.updated_at_ms,
                        dirty_sync = 0",
                    params![op.note_id, op.key_epoch as i64, title, body, tags_json, updated_at_ms],
                )?;
            }
            NoteOpKind::DeleteNote { deleted_at_ms } => {
                self.conn.execute(
                    "UPDATE notes SET is_deleted = 1, updated_at_ms = ?2, dirty_sync = 0 WHERE note_id = ?1",
                    params![op.note_id, deleted_at_ms],
                )?;
            }
            NoteOpKind::ConflictCopy {
                original_note_id,
                title,
                body,
                tags,
                updated_at_ms,
            } => {
                let tags_json = serde_json::to_string(&tags)?;
                self.conn.execute(
                    "INSERT INTO notes (
                        note_id, key_epoch, title_plain, body_plain, tags_json,
                        is_deleted, conflict_of_id, updated_at_ms, dirty_sync
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, 0)
                     ON CONFLICT(note_id) DO UPDATE SET
                        key_epoch = excluded.key_epoch,
                        title_plain = excluded.title_plain,
                        body_plain = excluded.body_plain,
                        tags_json = excluded.tags_json,
                        is_deleted = 0,
                        conflict_of_id = excluded.conflict_of_id,
                        updated_at_ms = excluded.updated_at_ms,
                        dirty_sync = 0",
                    params![
                        op.note_id,
                        op.key_epoch as i64,
                        title,
                        body,
                        tags_json,
                        original_note_id,
                        updated_at_ms
                    ],
                )?;
            }
        }
        Ok(())
    }
}

fn map_note_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<NoteRecord> {
    let tags_json: String = r.get(4)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    Ok(NoteRecord {
        note_id: r.get(0)?,
        key_epoch: r.get::<_, i64>(1)? as u64,
        title: r.get(2)?,
        body: r.get(3)?,
        tags,
        is_deleted: r.get::<_, i64>(5)? != 0,
        conflict_of_id: r.get(6)?,
        updated_at_ms: r.get(7)?,
        dirty_sync: r.get::<_, i64>(8)? != 0,
    })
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
    use vault_crypto::{generate_master_key, generate_signing_keypair};

    fn encrypt_op(
        vault_id: &[u8],
        master_key: &MasterKey,
        op: &NoteCrdtOp,
    ) -> Vec<u8> {
        let plain = serde_json::to_vec(op).unwrap();
        let subkeys = vault_crypto::derive_subkeys(master_key).unwrap();
        let aad = build_aad(vault_id, &op.note_id, "sync_op");
        encrypt_v1(&subkeys.enc_key, &aad, &plain).unwrap()
    }

    #[test]
    fn offline_write_search_and_outbox_queue() {
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock().unwrap();
        let vault_id = b"vault-test-id";
        let device_id = b"device-laptop";
        db.init_vault_meta(vault_id, "argon2id-v1", "{}", b"wmk", b"wrk", 1)
            .unwrap();

        let master = generate_master_key();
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
    fn fts5_triggers_stay_in_sync_on_insert_update_and_delete() {
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock().unwrap();
        let vault_id = b"vault-fts";
        let device_id = b"device-1";
        let master = generate_master_key();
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

        // Hard-DELETE fires trg_notes_ad and removes row from notes_fts
        db.conn
            .execute("DELETE FROM notes WHERE note_id = ?1", params![note_id])
            .unwrap();
        let fts_count: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM notes_fts WHERE notes_fts MATCH 'Beta'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fts_count, 0);
    }

    #[test]
    fn decrypt_and_apply_op_handles_all_kinds_and_rejects_tamper_or_wrong_aad() {
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock().unwrap();
        let vault_id = b"vault-apply";
        let device_id = b"device-remote";
        let master = generate_master_key();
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
        assert_eq!(conflict_note.conflict_of_id.as_deref(), Some(note_id.as_slice()));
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
    fn sync_outbox_queue_fetch_and_remove() {
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock().unwrap();
        let vault_id = b"vault-outbox";
        let device_id = b"device-1";
        let master = generate_master_key();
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
                2,
            )
            .unwrap();

        assert_eq!(db.pending_outbox(1).unwrap().len(), 1);
        let all = db.pending_outbox(10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].op_id, op1);
        assert_eq!(all[1].op_id, op2);

        db.remove_outbox_op(&op1).unwrap();
        let remaining = db.pending_outbox(10).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].op_id, op2);

        db.remove_outbox_op(&op2).unwrap();
        assert!(db.pending_outbox(10).unwrap().is_empty());
    }

    #[test]
    fn locked_vault_rejects_search_and_writes_and_unlock_rebuilds_fts() {
        let mut db = VaultDb::open_in_memory().unwrap();
        let vault_id = b"vault-lock";
        let device_id = b"device-1";
        let master = generate_master_key();
        let signing = generate_signing_keypair();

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

        db.unlock().unwrap();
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

        // Locking clears FTS5 index and blocks search
        db.lock().unwrap();
        assert!(!db.is_unlocked());
        assert!(matches!(db.search_notes("Secret"), Err(CoreError::Locked)));
        let fts_count: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM notes_fts WHERE notes_fts MATCH 'Secret'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fts_count, 0);

        // Unlocking rebuilds FTS5 index
        db.unlock().unwrap();
        assert_eq!(db.search_notes("Secret").unwrap().len(), 1);
    }

    #[test]
    fn outbox_failure_records_error_and_respects_next_retry_ms() {
        let mut db = VaultDb::open_in_memory().unwrap();
        db.unlock().unwrap();
        let vault_id = b"vault-backoff";
        let device_id = b"device-1";
        let master = generate_master_key();
        let signing = generate_signing_keypair();

        let op_id = db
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

        let now = now_ms();
        db.record_outbox_failure(&op_id, "HTTP 503", now, 60_000)
            .unwrap();

        // Not due yet because next_retry_ms is 60s in the future
        assert!(db.pending_outbox(10).unwrap().is_empty());

        let (attempts, last_error): (i64, Option<String>) = db
            .conn
            .query_row(
                "SELECT attempts, last_error FROM sync_outbox WHERE op_id = ?1",
                params![op_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(attempts, 1);
        assert_eq!(last_error.as_deref(), Some("HTTP 503"));
    }
}
