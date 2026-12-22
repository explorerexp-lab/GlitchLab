use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sync_proto::canonical_op_signing_bytes;
use thiserror::Error;
use uuid::Uuid;
use vault_core::crdt::NoteCrdtOp;
use vault_core::db::{now_ms, NoteRecord, VaultDb};
use vault_core::export::{export_encrypted_vault, export_markdown as core_export_markdown};
use vault_core::CoreError;
use vault_crypto::{
    build_aad, decrypt_v1, derive_kek, derive_subkeys, encrypt_v1, generate_master_key,
    generate_recovery_phrase, sign_bytes, wrap_master_key_with_recovery, CryptoError,
    DerivedSubkeys, DeviceKeypair, KdfParams, MasterKey,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("vault is not initialized")]
    VaultNotInitialized,
    #[error("vault is locked")]
    VaultLocked,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("sqlite error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("base64 error: {0}")]
    Base64(#[from] base64::DecodeError),
}

impl Serialize for BridgeError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[derive(Clone)]
pub struct VaultMetaCache {
    pub vault_id: Vec<u8>,
    pub kdf_alg: String,
    pub kdf_params_json: String,
    pub wrapped_master_key: Vec<u8>,
    pub wrapped_recovery_key: Vec<u8>,
    pub key_epoch: u64,
}

struct UnlockedSession {
    master_key: MasterKey,
    subkeys: DerivedSubkeys,
    signing_key: DeviceKeypair,
    device_id: Vec<u8>,
    lamport_clock: u64,
}

impl UnlockedSession {
    fn zeroize_and_clear(mut self) {
        self.master_key.zeroize();
        self.subkeys.zeroize();
        self.device_id.zeroize();
        self.lamport_clock = 0;
    }
}

pub struct VaultState {
    db: Option<VaultDb>,
    db_path: Option<PathBuf>,
    meta: Option<VaultMetaCache>,
    session: Option<UnlockedSession>,
    is_online: bool,
}

impl Default for VaultState {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultState {
    pub fn new() -> Self {
        Self {
            db: None,
            db_path: None,
            meta: None,
            session: None,
            is_online: false,
        }
    }

    pub fn set_online(&mut self, online: bool) {
        self.is_online = online;
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.is_some() && self.db.as_ref().is_some_and(VaultDb::is_unlocked)
    }
}

pub struct AppState(pub Mutex<VaultState>);

impl Default for AppState {
    fn default() -> Self {
        Self(Mutex::new(VaultState::new()))
    }
}

#[derive(Deserialize)]
pub struct CreateVaultRequest {
    pub passphrase: String,
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default)]
    pub kdf_params: Option<KdfParams>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateVaultResponse {
    pub vault_id_b64: String,
    pub recovery_phrase: String,
    pub kdf_alg: String,
    pub key_epoch: u64,
}

#[derive(Deserialize)]
pub struct UnlockVaultRequest {
    pub passphrase: String,
    #[serde(default)]
    pub db_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnlockVaultResponse {
    pub vault_id_b64: String,
    pub key_epoch: u64,
    pub unlocked: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertNoteRequest {
    #[serde(default)]
    pub note_id_b64: Option<String>,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpsertNoteResponse {
    pub note_id_b64: String,
    pub op_id_b64: String,
    pub key_epoch: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteNoteRequest {
    pub note_id_b64: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchNotesRequest {
    pub query: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoteDto {
    pub note_id_b64: String,
    pub key_epoch: u64,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub is_deleted: bool,
    pub conflict_of_id_b64: Option<String>,
    pub updated_at_ms: i64,
    pub dirty_sync: bool,
}

impl From<NoteRecord> for NoteDto {
    fn from(r: NoteRecord) -> Self {
        Self {
            note_id_b64: BASE64.encode(&r.note_id),
            key_epoch: r.key_epoch,
            title: r.title,
            body: r.body,
            tags: r.tags,
            is_deleted: r.is_deleted,
            conflict_of_id_b64: r.conflict_of_id.map(|id| BASE64.encode(id)),
            updated_at_ms: r.updated_at_ms,
            dirty_sync: r.dirty_sync,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "queued")]
pub enum SyncState {
    Offline,
    Queued(usize),
    Synced,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncStatusDto {
    pub state: SyncState,
    pub pending_ops: usize,
    pub last_server_cursor: i64,
}

fn load_meta_from_disk(path: &Path) -> Result<VaultMetaCache, BridgeError> {
    let conn = rusqlite::Connection::open(path)?;
    let meta = conn.query_row(
        "SELECT vault_id, kdf_alg, kdf_params_json, wrapped_master_key, wrapped_recovery_key, key_epoch
         FROM vault_meta WHERE id = 1",
        [],
        |r| {
            Ok(VaultMetaCache {
                vault_id: r.get(0)?,
                kdf_alg: r.get(1)?,
                kdf_params_json: r.get(2)?,
                wrapped_master_key: r.get(3)?,
                wrapped_recovery_key: r.get(4)?,
                key_epoch: r.get::<_, i64>(5)? as u64,
            })
        },
    )?;
    Ok(meta)
}

pub fn create_vault(
    state: &mut VaultState,
    req: CreateVaultRequest,
) -> Result<CreateVaultResponse, BridgeError> {
    if req.passphrase.is_empty() {
        return Err(BridgeError::InvalidInput(
            "passphrase must not be empty".into(),
        ));
    }

    let (mut db, db_path) = match &req.db_path {
        Some(path_str) => {
            let path = PathBuf::from(path_str);
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(CoreError::Io)?;
                }
            }
            (VaultDb::open(&path)?, Some(path))
        }
        None => (VaultDb::open_in_memory()?, None),
    };

    let vault_id = Uuid::new_v4().as_bytes().to_vec();
    let master_key = generate_master_key();
    let recovery_phrase = generate_recovery_phrase()?;

    let kdf_params = req
        .kdf_params
        .unwrap_or_else(KdfParams::default_with_random_salt);
    kdf_params.validate()?;
    let kdf_params_json = serde_json::to_string(&kdf_params)?;
    let kdf_alg = "argon2id-v1".to_string();
    let key_epoch: u64 = 1;

    let kek = derive_kek(&req.passphrase, &kdf_params)?;
    let wrap_aad = build_aad(&vault_id, b"master_key", "kek_wrap");
    let wrapped_master_key = encrypt_v1(&kek, &wrap_aad, master_key.as_bytes())?;
    let wrapped_recovery_key =
        wrap_master_key_with_recovery(&vault_id, &master_key, &recovery_phrase)?;

    db.init_vault_meta(
        &vault_id,
        &kdf_alg,
        &kdf_params_json,
        &wrapped_master_key,
        &wrapped_recovery_key,
        key_epoch,
    )?;
    db.unlock(&master_key)?;

    let subkeys = derive_subkeys(&master_key)?;
    let signing_key = DeviceKeypair::from_seed(subkeys.signing_seed);
    let device_id = signing_key.pubkey_bytes().to_vec();

    let vault_id_b64 = BASE64.encode(&vault_id);

    state.meta = Some(VaultMetaCache {
        vault_id,
        kdf_alg: kdf_alg.clone(),
        kdf_params_json,
        wrapped_master_key,
        wrapped_recovery_key,
        key_epoch,
    });
    state.db = Some(db);
    state.db_path = db_path;
    state.session = Some(UnlockedSession {
        master_key,
        subkeys,
        signing_key,
        device_id,
        lamport_clock: 0,
    });

    Ok(CreateVaultResponse {
        vault_id_b64,
        recovery_phrase,
        kdf_alg,
        key_epoch,
    })
}

pub fn unlock_vault(
    state: &mut VaultState,
    req: UnlockVaultRequest,
) -> Result<UnlockVaultResponse, BridgeError> {
    if req.passphrase.is_empty() {
        return Err(BridgeError::InvalidInput(
            "passphrase must not be empty".into(),
        ));
    }

    if state.db.is_none() {
        if let Some(path_str) = &req.db_path {
            let path = PathBuf::from(path_str);
            let db = VaultDb::open(&path)?;
            let meta = load_meta_from_disk(&path)?;
            state.db = Some(db);
            state.db_path = Some(path);
            state.meta = Some(meta);
        }
    }

    if state.meta.is_none() {
        if let Some(path) = &state.db_path {
            state.meta = Some(load_meta_from_disk(path)?);
        }
    }

    let meta = state
        .meta
        .as_ref()
        .ok_or(BridgeError::VaultNotInitialized)?;
    let db = state.db.as_mut().ok_or(BridgeError::VaultNotInitialized)?;

    let kdf_params: KdfParams = serde_json::from_str(&meta.kdf_params_json)?;
    let kek = derive_kek(&req.passphrase, &kdf_params)?;
    let wrap_aad = build_aad(&meta.vault_id, b"master_key", "kek_wrap");
    let plain_master = Zeroizing::new(decrypt_v1(&kek, &wrap_aad, &meta.wrapped_master_key)?);
    let master_key = MasterKey::from_bytes(&plain_master)?;

    let subkeys = derive_subkeys(&master_key)?;
    let signing_key = DeviceKeypair::from_seed(subkeys.signing_seed);
    let device_id = signing_key.pubkey_bytes().to_vec();

    db.unlock(&master_key)?;

    state.session = Some(UnlockedSession {
        master_key,
        subkeys,
        signing_key,
        device_id,
        lamport_clock: 0,
    });

    Ok(UnlockVaultResponse {
        vault_id_b64: BASE64.encode(&meta.vault_id),
        key_epoch: meta.key_epoch,
        unlocked: true,
    })
}

pub fn lock_vault(state: &mut VaultState) -> Result<(), BridgeError> {
    if let Some(session) = state.session.take() {
        session.zeroize_and_clear();
    }
    if let Some(db) = state.db.as_mut() {
        db.lock()?;
    }
    Ok(())
}

pub fn upsert_note(
    state: &mut VaultState,
    req: UpsertNoteRequest,
) -> Result<UpsertNoteResponse, BridgeError> {
    let db = state.db.as_ref().ok_or(BridgeError::VaultNotInitialized)?;
    let meta = state
        .meta
        .as_ref()
        .ok_or(BridgeError::VaultNotInitialized)?;
    let session = state.session.as_mut().ok_or(BridgeError::VaultLocked)?;

    let note_id = match &req.note_id_b64 {
        Some(b64) if !b64.is_empty() => BASE64.decode(b64)?,
        _ => Uuid::now_v7().as_bytes().to_vec(),
    };

    session.lamport_clock = session.lamport_clock.saturating_add(1);
    let op_id = db.upsert_note_and_queue(
        &note_id,
        &req.title,
        &req.body,
        &req.tags,
        meta.key_epoch,
        &meta.vault_id,
        &session.device_id,
        &session.master_key,
        &session.signing_key,
        session.lamport_clock,
    )?;

    Ok(UpsertNoteResponse {
        note_id_b64: BASE64.encode(&note_id),
        op_id_b64: BASE64.encode(&op_id),
        key_epoch: meta.key_epoch,
    })
}

pub fn list_notes(state: &VaultState) -> Result<Vec<NoteDto>, BridgeError> {
    let db = state.db.as_ref().ok_or(BridgeError::VaultNotInitialized)?;
    let notes = db.list_notes()?;
    Ok(notes.into_iter().map(NoteDto::from).collect())
}

pub fn delete_note(state: &mut VaultState, req: DeleteNoteRequest) -> Result<(), BridgeError> {
    let db = state.db.as_ref().ok_or(BridgeError::VaultNotInitialized)?;
    let meta = state
        .meta
        .as_ref()
        .ok_or(BridgeError::VaultNotInitialized)?;
    let session = state.session.as_mut().ok_or(BridgeError::VaultLocked)?;

    let note_id = BASE64.decode(&req.note_id_b64)?;
    session.lamport_clock = session.lamport_clock.saturating_add(1);
    let now = now_ms();
    let op_id = Uuid::now_v7().as_bytes().to_vec();
    let op = NoteCrdtOp::delete(
        op_id.clone(),
        note_id.clone(),
        meta.key_epoch,
        session.lamport_clock,
        session.device_id.clone(),
        now,
    );
    let plain = serde_json::to_vec(&op)?;
    let aad = build_aad(&meta.vault_id, &note_id, "sync_op");
    let payload_cipher = encrypt_v1(&session.subkeys.enc_key, &aad, &plain)?;

    db.decrypt_and_apply_op(
        &meta.vault_id,
        &note_id,
        &payload_cipher,
        &session.master_key,
    )?;

    if let Some(path) = &state.db_path {
        let sig_msg = canonical_op_signing_bytes(
            &meta.vault_id,
            &op_id,
            &session.device_id,
            meta.key_epoch,
            &payload_cipher,
        );
        let sig = sign_bytes(&session.signing_key, &sig_msg);
        let conn = rusqlite::Connection::open(path)?;
        conn.execute(
            "INSERT INTO sync_outbox (
                op_id, entity_id, key_epoch, payload_cipher, signature_ed25519,
                attempts, next_retry_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6)",
            params![
                op_id,
                note_id,
                meta.key_epoch as i64,
                payload_cipher,
                sig.as_slice(),
                now
            ],
        )?;
    }

    Ok(())
}

pub fn search_notes(
    state: &VaultState,
    req: SearchNotesRequest,
) -> Result<Vec<NoteDto>, BridgeError> {
    let db = state.db.as_ref().ok_or(BridgeError::VaultNotInitialized)?;
    if req.query.trim().is_empty() {
        return Ok(db.list_notes()?.into_iter().map(NoteDto::from).collect());
    }
    let notes = db.search_notes(&req.query)?;
    Ok(notes.into_iter().map(NoteDto::from).collect())
}

pub fn sync_status(state: &VaultState) -> Result<SyncStatusDto, BridgeError> {
    let db = state.db.as_ref().ok_or(BridgeError::VaultNotInitialized)?;
    let pending_ops = db.pending_outbox(10_000)?.len();
    let last_server_cursor = db.last_server_cursor()?;
    let sync_state = if !state.is_online {
        SyncState::Offline
    } else if pending_ops > 0 {
        SyncState::Queued(pending_ops)
    } else {
        SyncState::Synced
    };
    Ok(SyncStatusDto {
        state: sync_state,
        pending_ops,
        last_server_cursor,
    })
}

pub fn export_vault(state: &VaultState) -> Result<Vec<u8>, BridgeError> {
    let db = state.db.as_ref().ok_or(BridgeError::VaultNotInitialized)?;
    let meta = state
        .meta
        .as_ref()
        .ok_or(BridgeError::VaultNotInitialized)?;
    let session = state.session.as_ref().ok_or(BridgeError::VaultLocked)?;
    let notes = db.list_notes()?;
    Ok(export_encrypted_vault(
        &meta.vault_id,
        &session.master_key,
        &notes,
    )?)
}

pub fn export_markdown(state: &VaultState) -> Result<String, BridgeError> {
    let db = state.db.as_ref().ok_or(BridgeError::VaultNotInitialized)?;
    if !db.is_unlocked() || state.session.is_none() {
        return Err(BridgeError::VaultLocked);
    }
    let notes = db.list_notes()?;
    Ok(core_export_markdown(&notes))
}

#[cfg(feature = "tauri-app")]
pub mod tauri_commands {
    use tauri::State;

    use super::*;

    #[tauri::command]
    pub fn cmd_create_vault(
        state: State<'_, AppState>,
        req: CreateVaultRequest,
    ) -> Result<CreateVaultResponse, BridgeError> {
        let mut guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        create_vault(&mut guard, req)
    }

    #[tauri::command]
    pub fn cmd_unlock_vault(
        state: State<'_, AppState>,
        req: UnlockVaultRequest,
    ) -> Result<UnlockVaultResponse, BridgeError> {
        let mut guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        unlock_vault(&mut guard, req)
    }

    #[tauri::command]
    pub fn cmd_lock_vault(state: State<'_, AppState>) -> Result<(), BridgeError> {
        let mut guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        lock_vault(&mut guard)
    }

    #[tauri::command]
    pub fn cmd_upsert_note(
        state: State<'_, AppState>,
        req: UpsertNoteRequest,
    ) -> Result<UpsertNoteResponse, BridgeError> {
        let mut guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        upsert_note(&mut guard, req)
    }

    #[tauri::command]
    pub fn cmd_list_notes(state: State<'_, AppState>) -> Result<Vec<NoteDto>, BridgeError> {
        let guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        list_notes(&guard)
    }

    #[tauri::command]
    pub fn cmd_delete_note(
        state: State<'_, AppState>,
        req: DeleteNoteRequest,
    ) -> Result<(), BridgeError> {
        let mut guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        delete_note(&mut guard, req)
    }

    #[tauri::command]
    pub fn cmd_search_notes(
        state: State<'_, AppState>,
        req: SearchNotesRequest,
    ) -> Result<Vec<NoteDto>, BridgeError> {
        let guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        search_notes(&guard, req)
    }

    #[tauri::command]
    pub fn cmd_sync_status(state: State<'_, AppState>) -> Result<SyncStatusDto, BridgeError> {
        let guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        sync_status(&guard)
    }

    #[tauri::command]
    pub fn cmd_export_vault(state: State<'_, AppState>) -> Result<Vec<u8>, BridgeError> {
        let guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        export_vault(&guard)
    }

    #[tauri::command]
    pub fn cmd_export_markdown(state: State<'_, AppState>) -> Result<String, BridgeError> {
        let guard = state
            .0
            .lock()
            .map_err(|_| BridgeError::InvalidInput("state lock poisoned".into()))?;
        export_markdown(&guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_crypto::kdf::MIN_MEM_KIB;
    use vault_crypto::recover_master_key;

    fn fast_kdf_params() -> KdfParams {
        KdfParams {
            mem_kib: MIN_MEM_KIB,
            iterations: 1,
            parallelism: 1,
            salt_b64: KdfParams::default_with_random_salt().salt_b64,
        }
    }

    #[test]
    fn full_lifecycle_create_lock_unlock_upsert_search_sync_export_lock() {
        let mut state = VaultState::new();
        let passphrase = "correct horse battery staple";

        // 1. Create vault
        let created = create_vault(
            &mut state,
            CreateVaultRequest {
                passphrase: passphrase.into(),
                db_path: None,
                kdf_params: Some(fast_kdf_params()),
            },
        )
        .expect("create_vault should succeed");
        assert_eq!(created.recovery_phrase.split_whitespace().count(), 24);
        assert_eq!(created.key_epoch, 1);
        assert!(state.is_unlocked());

        // Verify recovery phrase actually unwraps the stored wrapped_recovery_key
        let meta = state.meta.as_ref().unwrap();
        let recovered = recover_master_key(
            &meta.vault_id,
            &meta.wrapped_recovery_key,
            &created.recovery_phrase,
        )
        .expect("recovery phrase should unwrap master key");
        assert_eq!(
            recovered.as_bytes(),
            state.session.as_ref().unwrap().master_key.as_bytes()
        );

        // 2. Lock vault & verify search is rejected
        lock_vault(&mut state).expect("lock_vault should succeed");
        assert!(!state.is_unlocked());
        assert!(state.session.is_none());

        let locked_search = search_notes(
            &state,
            SearchNotesRequest {
                query: "secret".into(),
            },
        );
        assert!(matches!(
            locked_search,
            Err(BridgeError::Core(CoreError::Locked))
        ));
        assert!(matches!(list_notes(&state), Err(BridgeError::Core(CoreError::Locked))));
        assert!(matches!(export_vault(&state), Err(BridgeError::VaultLocked)));
        assert!(matches!(export_markdown(&state), Err(BridgeError::VaultLocked)));

        // Wrong passphrase must fail unlock
        let bad_unlock = unlock_vault(
            &mut state,
            UnlockVaultRequest {
                passphrase: "wrong passphrase".into(),
                db_path: None,
            },
        );
        assert!(bad_unlock.is_err());
        assert!(!state.is_unlocked());

        // 3. Unlock vault with correct passphrase
        let unlocked = unlock_vault(
            &mut state,
            UnlockVaultRequest {
                passphrase: passphrase.into(),
                db_path: None,
            },
        )
        .expect("unlock_vault should succeed");
        assert!(unlocked.unlocked);
        assert_eq!(unlocked.vault_id_b64, created.vault_id_b64);
        assert!(state.is_unlocked());

        // 4. Upsert notes
        let note1 = upsert_note(
            &mut state,
            UpsertNoteRequest {
                note_id_b64: None,
                title: "Homelab Tailscale Notes".into(),
                body: "Zero-knowledge encrypted notes over Tailscale.".into(),
                tags: vec!["homelab".into(), "security".into()],
            },
        )
        .expect("upsert_note 1 should succeed");

        let note2 = upsert_note(
            &mut state,
            UpsertNoteRequest {
                note_id_b64: None,
                title: "Shopping List".into(),
                body: "Coffee beans and oat milk.".into(),
                tags: vec!["personal".into()],
            },
        )
        .expect("upsert_note 2 should succeed");

        // 5. Search notes
        let hits = search_notes(
            &state,
            SearchNotesRequest {
                query: "Tailscale".into(),
            },
        )
        .expect("search_notes should succeed");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].note_id_b64, note1.note_id_b64);
        assert_eq!(hits[0].title, "Homelab Tailscale Notes");

        let all_notes = list_notes(&state).expect("list_notes should succeed");
        assert_eq!(all_notes.len(), 2);

        // 6. Sync status (Offline -> Queued(2) -> Synced)
        let offline_status = sync_status(&state).expect("sync_status offline");
        assert_eq!(offline_status.state, SyncState::Offline);
        assert_eq!(offline_status.pending_ops, 2);
        assert_eq!(offline_status.last_server_cursor, 0);

        state.set_online(true);
        let queued_status = sync_status(&state).expect("sync_status queued");
        assert_eq!(queued_status.state, SyncState::Queued(2));
        assert_eq!(queued_status.pending_ops, 2);

        // 7. Export vault (.vault encrypted) and export markdown (.md plaintext)
        let encrypted_archive = export_vault(&state).expect("export_vault should succeed");
        let lossy = String::from_utf8_lossy(&encrypted_archive);
        assert!(!lossy.contains("Homelab Tailscale Notes"));
        assert!(!lossy.contains("Coffee beans"));

        let md = export_markdown(&state).expect("export_markdown should succeed");
        assert!(md.contains("title: Homelab Tailscale Notes"));
        assert!(md.contains("Zero-knowledge encrypted notes over Tailscale."));
        assert!(md.contains("title: Shopping List"));

        // Delete note 2 and verify it disappears from list/search
        delete_note(
            &mut state,
            DeleteNoteRequest {
                note_id_b64: note2.note_id_b64.clone(),
            },
        )
        .expect("delete_note should succeed");
        assert_eq!(list_notes(&state).unwrap().len(), 1);

        // 8. Final lock
        lock_vault(&mut state).expect("final lock_vault should succeed");
        assert!(!state.is_unlocked());
        assert!(search_notes(
            &state,
            SearchNotesRequest {
                query: "Tailscale".into(),
            },
        )
        .is_err());
    }

    #[test]
    fn persisted_sqlite_vault_reopens_and_unlocks() {
        let dir = std::env::temp_dir().join(format!("vaultnotes_bridge_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_file = dir.join("vault.db");
        let db_path_str = db_file.to_string_lossy().to_string();

        let mut state1 = VaultState::new();
        create_vault(
            &mut state1,
            CreateVaultRequest {
                passphrase: "disk-passphrase-123".into(),
                db_path: Some(db_path_str.clone()),
                kdf_params: Some(fast_kdf_params()),
            },
        )
        .unwrap();
        upsert_note(
            &mut state1,
            UpsertNoteRequest {
                note_id_b64: None,
                title: "Persisted Note".into(),
                body: "Stored in SQLite on disk.".into(),
                tags: vec!["disk".into()],
            },
        )
        .unwrap();
        lock_vault(&mut state1).unwrap();
        drop(state1);

        // Reopen in a fresh VaultState from disk
        let mut state2 = VaultState::new();
        unlock_vault(
            &mut state2,
            UnlockVaultRequest {
                passphrase: "disk-passphrase-123".into(),
                db_path: Some(db_path_str),
            },
        )
        .unwrap();
        let hits = search_notes(
            &state2,
            SearchNotesRequest {
                query: "Persisted".into(),
            },
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Persisted Note");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
