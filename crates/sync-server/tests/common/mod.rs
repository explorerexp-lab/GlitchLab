#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rusqlite::Connection;
use sync_proto::{PullOpsResponse, PushOpAck, RevokeDeviceRequest, RevokeDeviceResponse};
use sync_server::routes::build_router;
use sync_server::storage::{sha256_bytes, Storage};
use uuid::Uuid;
use vault_core::db::VaultDb;
use vault_core::sync_client::SyncClient;
use vault_core::CoreError;
use vault_crypto::{generate_master_key, generate_signing_keypair, DeviceKeypair, MasterKey};

static SERVER_COUNTER: AtomicU64 = AtomicU64::new(0);
static CLIENT_COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TestServer {
    base_url: String,
    storage: Storage,
    http: reqwest::Client,
    temp_dir: PathBuf,
    db_path: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

impl TestServer {
    pub async fn spawn() -> Self {
        let id = SERVER_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_dir = std::env::temp_dir().join(format!(
            "sync_server_e2e_{}_{}",
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp_dir");
        let db_path = temp_dir.join("sync-server.db");
        let blob_dir = temp_dir.join("blobs");

        let storage = Storage::open(&db_path, &blob_dir).expect("open file-backed Storage");
        let app = build_router(storage.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");

        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        Self {
            base_url: format!("http://{addr}"),
            storage,
            http: reqwest::Client::new(),
            temp_dir,
            db_path,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Flushes SQLite WAL frames into the main DB file so external tools
    /// (such as `scripts/verify-blind-db.sh`) inspect the full database state.
    pub fn checkpoint_wal(&self) {
        let conn = Connection::open(&self.db_path).expect("open db for wal checkpoint");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("wal_checkpoint");
    }
}

pub struct TestClient {
    pub db: VaultDb,
    pub sync_client: SyncClient,
    pub vault_id: Vec<u8>,
    pub device_id: Vec<u8>,
    pub bearer_token: String,
    pub master_key: MasterKey,
    pub keypair: DeviceKeypair,
    pub key_epoch: u64,
    known_entities: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl TestClient {
    pub fn new(server: &TestServer) -> Self {
        let vault_id = Uuid::now_v7().as_bytes().to_vec();
        let master_key = generate_master_key();
        let known_entities = Arc::new(Mutex::new(Vec::new()));
        Self::create_with_vault(server, vault_id, b"device-a", master_key, 1, known_entities)
    }

    pub fn register_peer_device(&self, server: &TestServer, device_id: &[u8]) -> Self {
        Self::create_with_vault(
            server,
            self.vault_id.clone(),
            device_id,
            self.master_key.clone(),
            self.key_epoch,
            Arc::clone(&self.known_entities),
        )
    }

    fn create_with_vault(
        server: &TestServer,
        vault_id: Vec<u8>,
        device_id: &[u8],
        master_key: MasterKey,
        key_epoch: u64,
        known_entities: Arc<Mutex<Vec<Vec<u8>>>>,
    ) -> Self {
        let seq = CLIENT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let bearer_token = format!("tok-{}-{}", std::process::id(), seq);
        let keypair = generate_signing_keypair();
        let token_hash = sha256_bytes(bearer_token.as_bytes());

        server
            .storage()
            .register_device_for_vault(
                &vault_id,
                device_id,
                keypair.verifying_key().as_bytes(),
                &token_hash,
            )
            .expect("register_device_for_vault");

        let mut db = VaultDb::open_in_memory().expect("open_in_memory VaultDb");
        db.unlock(&master_key).expect("unlock VaultDb");
        db.init_vault_meta(&vault_id, "argon2id-v1", "{}", b"wmk", b"wrk", key_epoch)
            .expect("init_vault_meta");

        let sync_client = SyncClient::new(server.base_url(), &bearer_token);

        Self {
            db,
            sync_client,
            vault_id,
            device_id: device_id.to_vec(),
            bearer_token,
            master_key,
            keypair,
            key_epoch,
            known_entities,
        }
    }

    pub fn track_entity(&self, entity_id: &[u8]) {
        let mut guard = self.known_entities.lock().expect("known_entities lock");
        if !guard.iter().any(|e| e.as_slice() == entity_id) {
            guard.push(entity_id.to_vec());
        }
    }

    pub fn upsert_note(
        &self,
        note_id: &[u8],
        title: &str,
        body: &str,
        tags: &[String],
        lamport_clock: u64,
    ) -> Result<Vec<u8>, CoreError> {
        self.track_entity(note_id);
        self.db.upsert_note_and_queue(
            note_id,
            title,
            body,
            tags,
            self.key_epoch,
            &self.vault_id,
            &self.device_id,
            &self.master_key,
            &self.keypair,
            lamport_clock,
        )
    }

    pub async fn push_outbox(&self) -> Result<Vec<PushOpAck>, CoreError> {
        let rows = self.db.pending_outbox(500)?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let resp = self.sync_client.push_ops(&rows).await?;
        for row in &rows {
            self.db.remove_outbox_op(&row.op_id)?;
        }
        Ok(resp.acks)
    }

    pub async fn pull_and_apply(&self, since: i64) -> Result<PullOpsResponse, CoreError> {
        let resp = self.sync_client.pull_ops(since, 500).await?;

        let mut candidates = {
            let guard = self.known_entities.lock().expect("known_entities lock");
            guard.clone()
        };
        if let Ok(notes) = self.db.list_notes() {
            for note in notes {
                if !candidates.iter().any(|e| e == &note.note_id) {
                    candidates.push(note.note_id);
                }
            }
        }
        if candidates.is_empty() {
            candidates.push(Vec::new());
        }

        for op in &resp.ops {
            let payload_cipher = BASE64
                .decode(&op.payload_cipher_b64)
                .map_err(|e| CoreError::Sync(format!("invalid payload_cipher_b64: {e}")))?;

            let mut last_err = None;
            let mut applied = false;
            for entity_id in &candidates {
                match self.db.decrypt_and_apply_op(
                    &self.vault_id,
                    entity_id,
                    &payload_cipher,
                    &self.master_key,
                ) {
                    Ok(()) => {
                        applied = true;
                        break;
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }
            if !applied {
                return Err(last_err.unwrap_or_else(|| {
                    CoreError::Sync("failed to decrypt op with known entities".to_string())
                }));
            }
        }

        if resp.next_cursor > since {
            self.db.set_last_server_cursor(resp.next_cursor)?;
        }
        Ok(resp)
    }

    pub async fn pull_and_apply_for(
        &self,
        since: i64,
        entity_id: &[u8],
    ) -> Result<PullOpsResponse, CoreError> {
        let resp = self.sync_client.pull_ops(since, 500).await?;
        for op in &resp.ops {
            let payload_cipher = BASE64
                .decode(&op.payload_cipher_b64)
                .map_err(|e| CoreError::Sync(format!("invalid payload_cipher_b64: {e}")))?;
            self.db.decrypt_and_apply_op(
                &self.vault_id,
                entity_id,
                &payload_cipher,
                &self.master_key,
            )?;
        }
        if resp.next_cursor > since {
            self.db.set_last_server_cursor(resp.next_cursor)?;
        }
        Ok(resp)
    }

    pub async fn revoke_device(
        &self,
        server: &TestServer,
        target_device_id: &[u8],
    ) -> Result<RevokeDeviceResponse, CoreError> {
        let resp = server
            .http()
            .post(format!("{}/v1/devices/revoke", server.base_url()))
            .bearer_auth(&self.bearer_token)
            .json(&RevokeDeviceRequest {
                device_id_b64: BASE64.encode(target_device_id),
            })
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(CoreError::Sync(format!(
                "revoke_device HTTP {}",
                resp.status()
            )));
        }
        Ok(resp.json().await?)
    }
}
