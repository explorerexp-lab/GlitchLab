mod common;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use common::{TestClient, TestServer};
use reqwest::StatusCode;
use std::process::Command;
use sync_proto::{PushOpsRequest, SignedOpEnvelope};
use vault_core::CoreError;
use vault_crypto::{generate_master_key, CryptoError};

#[tokio::test]
async fn tampered_ciphertext_rejected_by_server_and_client() {
    let server = TestServer::spawn().await;
    let client = TestClient::new(&server);

    let note_id = b"note-tamper-test";
    client
        .upsert_note(note_id, "Tamper Title", "Tamper Body", &[], 1)
        .expect("upsert_note");

    let rows = client.db.pending_outbox(10).expect("pending_outbox");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    // 1. Modify ciphertext in transit without updating Ed25519 signature -> server returns 403.
    let mut tampered_cipher = row.payload_cipher.clone();
    assert!(!tampered_cipher.is_empty());
    let mid = tampered_cipher.len() / 2;
    tampered_cipher[mid] ^= 0x01;

    let req = PushOpsRequest {
        ops: vec![SignedOpEnvelope {
            op_id_b64: BASE64.encode(&row.op_id),
            key_epoch: row.key_epoch,
            payload_cipher_b64: BASE64.encode(&tampered_cipher),
            signature_ed25519_b64: BASE64.encode(&row.signature_ed25519),
        }],
    };

    let resp = server
        .http()
        .post(format!("{}/v1/ops", server.base_url()))
        .bearer_auth(&client.bearer_token)
        .json(&req)
        .send()
        .await
        .expect("send tampered push");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Tampered ciphertext decrypted client-side fails AEAD verification.
    let err = client
        .db
        .decrypt_and_apply_op(&client.vault_id, note_id, &tampered_cipher, &client.master_key)
        .expect_err("tampered ciphertext must fail AEAD verification");
    assert!(
        matches!(err, CoreError::Crypto(CryptoError::Decrypt)),
        "expected CryptoError::Decrypt, got {err:?}"
    );
}

#[tokio::test]
async fn wrong_aad_or_master_key_rejected_and_key_epoch_persisted() {
    let server = TestServer::spawn().await;
    let device_a = TestClient::new(&server);
    let device_b = device_a.register_peer_device(&server, b"device-b");

    let note_id = b"note-epoch-aad";
    let expected_epoch: u64 = 42;
    device_a.track_entity(note_id);
    device_a
        .db
        .upsert_note_and_queue(
            note_id,
            "Epoch Title",
            "Epoch Body",
            &["crypto".to_string()],
            expected_epoch,
            &device_a.vault_id,
            &device_a.device_id,
            &device_a.master_key,
            &device_a.keypair,
            1,
        )
        .expect("upsert_note_and_queue with custom key_epoch");

    let acks = device_a.push_outbox().await.expect("push_outbox");
    assert_eq!(acks.len(), 1);

    // Pull raw ops on Device B and verify key_epoch is faithfully persisted & returned.
    let pulled = device_b
        .sync_client
        .pull_ops(0, 100)
        .await
        .expect("pull_ops");
    assert_eq!(pulled.ops.len(), 1);
    let op = &pulled.ops[0];
    assert_eq!(op.key_epoch, expected_epoch);

    let payload_cipher = BASE64
        .decode(&op.payload_cipher_b64)
        .expect("decode payload_cipher_b64");

    // Wrong vault_id AAD -> AEAD failure.
    let wrong_vault_err = device_b
        .db
        .decrypt_and_apply_op(
            b"wrong-vault-id-16",
            note_id,
            &payload_cipher,
            &device_b.master_key,
        )
        .expect_err("wrong vault_id AAD must fail");
    assert!(
        matches!(wrong_vault_err, CoreError::Crypto(CryptoError::Decrypt)),
        "expected CryptoError::Decrypt for wrong vault AAD, got {wrong_vault_err:?}"
    );

    // Wrong entity_id AAD -> AEAD failure.
    let wrong_entity_err = device_b
        .db
        .decrypt_and_apply_op(
            &device_b.vault_id,
            b"wrong-entity-id",
            &payload_cipher,
            &device_b.master_key,
        )
        .expect_err("wrong entity_id AAD must fail");
    assert!(
        matches!(wrong_entity_err, CoreError::Crypto(CryptoError::Decrypt)),
        "expected CryptoError::Decrypt for wrong entity AAD, got {wrong_entity_err:?}"
    );

    // Wrong MasterKey -> AEAD failure.
    let wrong_key = generate_master_key();
    let wrong_key_err = device_b
        .db
        .decrypt_and_apply_op(&device_b.vault_id, note_id, &payload_cipher, &wrong_key)
        .expect_err("wrong MasterKey must fail");
    assert!(
        matches!(wrong_key_err, CoreError::Crypto(CryptoError::Decrypt)),
        "expected CryptoError::Decrypt for wrong MasterKey, got {wrong_key_err:?}"
    );

    // Correct vault_id, entity_id, and MasterKey succeed.
    device_b
        .db
        .decrypt_and_apply_op(
            &device_b.vault_id,
            note_id,
            &payload_cipher,
            &device_b.master_key,
        )
        .expect("correct AAD and MasterKey should decrypt and apply");
    let notes = device_b.db.list_notes().expect("list_notes");
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].title, "Epoch Title");
    assert_eq!(notes[0].body, "Epoch Body");
}

#[tokio::test]
async fn revoked_device_receives_401_on_push_and_pull() {
    let server = TestServer::spawn().await;
    let device_a = TestClient::new(&server);
    let device_b = device_a.register_peer_device(&server, b"device-b");

    // Device B works normally before revocation.
    device_b
        .upsert_note(b"note-before-revoke", "Before", "Still active", &[], 1)
        .expect("upsert before revoke");
    let acks = device_b.push_outbox().await.expect("push before revoke");
    assert_eq!(acks.len(), 1);

    // Device A revokes Device B.
    let revoke_resp = device_a
        .revoke_device(&server, &device_b.device_id)
        .await
        .expect("revoke device B");
    assert_eq!(revoke_resp.device_id_b64, BASE64.encode(&device_b.device_id));

    // Queue a new op on Device B and attempt POST /v1/ops -> 401.
    device_b
        .upsert_note(b"note-after-revoke", "After", "Should be rejected", &[], 2)
        .expect("upsert after revoke");
    let rows = device_b.db.pending_outbox(10).expect("pending_outbox");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    let push_req = PushOpsRequest {
        ops: vec![SignedOpEnvelope {
            op_id_b64: BASE64.encode(&row.op_id),
            key_epoch: row.key_epoch,
            payload_cipher_b64: BASE64.encode(&row.payload_cipher),
            signature_ed25519_b64: BASE64.encode(&row.signature_ed25519),
        }],
    };
    let push_resp = server
        .http()
        .post(format!("{}/v1/ops", server.base_url()))
        .bearer_auth(&device_b.bearer_token)
        .json(&push_req)
        .send()
        .await
        .expect("send revoked push");
    assert_eq!(push_resp.status(), StatusCode::UNAUTHORIZED);

    // Attempt GET /v1/ops from Device B -> 401.
    let pull_resp = server
        .http()
        .get(format!("{}/v1/ops", server.base_url()))
        .query(&[("since", "0"), ("limit", "100")])
        .bearer_auth(&device_b.bearer_token)
        .send()
        .await
        .expect("send revoked pull");
    assert_eq!(pull_resp.status(), StatusCode::UNAUTHORIZED);

    // Device A remains authorized.
    let a_pull = device_a.pull_and_apply(0).await.expect("device A still works");
    assert_eq!(a_pull.ops.len(), 1);
}

#[tokio::test]
async fn server_sqlite_contains_no_plaintext_markers() {
    let server = TestServer::spawn().await;
    let client = TestClient::new(&server);

    let secret_title = "BLIND_DB_SECRET_TITLE_9f3a7c";
    let secret_body = "BLIND_DB_SECRET_BODY_4e8b2d";

    client
        .upsert_note(
            b"note-blind-db",
            secret_title,
            secret_body,
            &["confidential".to_string()],
            1,
        )
        .expect("upsert secret note");
    let acks = client.push_outbox().await.expect("push secret note");
    assert_eq!(acks.len(), 1);

    server.checkpoint_wal();

    let output = Command::new("../../scripts/verify-blind-db.sh")
        .arg(server.db_path())
        .arg(secret_title)
        .arg(secret_body)
        .output()
        .expect("run ../../scripts/verify-blind-db.sh");

    assert!(
        output.status.success(),
        "verify-blind-db.sh failed (status {:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
