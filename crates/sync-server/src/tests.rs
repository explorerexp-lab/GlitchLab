use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::StatusCode;
use sync_proto::{
    canonical_op_signing_bytes, HealthResponse, PullOpsResponse, PushOpsRequest, PushOpsResponse,
    RevokeDeviceRequest, RevokeDeviceResponse, SignedOpEnvelope,
};
use vault_crypto::{generate_signing_keypair, sign_bytes, DeviceKeypair};

use crate::auth::RateLimiter;
use crate::routes::{
    build_router, build_router_with_config, RouterConfig, MAX_OP_PAYLOAD_BYTES,
    MAX_REVOKE_JSON_BYTES,
};
use crate::storage::{is_safe_blob_filename, sha256_bytes, Storage};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestServer {
    base_url: String,
    storage: Storage,
    client: reqwest::Client,
    blob_dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.blob_dir);
    }
}

async fn spawn_test_server() -> TestServer {
    spawn_test_server_inner(None).await
}

async fn spawn_test_server_with_config(config: RouterConfig) -> TestServer {
    spawn_test_server_inner(Some(config)).await
}

async fn spawn_test_server_inner(config: Option<RouterConfig>) -> TestServer {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let blob_dir = std::env::temp_dir().join(format!(
        "sync_server_test_{}_{}",
        std::process::id(),
        id
    ));
    let storage = Storage::open_in_memory(&blob_dir).expect("open_in_memory");
    let app = match config {
        Some(cfg) => build_router_with_config(storage.clone(), cfg),
        None => build_router(storage.clone()),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    TestServer {
        base_url: format!("http://{addr}"),
        storage,
        client: reqwest::Client::new(),
        blob_dir,
    }
}

struct RegisteredDevice {
    vault_id: Vec<u8>,
    device_id: Vec<u8>,
    token: String,
    keypair: DeviceKeypair,
}

fn register_device(storage: &Storage, vault_id: &[u8], device_id: &[u8], token: &str) -> RegisteredDevice {
    let keypair = generate_signing_keypair();
    let token_hash = sha256_bytes(token.as_bytes());
    storage
        .register_device_for_vault(
            vault_id,
            device_id,
            keypair.verifying_key().as_bytes(),
            &token_hash,
        )
        .expect("register_device_for_vault");

    RegisteredDevice {
        vault_id: vault_id.to_vec(),
        device_id: device_id.to_vec(),
        token: token.to_string(),
        keypair,
    }
}

fn make_signed_op(dev: &RegisteredDevice, op_id: &[u8], key_epoch: u64, payload: &[u8]) -> SignedOpEnvelope {
    let msg = canonical_op_signing_bytes(&dev.vault_id, op_id, &dev.device_id, key_epoch, payload);
    let sig = sign_bytes(&dev.keypair, &msg);
    SignedOpEnvelope {
        op_id_b64: BASE64.encode(op_id),
        key_epoch,
        payload_cipher_b64: BASE64.encode(payload),
        signature_ed25519_b64: BASE64.encode(sig),
    }
}

#[tokio::test]
async fn healthz_returns_ok() {
    let srv = spawn_test_server().await;
    let resp = srv
        .client
        .get(format!("{}/healthz", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: HealthResponse = resp.json().await.unwrap();
    assert_eq!(body.status, "ok");
    assert_eq!(body.version, env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn unauthorized_and_bad_tokens_rejected_on_all_protected_endpoints() {
    let srv = spawn_test_server().await;
    let fake_hash = hex::encode(sha256_bytes(b"hello"));

    for auth_header in [None, Some("Basic dXNlcjpwYXNz"), Some("Bearer "), Some("Bearer unknown-tok")] {
        let mut req_post_ops = srv
            .client
            .post(format!("{}/v1/ops", srv.base_url))
            .json(&PushOpsRequest { ops: vec![] });
        let mut req_get_ops = srv.client.get(format!("{}/v1/ops", srv.base_url));
        let mut req_put_blob = srv
            .client
            .put(format!("{}/v1/blobs/{fake_hash}", srv.base_url))
            .body(b"hello".to_vec());
        let mut req_get_blob = srv
            .client
            .get(format!("{}/v1/blobs/{fake_hash}", srv.base_url));
        let mut req_revoke = srv
            .client
            .post(format!("{}/v1/devices/revoke", srv.base_url))
            .json(&RevokeDeviceRequest {
                device_id_b64: BASE64.encode(b"dev-1"),
            });

        if let Some(val) = auth_header {
            req_post_ops = req_post_ops.header("Authorization", val);
            req_get_ops = req_get_ops.header("Authorization", val);
            req_put_blob = req_put_blob.header("Authorization", val);
            req_get_blob = req_get_blob.header("Authorization", val);
            req_revoke = req_revoke.header("Authorization", val);
        }

        assert_eq!(req_post_ops.send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(req_get_ops.send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(req_put_blob.send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(req_get_blob.send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(req_revoke.send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn push_ops_valid_and_deduplicated_and_batch_limits() {
    let srv = spawn_test_server().await;
    let dev = register_device(&srv.storage, b"vault-1", b"dev-1", "tok-1");

    // Empty batch rejected with 400
    let empty_resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest { ops: vec![] })
        .send()
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::BAD_REQUEST);

    // Oversized batch (> 500) rejected with 400
    let oversized_ops: Vec<_> = (0..501u32)
        .map(|i| make_signed_op(&dev, &i.to_be_bytes(), 1, b"cipher"))
        .collect();
    let oversized_resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest { ops: oversized_ops })
        .send()
        .await
        .unwrap();
    assert_eq!(oversized_resp.status(), StatusCode::BAD_REQUEST);

    // Valid signed op succeeds
    let op1 = make_signed_op(&dev, b"op-1", 1, b"ciphertext-1");
    let resp1 = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest {
            ops: vec![op1.clone()],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let ack1: PushOpsResponse = resp1.json().await.unwrap();
    assert_eq!(ack1.acks.len(), 1);
    assert!(!ack1.acks[0].deduplicated);
    let first_cursor = ack1.acks[0].cursor;

    // Duplicate op_id is deduplicated with the exact same cursor
    let resp2 = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest { ops: vec![op1] })
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let ack2: PushOpsResponse = resp2.json().await.unwrap();
    assert_eq!(ack2.acks.len(), 1);
    assert!(ack2.acks[0].deduplicated);
    assert_eq!(ack2.acks[0].cursor, first_cursor);
}

#[tokio::test]
async fn push_ops_forged_signature_returns_403_and_is_atomic() {
    let srv = spawn_test_server().await;
    let dev = register_device(&srv.storage, b"vault-1", b"dev-1", "tok-1");

    let valid_op = make_signed_op(&dev, b"op-good", 1, b"good-payload");
    let mut forged_op = make_signed_op(&dev, b"op-bad", 1, b"bad-payload");
    // Tamper with a signature byte
    let mut sig_bytes = BASE64.decode(&forged_op.signature_ed25519_b64).unwrap();
    sig_bytes[0] ^= 0xff;
    forged_op.signature_ed25519_b64 = BASE64.encode(&sig_bytes);

    // Batch containing one valid op and one forged op must fail with 403
    let resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest {
            ops: vec![valid_op, forged_op],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Verify atomic batch: `op-good` must NOT have been persisted
    let pull: PullOpsResponse = srv
        .client
        .get(format!("{}/v1/ops?since=0&limit=10", srv.base_url))
        .bearer_auth(&dev.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(pull.ops.is_empty());
}

#[tokio::test]
async fn pull_ops_pagination_works_correctly() {
    let srv = spawn_test_server().await;
    let dev = register_device(&srv.storage, b"vault-pag", b"dev-1", "tok-pag");

    let ops: Vec<_> = (1..=5u32)
        .map(|i| make_signed_op(&dev, format!("op-{i}").as_bytes(), 1, format!("cipher-{i}").as_bytes()))
        .collect();
    let push_resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest { ops })
        .send()
        .await
        .unwrap();
    assert_eq!(push_resp.status(), StatusCode::OK);

    // Negative since rejected with 400
    let neg_resp = srv
        .client
        .get(format!("{}/v1/ops?since=-1&limit=2", srv.base_url))
        .bearer_auth(&dev.token)
        .send()
        .await
        .unwrap();
    assert_eq!(neg_resp.status(), StatusCode::BAD_REQUEST);

    // Page 1: since=0, limit=2 -> 2 ops, has_more=true
    let p1: PullOpsResponse = srv
        .client
        .get(format!("{}/v1/ops?since=0&limit=2", srv.base_url))
        .bearer_auth(&dev.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p1.ops.len(), 2);
    assert!(p1.has_more);
    assert_eq!(p1.next_cursor, p1.ops[1].cursor);

    // Page 2: since=next_cursor, limit=2 -> 2 ops, has_more=true
    let p2: PullOpsResponse = srv
        .client
        .get(format!("{}/v1/ops?since={}&limit=2", srv.base_url, p1.next_cursor))
        .bearer_auth(&dev.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p2.ops.len(), 2);
    assert!(p2.has_more);
    assert!(p2.ops[0].cursor > p1.next_cursor);
    assert_eq!(p2.next_cursor, p2.ops[1].cursor);

    // Page 3: since=next_cursor, limit=2 -> 1 op, has_more=false
    let p3: PullOpsResponse = srv
        .client
        .get(format!("{}/v1/ops?since={}&limit=2", srv.base_url, p2.next_cursor))
        .bearer_auth(&dev.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p3.ops.len(), 1);
    assert!(!p3.has_more);
    assert_eq!(p3.next_cursor, p3.ops[0].cursor);

    // Page 4: since=next_cursor -> empty, has_more=false, next_cursor unchanged
    let p4: PullOpsResponse = srv
        .client
        .get(format!("{}/v1/ops?since={}&limit=2", srv.base_url, p3.next_cursor))
        .bearer_auth(&dev.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(p4.ops.is_empty());
    assert!(!p4.has_more);
    assert_eq!(p4.next_cursor, p3.next_cursor);
}

#[tokio::test]
async fn blobs_put_get_digest_verification_and_vault_isolation() {
    let srv = spawn_test_server().await;
    let dev_a = register_device(&srv.storage, b"vault-a", b"dev-a", "tok-a");
    let dev_b = register_device(&srv.storage, b"vault-b", b"dev-b", "tok-b");

    let payload = b"encrypted-attachment-bytes-12345".to_vec();
    let digest_hex = hex::encode(sha256_bytes(&payload));
    let wrong_digest_hex = hex::encode(sha256_bytes(b"different-bytes"));

    // Mismatched digest rejected with 400
    let mismatch_resp = srv
        .client
        .put(format!("{}/v1/blobs/{wrong_digest_hex}", srv.base_url))
        .bearer_auth(&dev_a.token)
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::BAD_REQUEST);

    // Invalid / non-hex / short digest rejected with 400
    let bad_hex_resp = srv
        .client
        .put(format!("{}/v1/blobs/not-a-valid-sha256", srv.base_url))
        .bearer_auth(&dev_a.token)
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hex_resp.status(), StatusCode::BAD_REQUEST);

    // Matching digest succeeds with 201 Created
    let put_resp = srv
        .client
        .put(format!("{}/v1/blobs/{digest_hex}", srv.base_url))
        .bearer_auth(&dev_a.token)
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::CREATED);

    // Same vault can GET the blob
    let get_resp = srv
        .client
        .get(format!("{}/v1/blobs/{digest_hex}", srv.base_url))
        .bearer_auth(&dev_a.token)
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(get_resp.bytes().await.unwrap().as_ref(), payload.as_slice());

    // Different vault cannot GET vault-a's blob
    let cross_vault_get = srv
        .client
        .get(format!("{}/v1/blobs/{digest_hex}", srv.base_url))
        .bearer_auth(&dev_b.token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_vault_get.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn revoke_device_immediately_blocks_future_auth() {
    let srv = spawn_test_server().await;
    let admin = register_device(&srv.storage, b"vault-1", b"dev-admin", "tok-admin");
    let target = register_device(&srv.storage, b"vault-1", b"dev-target", "tok-target");
    let other_vault_dev = register_device(&srv.storage, b"vault-2", b"dev-other", "tok-other");

    // Target device works before revocation
    let before = srv
        .client
        .get(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&target.token)
        .send()
        .await
        .unwrap();
    assert_eq!(before.status(), StatusCode::OK);

    // Cross-vault revocation fails with 404
    let cross_revoke = srv
        .client
        .post(format!("{}/v1/devices/revoke", srv.base_url))
        .bearer_auth(&admin.token)
        .json(&RevokeDeviceRequest {
            device_id_b64: BASE64.encode(&other_vault_dev.device_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross_revoke.status(), StatusCode::NOT_FOUND);

    // Admin revokes target device in same vault
    let revoke_resp = srv
        .client
        .post(format!("{}/v1/devices/revoke", srv.base_url))
        .bearer_auth(&admin.token)
        .json(&RevokeDeviceRequest {
            device_id_b64: BASE64.encode(&target.device_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let body: RevokeDeviceResponse = revoke_resp.json().await.unwrap();
    assert_eq!(body.device_id_b64, BASE64.encode(&target.device_id));
    assert!(body.revoked_at_ms > 0);

    // Revoked token is immediately rejected on all protected endpoints
    let fake_hash = hex::encode(sha256_bytes(b"x"));
    assert_eq!(
        srv.client
            .get(format!("{}/v1/ops", srv.base_url))
            .bearer_auth(&target.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        srv.client
            .post(format!("{}/v1/ops", srv.base_url))
            .bearer_auth(&target.token)
            .json(&PushOpsRequest { ops: vec![] })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        srv.client
            .put(format!("{}/v1/blobs/{fake_hash}", srv.base_url))
            .bearer_auth(&target.token)
            .body(b"x".to_vec())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        srv.client
            .post(format!("{}/v1/devices/revoke", srv.base_url))
            .bearer_auth(&target.token)
            .json(&RevokeDeviceRequest {
                device_id_b64: BASE64.encode(&admin.device_id),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn safe_blob_filename_rejects_traversal_and_invalid_names() {
    let valid = format!("{}.bin", "a".repeat(64));
    assert!(is_safe_blob_filename(&valid));

    assert!(!is_safe_blob_filename(""));
    assert!(!is_safe_blob_filename("../secret.bin"));
    assert!(!is_safe_blob_filename("sub/file.bin"));
    assert!(!is_safe_blob_filename("sub\\file.bin"));
    assert!(!is_safe_blob_filename("abc.bin"));
    assert!(!is_safe_blob_filename(&format!("{}.txt", "a".repeat(64))));
    assert!(!is_safe_blob_filename(&format!("{}z.bin", "a".repeat(63))));
    assert!(!is_safe_blob_filename(&format!("{}.bin\0", "a".repeat(64))));
}

#[tokio::test]
async fn push_ops_op_id_collision_with_mismatched_payload_or_device_returns_409() {
    let srv = spawn_test_server().await;
    let dev1 = register_device(&srv.storage, b"vault-conflict", b"dev-1", "tok-1");
    let dev2 = register_device(&srv.storage, b"vault-conflict", b"dev-2", "tok-2");

    let op1 = make_signed_op(&dev1, b"op-collide", 1, b"payload-original");
    let resp1 = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev1.token)
        .json(&PushOpsRequest { ops: vec![op1] })
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    // Same device, same op_id, different payload -> 409 Conflict
    let mismatch_payload = make_signed_op(&dev1, b"op-collide", 1, b"payload-mutated");
    let resp2 = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev1.token)
        .json(&PushOpsRequest {
            ops: vec![mismatch_payload],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::CONFLICT);

    // Same device, same op_id, different key_epoch -> 409 Conflict
    let mismatch_epoch = make_signed_op(&dev1, b"op-collide", 2, b"payload-original");
    let resp3 = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev1.token)
        .json(&PushOpsRequest {
            ops: vec![mismatch_epoch],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::CONFLICT);

    // Different device in same vault, same op_id and identical payload -> 409 Conflict
    let mismatch_device = make_signed_op(&dev2, b"op-collide", 1, b"payload-original");
    let resp4 = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev2.token)
        .json(&PushOpsRequest {
            ops: vec![mismatch_device],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp4.status(), StatusCode::CONFLICT);

    // Original op remains intact
    let pull: PullOpsResponse = srv
        .client
        .get(format!("{}/v1/ops?since=0&limit=10", srv.base_url))
        .bearer_auth(&dev1.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pull.ops.len(), 1);
    assert_eq!(
        BASE64.decode(&pull.ops[0].payload_cipher_b64).unwrap(),
        b"payload-original"
    );
}

#[tokio::test]
async fn non_admin_device_rejected_with_403_and_admin_revoke_is_idempotent() {
    let srv = spawn_test_server().await;
    // First device in vault defaults to admin; subsequent devices default to non-admin.
    let admin = register_device(&srv.storage, b"vault-adm", b"dev-admin", "tok-admin");
    let member = register_device(&srv.storage, b"vault-adm", b"dev-member", "tok-member");
    let target = register_device(&srv.storage, b"vault-adm", b"dev-target", "tok-target");

    // Non-admin cannot revoke another device -> 403 Forbidden
    let forbidden_resp = srv
        .client
        .post(format!("{}/v1/devices/revoke", srv.base_url))
        .bearer_auth(&member.token)
        .json(&RevokeDeviceRequest {
            device_id_b64: BASE64.encode(&target.device_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

    // Target device remains authorized
    let target_ok = srv
        .client
        .get(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&target.token)
        .send()
        .await
        .unwrap();
    assert_eq!(target_ok.status(), StatusCode::OK);

    // Admin revokes target -> 200 OK
    let first_revoke = srv
        .client
        .post(format!("{}/v1/devices/revoke", srv.base_url))
        .bearer_auth(&admin.token)
        .json(&RevokeDeviceRequest {
            device_id_b64: BASE64.encode(&target.device_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(first_revoke.status(), StatusCode::OK);
    let first_body: RevokeDeviceResponse = first_revoke.json().await.unwrap();

    // Admin revoking already-revoked target is idempotent -> 200 OK with same timestamp
    let second_revoke = srv
        .client
        .post(format!("{}/v1/devices/revoke", srv.base_url))
        .bearer_auth(&admin.token)
        .json(&RevokeDeviceRequest {
            device_id_b64: BASE64.encode(&target.device_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(second_revoke.status(), StatusCode::OK);
    let second_body: RevokeDeviceResponse = second_revoke.json().await.unwrap();
    assert_eq!(second_body.revoked_at_ms, first_body.revoked_at_ms);
}

#[tokio::test]
async fn push_ops_rejects_key_epoch_downgrade_and_above_i64_max() {
    let srv = spawn_test_server().await;
    let dev = register_device(&srv.storage, b"vault-epoch", b"dev-1", "tok-epoch");

    srv.storage
        .set_min_key_epoch(b"vault-epoch", 5)
        .await
        .expect("set_min_key_epoch");

    // Epoch below min_key_epoch (4 < 5) rejected with 409 Conflict
    let stale_op = make_signed_op(&dev, b"op-stale", 4, b"cipher");
    let stale_resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest {
            ops: vec![stale_op],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);

    // key_epoch > i64::MAX rejected with 400 Bad Request
    let overflow_op = make_signed_op(&dev, b"op-overflow", (i64::MAX as u64) + 1, b"cipher");
    let overflow_resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest {
            ops: vec![overflow_op],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(overflow_resp.status(), StatusCode::BAD_REQUEST);

    // Epoch == min_key_epoch succeeds
    let valid_op = make_signed_op(&dev, b"op-valid", 5, b"cipher");
    let valid_resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest {
            ops: vec![valid_op],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(valid_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn push_ops_rejects_oversized_payload_cipher() {
    let srv = spawn_test_server().await;
    let dev = register_device(&srv.storage, b"vault-size", b"dev-1", "tok-size");

    let oversized_payload = vec![0xab; MAX_OP_PAYLOAD_BYTES + 1];
    let oversized_op = make_signed_op(&dev, b"op-too-big", 1, &oversized_payload);
    let resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest {
            ops: vec![oversized_op],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let max_ok_payload = vec![0xcd; MAX_OP_PAYLOAD_BYTES];
    let ok_op = make_signed_op(&dev, b"op-max-ok", 1, &max_ok_payload);
    let ok_resp = srv
        .client
        .post(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev.token)
        .json(&PushOpsRequest { ops: vec![ok_op] })
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn rate_limiter_returns_429_and_bounds_tracked_keys() {
    // Unit-check bounded map size eviction
    let unit_rl = RateLimiter::new(2, Duration::from_secs(60), 2);
    assert!(unit_rl.check([1; 32]).is_ok());
    assert!(unit_rl.check([2; 32]).is_ok());
    assert!(unit_rl.check([3; 32]).is_ok());
    assert!(unit_rl.tracked_keys_len() <= 2);

    // HTTP end-to-end check with low threshold so normal tests never flake
    let cfg = RouterConfig {
        rate_limiter: RateLimiter::new(2, Duration::from_secs(60), 100),
        ..RouterConfig::default()
    };
    let srv = spawn_test_server_with_config(cfg).await;
    let dev1 = register_device(&srv.storage, b"vault-rl", b"dev-1", "tok-rl-1");
    let dev2 = register_device(&srv.storage, b"vault-rl", b"dev-2", "tok-rl-2");

    // First 2 requests from dev1 succeed
    for _ in 0..2 {
        let r = srv
            .client
            .get(format!("{}/v1/ops", srv.base_url))
            .bearer_auth(&dev1.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // 3rd request from dev1 exceeds threshold -> 429 Too Many Requests with Retry-After
    let limited = srv
        .client
        .get(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev1.token)
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(reqwest::header::RETRY_AFTER));

    // Separate token (dev2) still succeeds
    let dev2_ok = srv
        .client
        .get(format!("{}/v1/ops", srv.base_url))
        .bearer_auth(&dev2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dev2_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn strict_bearer_auth_and_pre_auth_body_limits_and_blob_quota() {
    let srv = spawn_test_server().await;
    let dev = register_device(&srv.storage, b"vault-strict", b"dev-1", "tok-strict");

    // Duplicate Authorization header rejected with 401
    let dup_auth = srv
        .client
        .get(format!("{}/v1/ops", srv.base_url))
        .header("Authorization", format!("Bearer {}", dev.token))
        .header("Authorization", format!("Bearer {}", dev.token))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_auth.status(), StatusCode::UNAUTHORIZED);

    // Direct HeaderMap check for leading/trailing OWS (which HTTP/1.1 wire parsers may trim)
    for bad_raw in [
        format!("Bearer  {}", dev.token),
        format!("Bearer {} ", dev.token),
        format!(" Bearer {}", dev.token),
        format!("Bearer\t{}", dev.token),
        format!("Bearer {} extra", dev.token),
    ] {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&bad_raw).unwrap(),
        );
        assert_eq!(
            crate::auth::parse_bearer_token(&headers),
            Err(axum::http::StatusCode::UNAUTHORIZED)
        );
    }

    // Extra internal whitespace in Authorization header rejected with 401 over HTTP
    for bad_header in [
        format!("Bearer  {}", dev.token),
        format!("Bearer\t{}", dev.token),
        format!("Bearer {} extra", dev.token),
    ] {
        let resp = srv
            .client
            .get(format!("{}/v1/ops", srv.base_url))
            .header("Authorization", bad_header)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Pre-auth rejection runs BEFORE body limit / body buffering:
    // Unauthenticated oversized JSON to /v1/devices/revoke gets 401, not 413.
    let oversized_revoke_body = vec![b'a'; MAX_REVOKE_JSON_BYTES + 1024];
    let unauth_oversized = srv
        .client
        .post(format!("{}/v1/devices/revoke", srv.base_url))
        .header("Content-Type", "application/json")
        .body(oversized_revoke_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_oversized.status(), StatusCode::UNAUTHORIZED);

    // Authenticated oversized JSON to /v1/devices/revoke gets 413 Payload Too Large.
    let auth_oversized = srv
        .client
        .post(format!("{}/v1/devices/revoke", srv.base_url))
        .bearer_auth(&dev.token)
        .header("Content-Type", "application/json")
        .body(oversized_revoke_body)
        .send()
        .await
        .unwrap();
    assert_eq!(auth_oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Blob route DefaultBodyLimit overrides default 64 KiB cap (128 KiB succeeds).
    let large_blob = vec![0x42u8; 128 * 1024];
    let large_hash = hex::encode(sha256_bytes(&large_blob));
    let blob_ok = srv
        .client
        .put(format!("{}/v1/blobs/{large_hash}", srv.base_url))
        .bearer_auth(&dev.token)
        .body(large_blob)
        .send()
        .await
        .unwrap();
    assert_eq!(blob_ok.status(), StatusCode::CREATED);

    // QuotaExceeded maps to 413 Payload Too Large and writes no file on disk.
    srv.storage.set_blob_quotas(128 * 1024 + 10, 1024 * 1024);
    let over_quota_blob = vec![0x99u8; 32];
    let over_quota_hash = hex::encode(sha256_bytes(&over_quota_blob));
    let over_quota_resp = srv
        .client
        .put(format!("{}/v1/blobs/{over_quota_hash}", srv.base_url))
        .bearer_auth(&dev.token)
        .body(over_quota_blob)
        .send()
        .await
        .unwrap();
    assert_eq!(over_quota_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!srv.blob_dir.join(format!("{over_quota_hash}.bin")).exists());
}

