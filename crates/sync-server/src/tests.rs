use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::StatusCode;
use sync_proto::{
    canonical_op_signing_bytes, HealthResponse, PullOpsResponse, PushOpsRequest, PushOpsResponse,
    RevokeDeviceRequest, RevokeDeviceResponse, SignedOpEnvelope,
};
use vault_crypto::{generate_signing_keypair, sign_bytes, DeviceKeypair};

use crate::routes::build_router;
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
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let blob_dir = std::env::temp_dir().join(format!(
        "sync_server_test_{}_{}",
        std::process::id(),
        id
    ));
    let storage = Storage::open_in_memory(&blob_dir).expect("open_in_memory");
    let app = build_router(storage.clone());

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
