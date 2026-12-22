use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use subtle::ConstantTimeEq;
use sync_proto::{
    canonical_op_signing_bytes, HealthResponse, PullOpsQuery, PullOpsResponse, PushOpAck,
    PushOpsRequest, PushOpsResponse, RevokeDeviceRequest, RevokeDeviceResponse, SyncOpRecord,
};
use tokio::io::AsyncWriteExt;
use vault_crypto::verify_signature;

use crate::auth::extract_bearer_device;
use crate::storage::{
    is_safe_blob_filename, sha256_bytes, PendingOp, Storage, MAX_PULL_LIMIT,
};

const MAX_OPS_PER_BATCH: usize = 500;
const MAX_OP_ID_LEN: usize = 128;

pub fn build_router(storage: Storage) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ops", post(push_ops).get(pull_ops))
        .route("/v1/blobs/{sha256}", put(put_blob).get(get_blob))
        .route("/v1/devices/revoke", post(revoke_device))
        .with_state(storage)
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

struct VerifiedOp {
    op_id_b64: String,
    op_id: Vec<u8>,
    key_epoch: u64,
    payload_cipher: Vec<u8>,
    signature_ed25519: Vec<u8>,
}

async fn push_ops(
    State(storage): State<Storage>,
    headers: HeaderMap,
    Json(req): Json<PushOpsRequest>,
) -> Result<Json<PushOpsResponse>, StatusCode> {
    let device = extract_bearer_device(&headers, &storage)?;
    if req.ops.is_empty() || req.ops.len() > MAX_OPS_PER_BATCH {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut verified = Vec::with_capacity(req.ops.len());
    for env in req.ops {
        let op_id = BASE64
            .decode(&env.op_id_b64)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if op_id.is_empty() || op_id.len() > MAX_OP_ID_LEN {
            return Err(StatusCode::BAD_REQUEST);
        }
        let payload_cipher = BASE64
            .decode(&env.payload_cipher_b64)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let sig = BASE64
            .decode(&env.signature_ed25519_b64)
            .map_err(|_| StatusCode::BAD_REQUEST)?;

        let msg = canonical_op_signing_bytes(
            &device.vault_id,
            &op_id,
            &device.device_id,
            env.key_epoch,
            &payload_cipher,
        );
        verify_signature(&device.signing_pubkey, &msg, &sig)
            .map_err(|_| StatusCode::FORBIDDEN)?;

        verified.push(VerifiedOp {
            op_id_b64: env.op_id_b64,
            op_id,
            key_epoch: env.key_epoch,
            payload_cipher,
            signature_ed25519: sig,
        });
    }

    let pending: Vec<PendingOp<'_>> = verified
        .iter()
        .map(|v| PendingOp {
            op_id: &v.op_id,
            key_epoch: v.key_epoch,
            payload_cipher: &v.payload_cipher,
            signature_ed25519: &v.signature_ed25519,
        })
        .collect();

    let results = storage
        .append_ops_batch(&device.vault_id, &device.device_id, &pending)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let acks = verified
        .into_iter()
        .zip(results)
        .map(|(v, (cursor, deduplicated))| PushOpAck {
            op_id_b64: v.op_id_b64,
            cursor,
            deduplicated,
        })
        .collect();

    Ok(Json(PushOpsResponse { acks }))
}

async fn pull_ops(
    State(storage): State<Storage>,
    headers: HeaderMap,
    Query(query): Query<PullOpsQuery>,
) -> Result<Json<PullOpsResponse>, StatusCode> {
    let device = extract_bearer_device(&headers, &storage)?;
    if query.since < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let limit = query.limit.clamp(1, MAX_PULL_LIMIT);
    let rows = storage
        .pull_ops(&device.vault_id, query.since, limit + 1)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let has_more = rows.len() > limit as usize;
    let take_len = rows.len().min(limit as usize);
    let mut next_cursor = query.since;
    let ops = rows
        .into_iter()
        .take(take_len)
        .map(|r| {
            next_cursor = r.cursor;
            SyncOpRecord {
                cursor: r.cursor,
                op_id_b64: BASE64.encode(r.op_id),
                device_id_b64: BASE64.encode(r.device_id),
                key_epoch: r.key_epoch,
                payload_cipher_b64: BASE64.encode(r.payload_cipher),
                signature_ed25519_b64: BASE64.encode(r.signature_ed25519),
                received_at_ms: r.received_at_ms,
            }
        })
        .collect();

    Ok(Json(PullOpsResponse {
        ops,
        next_cursor,
        has_more,
    }))
}

fn decode_sha256_hex(sha256_hex: &str) -> Result<[u8; 32], StatusCode> {
    if sha256_hex.len() != 64 || !sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let bytes = hex::decode(sha256_hex).map_err(|_| StatusCode::BAD_REQUEST)?;
    bytes.try_into().map_err(|_| StatusCode::BAD_REQUEST)
}

async fn put_blob(
    State(storage): State<Storage>,
    headers: HeaderMap,
    Path(sha256_hex): Path<String>,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    let device = extract_bearer_device(&headers, &storage)?;
    let expected = decode_sha256_hex(&sha256_hex)?;
    let actual = sha256_bytes(&body);
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let filename = format!("{}.bin", hex::encode(actual));
    if !is_safe_blob_filename(&filename) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let path = storage.blob_dir().join(&filename);
    match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
    {
        Ok(mut file) => {
            file.write_all(&body)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            file.flush()
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR),
    }

    storage
        .record_blob(&device.vault_id, &actual, body.len(), &filename)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(StatusCode::CREATED)
}

async fn get_blob(
    State(storage): State<Storage>,
    headers: HeaderMap,
    Path(sha256_hex): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    let device = extract_bearer_device(&headers, &storage)?;
    let hash = decode_sha256_hex(&sha256_hex)?;

    let filename = storage
        .lookup_blob_path(&device.vault_id, &hash)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if !is_safe_blob_filename(&filename) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }

    let path = storage.blob_dir().join(&filename);
    let data = tokio::fs::read(path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;

    Ok((StatusCode::OK, data))
}

async fn revoke_device(
    State(storage): State<Storage>,
    headers: HeaderMap,
    Json(req): Json<RevokeDeviceRequest>,
) -> Result<Json<RevokeDeviceResponse>, StatusCode> {
    let caller = extract_bearer_device(&headers, &storage)?;
    let target_device_id = BASE64
        .decode(&req.device_id_b64)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if target_device_id.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let revoked_at_ms = storage
        .revoke_device(&caller.vault_id, &target_device_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    Ok(Json(RevokeDeviceResponse {
        device_id_b64: req.device_id_b64,
        revoked_at_ms,
    }))
}
