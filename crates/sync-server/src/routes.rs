use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, FromRef, Path, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use subtle::ConstantTimeEq;
use sync_proto::{
    canonical_op_signing_bytes, HealthResponse, PullOpsQuery, PullOpsResponse, PushOpAck,
    PushOpsRequest, PushOpsResponse, RevokeDeviceRequest, RevokeDeviceResponse, SyncOpRecord,
};
use tokio::sync::Semaphore;
use vault_crypto::verify_signature;

use crate::auth::{AuthedDevice, RateLimiter};
use crate::storage::{
    is_safe_blob_filename, sha256_bytes, PendingOp, Storage, StorageError, MAX_PULL_LIMIT,
};

pub const MAX_OPS_PER_BATCH: usize = 500;
pub const MAX_OP_ID_LEN: usize = 128;
pub const MAX_OP_PAYLOAD_BYTES: usize = 512 * 1024;
pub const MAX_OPS_JSON_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REVOKE_JSON_BYTES: usize = 16 * 1024;
pub const MAX_DEFAULT_BODY_BYTES: usize = 64 * 1024;

pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_BLOB_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 256;
pub const DEFAULT_MAX_CONCURRENT_BLOB_UPLOADS: usize = 64;

#[derive(Clone, Debug)]
pub struct RouterConfig {
    pub rate_limiter: RateLimiter,
    pub request_timeout: Duration,
    pub blob_upload_timeout: Duration,
    pub max_concurrent_requests: usize,
    pub max_concurrent_blob_uploads: usize,
    pub max_op_payload_bytes: usize,
    pub max_ops_json_bytes: usize,
    pub max_blob_bytes: usize,
    pub max_revoke_json_bytes: usize,
    pub max_default_body_bytes: usize,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            rate_limiter: RateLimiter::default(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            blob_upload_timeout: DEFAULT_BLOB_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_concurrent_blob_uploads: DEFAULT_MAX_CONCURRENT_BLOB_UPLOADS,
            max_op_payload_bytes: MAX_OP_PAYLOAD_BYTES,
            max_ops_json_bytes: MAX_OPS_JSON_BYTES,
            max_blob_bytes: MAX_BLOB_BYTES,
            max_revoke_json_bytes: MAX_REVOKE_JSON_BYTES,
            max_default_body_bytes: MAX_DEFAULT_BODY_BYTES,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub storage: Storage,
    pub rate_limiter: RateLimiter,
    pub max_op_payload_bytes: usize,
    pub max_blob_bytes: usize,
}

impl FromRef<AppState> for Storage {
    fn from_ref(state: &AppState) -> Self {
        state.storage.clone()
    }
}

impl FromRef<AppState> for RateLimiter {
    fn from_ref(state: &AppState) -> Self {
        state.rate_limiter.clone()
    }
}

#[derive(Clone)]
struct RequestLimits {
    concurrency: Arc<Semaphore>,
    timeout: Duration,
}

async fn apply_request_limits(
    State(limits): State<RequestLimits>,
    req: Request,
    next: Next,
) -> Response {
    let permit = match limits.concurrency.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
            )
                .into_response();
        }
    };

    let response = match tokio::time::timeout(limits.timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    drop(permit);
    response
}

pub fn build_router(storage: Storage) -> Router {
    build_router_with_config(storage, RouterConfig::default())
}

pub fn build_router_with_config(storage: Storage, config: RouterConfig) -> Router {
    let state = AppState {
        storage,
        rate_limiter: config.rate_limiter,
        max_op_payload_bytes: config.max_op_payload_bytes,
        max_blob_bytes: config.max_blob_bytes,
    };

    let global_limits = RequestLimits {
        concurrency: Arc::new(Semaphore::new(config.max_concurrent_requests.max(1))),
        timeout: config.request_timeout,
    };
    let blob_limits = RequestLimits {
        concurrency: Arc::new(Semaphore::new(config.max_concurrent_blob_uploads.max(1))),
        timeout: config.blob_upload_timeout,
    };

    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/v1/ops",
            post(push_ops)
                .layer(DefaultBodyLimit::max(config.max_ops_json_bytes))
                .get(pull_ops),
        )
        .route(
            "/v1/blobs/{sha256}",
            put(put_blob)
                .layer(DefaultBodyLimit::max(config.max_blob_bytes))
                .layer(middleware::from_fn_with_state(
                    blob_limits,
                    apply_request_limits,
                ))
                .get(get_blob),
        )
        .route(
            "/v1/devices/revoke",
            post(revoke_device).layer(DefaultBodyLimit::max(config.max_revoke_json_bytes)),
        )
        .layer(DefaultBodyLimit::max(config.max_default_body_bytes))
        .layer(middleware::from_fn_with_state(
            global_limits,
            apply_request_limits,
        ))
        .with_state(state)
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

fn map_storage_error(err: StorageError) -> StatusCode {
    match err {
        StorageError::Conflict | StorageError::DeviceConflict => StatusCode::CONFLICT,
        StorageError::EpochTooOld { .. } => StatusCode::CONFLICT,
        StorageError::InvalidKeyEpoch(_) | StorageError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        StorageError::Revoked => StatusCode::UNAUTHORIZED,
        StorageError::Forbidden => StatusCode::FORBIDDEN,
        StorageError::NotFound => StatusCode::NOT_FOUND,
        StorageError::QuotaExceeded => StatusCode::PAYLOAD_TOO_LARGE,
        StorageError::LockPoisoned
        | StorageError::TaskJoin(_)
        | StorageError::Sqlite(_)
        | StorageError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

struct VerifiedOp {
    op_id_b64: String,
    op_id: Vec<u8>,
    key_epoch: u64,
    payload_cipher: Vec<u8>,
    signature_ed25519: Vec<u8>,
}

async fn push_ops(
    AuthedDevice(device): AuthedDevice,
    State(state): State<AppState>,
    Json(req): Json<PushOpsRequest>,
) -> Result<Json<PushOpsResponse>, StatusCode> {
    if req.ops.is_empty() || req.ops.len() > MAX_OPS_PER_BATCH {
        return Err(StatusCode::BAD_REQUEST);
    }

    let max_payload_b64_len = state.max_op_payload_bytes.div_ceil(3) * 4;
    let mut verified = Vec::with_capacity(req.ops.len());
    for env in req.ops {
        if i64::try_from(env.key_epoch).is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
        if env.payload_cipher_b64.len() > max_payload_b64_len {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }

        let op_id = BASE64
            .decode(&env.op_id_b64)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if op_id.is_empty() || op_id.len() > MAX_OP_ID_LEN {
            return Err(StatusCode::BAD_REQUEST);
        }
        let payload_cipher = BASE64
            .decode(&env.payload_cipher_b64)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if payload_cipher.len() > state.max_op_payload_bytes {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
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

    let results = state
        .storage
        .append_ops_batch(&device.vault_id, &device.device_id, &pending)
        .await
        .map_err(map_storage_error)?;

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
    AuthedDevice(device): AuthedDevice,
    State(state): State<AppState>,
    Query(query): Query<PullOpsQuery>,
) -> Result<Json<PullOpsResponse>, StatusCode> {
    if query.since < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let limit = query.limit.clamp(1, MAX_PULL_LIMIT);
    let rows = state
        .storage
        .pull_ops(&device.vault_id, query.since, limit + 1)
        .await
        .map_err(map_storage_error)?;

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
    AuthedDevice(device): AuthedDevice,
    State(state): State<AppState>,
    Path(sha256_hex): Path<String>,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    if body.len() > state.max_blob_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let expected = decode_sha256_hex(&sha256_hex)?;
    let actual = sha256_bytes(&body);
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let filename = format!("{}.bin", hex::encode(actual));
    if !is_safe_blob_filename(&filename) {
        return Err(StatusCode::BAD_REQUEST);
    }

    state
        .storage
        .record_blob(
            &device.vault_id,
            &device.device_id,
            &actual,
            body.len(),
            &filename,
        )
        .await
        .map_err(map_storage_error)?;

    state
        .storage
        .write_blob_atomic(state.storage.blob_dir(), &filename, &body)
        .await
        .map_err(map_storage_error)?;

    Ok(StatusCode::CREATED)
}

async fn get_blob(
    AuthedDevice(device): AuthedDevice,
    State(state): State<AppState>,
    Path(sha256_hex): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    let hash = decode_sha256_hex(&sha256_hex)?;

    let filename = state
        .storage
        .lookup_blob_path(&device.vault_id, &hash)
        .await
        .map_err(map_storage_error)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if !is_safe_blob_filename(&filename) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }

    let path = state.storage.blob_dir().join(&filename);
    let data = tokio::fs::read(path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;

    Ok((StatusCode::OK, data))
}

async fn revoke_device(
    AuthedDevice(caller): AuthedDevice,
    State(state): State<AppState>,
    Json(req): Json<RevokeDeviceRequest>,
) -> Result<Json<RevokeDeviceResponse>, StatusCode> {
    if !caller.is_admin {
        return Err(StatusCode::FORBIDDEN);
    }

    let target_device_id = BASE64
        .decode(&req.device_id_b64)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if target_device_id.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let revoked_at_ms = state
        .storage
        .revoke_device(&caller.vault_id, &caller.device_id, &target_device_id)
        .await
        .map_err(map_storage_error)?;

    Ok(Json(RevokeDeviceResponse {
        device_id_b64: req.device_id_b64,
        revoked_at_ms,
    }))
}
