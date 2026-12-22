use serde::{Deserialize, Serialize};

pub type Cursor = i64;

/// A single signed, encrypted operation envelope transmitted between client and server.
/// Binary fields are base64-encoded in JSON payloads for simple HTTP transport.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedOpEnvelope {
    pub op_id_b64: String,
    pub key_epoch: u64,
    pub payload_cipher_b64: String,
    pub signature_ed25519_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushOpsRequest {
    pub ops: Vec<SignedOpEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushOpAck {
    pub op_id_b64: String,
    pub cursor: Cursor,
    pub deduplicated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushOpsResponse {
    pub acks: Vec<PushOpAck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOpRecord {
    pub cursor: Cursor,
    pub op_id_b64: String,
    pub device_id_b64: String,
    pub key_epoch: u64,
    pub payload_cipher_b64: String,
    pub signature_ed25519_b64: String,
    pub received_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullOpsQuery {
    #[serde(default)]
    pub since: Cursor,
    #[serde(default = "default_pull_limit")]
    pub limit: u32,
}

fn default_pull_limit() -> u32 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullOpsResponse {
    pub ops: Vec<SyncOpRecord>,
    pub next_cursor: Cursor,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeDeviceRequest {
    pub device_id_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeDeviceResponse {
    pub device_id_b64: String,
    pub revoked_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
}

/// Minimum valid key epoch (1-indexed; epoch 0 is reserved/uninitialized).
pub const MIN_KEY_EPOCH: u64 = 1;

/// Maximum key epoch representable as a signed 64-bit integer in SQLite (`i64::MAX`).
pub const MAX_KEY_EPOCH: u64 = i64::MAX as u64;

/// Returns `true` if `epoch` is within the valid epoch range `[MIN_KEY_EPOCH, MAX_KEY_EPOCH]`.
pub fn is_valid_key_epoch(epoch: u64) -> bool {
    (MIN_KEY_EPOCH..=MAX_KEY_EPOCH).contains(&epoch)
}

/// Builds the canonical domain-separated byte sequence signed by a device's Ed25519 key.
pub fn canonical_op_signing_bytes(
    vault_id: &[u8],
    op_id: &[u8],
    device_id: &[u8],
    key_epoch: u64,
    payload_cipher: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        16 + 4 + vault_id.len() + 4 + op_id.len() + 4 + device_id.len() + 8 + 4 + payload_cipher.len(),
    );
    out.extend_from_slice(b"vaultnotes-op-v1");
    out.extend_from_slice(&(vault_id.len() as u32).to_be_bytes());
    out.extend_from_slice(vault_id);
    out.extend_from_slice(&(op_id.len() as u32).to_be_bytes());
    out.extend_from_slice(op_id);
    out.extend_from_slice(&(device_id.len() as u32).to_be_bytes());
    out.extend_from_slice(device_id);
    out.extend_from_slice(&key_epoch.to_be_bytes());
    out.extend_from_slice(&(payload_cipher.len() as u32).to_be_bytes());
    out.extend_from_slice(payload_cipher);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_bytes_are_domain_separated() {
        let a = canonical_op_signing_bytes(b"v1", b"op1", b"d1", 1, b"cipher");
        let b = canonical_op_signing_bytes(b"v1", b"op1", b"d1", 2, b"cipher");
        assert_ne!(a, b);
        assert!(a.starts_with(b"vaultnotes-op-v1"));
    }

    #[test]
    fn canonical_op_signing_bytes_changes_with_key_epoch() {
        let e1 = canonical_op_signing_bytes(b"vault-a", b"op-1", b"dev-1", 1, b"payload");
        let e2 = canonical_op_signing_bytes(b"vault-a", b"op-1", b"dev-1", 2, b"payload");
        let emax =
            canonical_op_signing_bytes(b"vault-a", b"op-1", b"dev-1", MAX_KEY_EPOCH, b"payload");
        assert_ne!(e1, e2);
        assert_ne!(e1, emax);
        assert_ne!(e2, emax);
    }

    #[test]
    fn key_epoch_validation_bounds() {
        assert!(!is_valid_key_epoch(0));
        assert!(is_valid_key_epoch(MIN_KEY_EPOCH));
        assert!(is_valid_key_epoch(1));
        assert!(is_valid_key_epoch(42));
        assert!(is_valid_key_epoch(MAX_KEY_EPOCH));
        assert!(!is_valid_key_epoch(MAX_KEY_EPOCH + 1));
        assert!(!is_valid_key_epoch(u64::MAX));
    }
}
