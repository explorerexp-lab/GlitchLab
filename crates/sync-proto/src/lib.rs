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
}
