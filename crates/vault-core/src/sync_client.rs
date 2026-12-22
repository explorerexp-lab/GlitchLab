use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::Client;
use sync_proto::{PullOpsResponse, PushOpsRequest, PushOpsResponse, SignedOpEnvelope};

use crate::db::OutboxRow;
use crate::CoreError;

#[derive(Clone)]
pub struct SyncClient {
    base_url: String,
    bearer_token: String,
    http: Client,
}

impl SyncClient {
    pub fn new(base_url: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token: bearer_token.into(),
            http: Client::new(),
        }
    }

    pub async fn push_ops(&self, rows: &[OutboxRow]) -> Result<PushOpsResponse, CoreError> {
        let ops = rows
            .iter()
            .map(|r| SignedOpEnvelope {
                op_id_b64: BASE64.encode(&r.op_id),
                key_epoch: r.key_epoch,
                payload_cipher_b64: BASE64.encode(&r.payload_cipher),
                signature_ed25519_b64: BASE64.encode(&r.signature_ed25519),
            })
            .collect();

        let resp = self
            .http
            .post(format!("{}/v1/ops", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(&PushOpsRequest { ops })
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(CoreError::Sync(format!("push_ops HTTP {}", resp.status())));
        }
        Ok(resp.json().await?)
    }

    pub async fn pull_ops(&self, since: i64, limit: u32) -> Result<PullOpsResponse, CoreError> {
        let resp = self
            .http
            .get(format!("{}/v1/ops", self.base_url))
            .query(&[("since", since.to_string()), ("limit", limit.to_string())])
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(CoreError::Sync(format!("pull_ops HTTP {}", resp.status())));
        }
        Ok(resp.json().await?)
    }

    pub async fn put_blob(&self, sha256_hex: &str, ciphertext: Vec<u8>) -> Result<(), CoreError> {
        let resp = self
            .http
            .put(format!("{}/v1/blobs/{}", self.base_url, sha256_hex))
            .bearer_auth(&self.bearer_token)
            .body(ciphertext)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(CoreError::Sync(format!("put_blob HTTP {}", resp.status())));
        }
        Ok(())
    }

    pub async fn get_blob(&self, sha256_hex: &str) -> Result<Vec<u8>, CoreError> {
        let resp = self
            .http
            .get(format!("{}/v1/blobs/{}", self.base_url, sha256_hex))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(CoreError::Sync(format!("get_blob HTTP {}", resp.status())));
        }
        Ok(resp.bytes().await?.to_vec())
    }
}

/// Computes exponential backoff in milliseconds for outbox retries,
/// starting at 1s and capped at 5 minutes (300,000 ms).
pub fn compute_backoff_ms(attempts: u32) -> i64 {
    const BASE_MS: i64 = 1_000;
    const MAX_MS: i64 = 300_000;
    let shift = attempts.min(10);
    (BASE_MS.saturating_mul(1_i64 << shift)).min(MAX_MS)
}

#[cfg(test)]
mod tests {
    use super::compute_backoff_ms;

    #[test]
    fn compute_backoff_ms_grows_exponentially_and_caps() {
        assert_eq!(compute_backoff_ms(0), 1_000);
        assert_eq!(compute_backoff_ms(1), 2_000);
        assert_eq!(compute_backoff_ms(2), 4_000);
        assert_eq!(compute_backoff_ms(5), 32_000);
        assert_eq!(compute_backoff_ms(9), 300_000);
        assert_eq!(compute_backoff_ms(100), 300_000);
    }
}
