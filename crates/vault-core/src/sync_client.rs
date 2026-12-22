use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::{Client, StatusCode};
use sync_proto::{PullOpsResponse, PushOpsRequest, PushOpsResponse, SignedOpEnvelope};

use crate::db::OutboxRow;
use crate::{CoreError, SyncErrorKind};

pub const DEFAULT_MAX_OUTBOX_ATTEMPTS: u32 = 10;

#[derive(Clone)]
pub struct SyncClient {
    base_url: String,
    bearer_token: String,
    http: Client,
}

impl SyncClient {
    pub fn new(base_url: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .expect("failed to build reqwest Client");

        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token: bearer_token.into(),
            http,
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
            return Err(http_status_error("push_ops", &resp));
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
            return Err(http_status_error("pull_ops", &resp));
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
            return Err(http_status_error("put_blob", &resp));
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
            return Err(http_status_error("get_blob", &resp));
        }
        Ok(resp.bytes().await?.to_vec())
    }
}

pub fn classify_http_status(status: StatusCode, retry_after_secs: Option<u64>) -> SyncErrorKind {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => SyncErrorKind::Auth,
        StatusCode::TOO_MANY_REQUESTS => SyncErrorKind::RateLimited {
            retry_after_ms: retry_after_secs.map(|secs| secs.saturating_mul(1_000)),
        },
        s if s.is_client_error() => SyncErrorKind::Permanent,
        s if s.is_server_error() => SyncErrorKind::Transient,
        _ => SyncErrorKind::Transient,
    }
}

fn http_status_error(op: &str, resp: &reqwest::Response) -> CoreError {
    let status = resp.status();
    let retry_after_secs = if status == StatusCode::TOO_MANY_REQUESTS {
        resp.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    } else {
        None
    };
    let kind = classify_http_status(status, retry_after_secs);
    let reason = status.canonical_reason().unwrap_or("http error");
    CoreError::HttpStatus {
        status: status.as_u16(),
        kind,
        message: format!("{op} failed with HTTP {} ({reason})", status.as_u16()),
    }
}

pub fn should_dead_letter(attempts: u32, kind: SyncErrorKind) -> bool {
    match kind {
        SyncErrorKind::Permanent => true,
        SyncErrorKind::Auth | SyncErrorKind::RateLimited { .. } => false,
        SyncErrorKind::Transient => attempts >= DEFAULT_MAX_OUTBOX_ATTEMPTS,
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

/// Computes capped exponential backoff with deterministic +/-20% jitter
/// so tests are reproducible and clients avoid thundering herds.
pub fn compute_backoff_with_jitter_ms(attempts: u32, jitter_seed: u64) -> i64 {
    let base = compute_backoff_ms(attempts);
    let mut x =
        jitter_seed ^ ((attempts as u64).wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;

    let bps = (x % 4001) as i64 - 2000;
    let delta = (base * bps) / 10_000;
    (base + delta).max(1)
}

#[cfg(test)]
mod tests {
    use reqwest::StatusCode;

    use super::{
        classify_http_status, compute_backoff_ms, compute_backoff_with_jitter_ms,
        should_dead_letter, DEFAULT_MAX_OUTBOX_ATTEMPTS,
    };
    use crate::SyncErrorKind;

    #[test]
    fn compute_backoff_ms_grows_exponentially_and_caps() {
        assert_eq!(compute_backoff_ms(0), 1_000);
        assert_eq!(compute_backoff_ms(1), 2_000);
        assert_eq!(compute_backoff_ms(2), 4_000);
        assert_eq!(compute_backoff_ms(5), 32_000);
        assert_eq!(compute_backoff_ms(9), 300_000);
        assert_eq!(compute_backoff_ms(100), 300_000);
    }

    #[test]
    fn classify_http_status_maps_codes_correctly() {
        assert_eq!(
            classify_http_status(StatusCode::UNAUTHORIZED, None),
            SyncErrorKind::Auth
        );
        assert_eq!(
            classify_http_status(StatusCode::FORBIDDEN, Some(10)),
            SyncErrorKind::Auth
        );
        assert_eq!(
            classify_http_status(StatusCode::TOO_MANY_REQUESTS, Some(15)),
            SyncErrorKind::RateLimited {
                retry_after_ms: Some(15_000)
            }
        );
        assert_eq!(
            classify_http_status(StatusCode::TOO_MANY_REQUESTS, None),
            SyncErrorKind::RateLimited {
                retry_after_ms: None
            }
        );
        assert_eq!(
            classify_http_status(StatusCode::BAD_REQUEST, None),
            SyncErrorKind::Permanent
        );
        assert_eq!(
            classify_http_status(StatusCode::NOT_FOUND, None),
            SyncErrorKind::Permanent
        );
        assert_eq!(
            classify_http_status(StatusCode::INTERNAL_SERVER_ERROR, None),
            SyncErrorKind::Transient
        );
        assert_eq!(
            classify_http_status(StatusCode::SERVICE_UNAVAILABLE, None),
            SyncErrorKind::Transient
        );
    }

    #[test]
    fn should_dead_letter_respects_kind_and_attempt_threshold() {
        assert!(should_dead_letter(0, SyncErrorKind::Permanent));
        assert!(should_dead_letter(1, SyncErrorKind::Permanent));

        assert!(!should_dead_letter(0, SyncErrorKind::Auth));
        assert!(!should_dead_letter(100, SyncErrorKind::Auth));

        assert!(!should_dead_letter(
            0,
            SyncErrorKind::RateLimited {
                retry_after_ms: Some(5_000)
            }
        ));
        assert!(!should_dead_letter(
            100,
            SyncErrorKind::RateLimited {
                retry_after_ms: None
            }
        ));

        assert!(!should_dead_letter(
            DEFAULT_MAX_OUTBOX_ATTEMPTS - 1,
            SyncErrorKind::Transient
        ));
        assert!(should_dead_letter(
            DEFAULT_MAX_OUTBOX_ATTEMPTS,
            SyncErrorKind::Transient
        ));
        assert!(should_dead_letter(
            DEFAULT_MAX_OUTBOX_ATTEMPTS + 5,
            SyncErrorKind::Transient
        ));
    }

    #[test]
    fn compute_backoff_with_jitter_ms_is_deterministic_and_within_bounds() {
        for attempts in [0, 1, 3, 9, 50] {
            let base = compute_backoff_ms(attempts);
            let min_expected = (base * 80) / 100;
            let max_expected = (base * 120) / 100;

            let a = compute_backoff_with_jitter_ms(attempts, 42);
            let b = compute_backoff_with_jitter_ms(attempts, 42);
            assert_eq!(a, b);

            for seed in 0..32_u64 {
                let val = compute_backoff_with_jitter_ms(attempts, seed);
                assert!(
                    val >= min_expected && val <= max_expected,
                    "attempts={attempts}, seed={seed}, val={val}, base={base}"
                );
            }
        }
    }
}
