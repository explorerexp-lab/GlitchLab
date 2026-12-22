use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{FromRef, FromRequestParts};
use axum::http::{header, request::Parts, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::storage::{sha256_bytes, AuthDevice, Storage};

pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: usize = 300;
pub const DEFAULT_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
pub const DEFAULT_RATE_LIMIT_MAX_KEYS: usize = 10_000;

#[derive(Debug)]
struct RateLimiterState {
    entries: HashMap<[u8; 32], VecDeque<Instant>>,
}

/// Dependency-free bounded sliding-window rate limiter keyed by token SHA-256 hash.
#[derive(Clone, Debug)]
pub struct RateLimiter {
    inner: Arc<Mutex<RateLimiterState>>,
    max_requests: usize,
    window: Duration,
    max_entries: usize,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_RATE_LIMIT_MAX_REQUESTS,
            DEFAULT_RATE_LIMIT_WINDOW,
            DEFAULT_RATE_LIMIT_MAX_KEYS,
        )
    }
}

impl RateLimiter {
    pub fn new(max_requests: usize, window: Duration, max_entries: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RateLimiterState {
                entries: HashMap::new(),
            })),
            max_requests,
            window,
            max_entries: max_entries.max(1),
        }
    }

    /// Checks and records one request for `key`.
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if the limit is exceeded.
    pub fn check(&self, key: [u8; 32]) -> Result<(), u64> {
        let now = Instant::now();
        if self.max_requests == 0 {
            return Err(self.window.as_secs().max(1));
        }

        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if !state.entries.contains_key(&key) && state.entries.len() >= self.max_entries {
            state
                .entries
                .retain(|_, q| q.back().is_some_and(|&ts| now.duration_since(ts) < self.window));

            if state.entries.len() >= self.max_entries {
                if let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| *k)
                {
                    state.entries.remove(&oldest_key);
                }
            }
        }

        let queue = state.entries.entry(key).or_default();
        while queue
            .front()
            .is_some_and(|&ts| now.duration_since(ts) >= self.window)
        {
            queue.pop_front();
        }

        if queue.len() >= self.max_requests {
            let retry_after = queue
                .front()
                .map(|&ts| {
                    self.window
                        .saturating_sub(now.duration_since(ts))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        queue.push_back(now);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn tracked_keys_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }
}

/// Strictly parses a single `Authorization: Bearer <token>` header.
/// Rejects missing headers, duplicate `Authorization` headers, extra whitespace,
/// control characters, non-Bearer schemes, and empty tokens.
pub fn parse_bearer_token(headers: &HeaderMap) -> Result<&str, StatusCode> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let header_val = values.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let raw = header_val.to_str().map_err(|_| StatusCode::UNAUTHORIZED)?;
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let (scheme, token) = raw.split_once(' ').ok_or(StatusCode::UNAUTHORIZED)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(token)
}

#[derive(Debug)]
pub enum AuthRejection {
    Unauthorized,
    TooManyRequests { retry_after_secs: u64 },
    InternalError,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
            Self::TooManyRequests { retry_after_secs } => (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, retry_after_secs.to_string())],
            )
                .into_response(),
            Self::InternalError => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

/// Axum `FromRequestParts` extractor that authenticates and rate-limits the bearer
/// device BEFORE any body extractor (`Json`, `Bytes`) buffers or parses the request payload.
#[derive(Debug, Clone)]
pub struct AuthedDevice(pub AuthDevice);

impl<S> FromRequestParts<S> for AuthedDevice
where
    Storage: FromRef<S>,
    RateLimiter: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let token = parse_bearer_token(&parts.headers).map_err(|_| AuthRejection::Unauthorized)?;
        let token_hash = sha256_bytes(token.as_bytes());

        let rate_limiter = RateLimiter::from_ref(state);
        if let Err(retry_after_secs) = rate_limiter.check(token_hash) {
            return Err(AuthRejection::TooManyRequests { retry_after_secs });
        }

        let storage = Storage::from_ref(state);
        let device = storage
            .authenticate_token(&token_hash)
            .await
            .map_err(|_| AuthRejection::InternalError)?
            .ok_or(AuthRejection::Unauthorized)?;

        Ok(AuthedDevice(device))
    }
}
