use axum::http::{header, HeaderMap, StatusCode};

use crate::storage::{sha256_bytes, AuthDevice, Storage};

pub fn extract_bearer_device(
    headers: &HeaderMap,
    storage: &Storage,
) -> Result<AuthDevice, StatusCode> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let (scheme, token) = raw
        .split_once(' ')
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let token = token.trim();
    if token.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let token_hash = sha256_bytes(token.as_bytes());
    storage
        .authenticate_token(&token_hash)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)
}
