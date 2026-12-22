pub mod crdt;
pub mod db;
pub mod export;
pub mod sync_client;

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncErrorKind {
    Auth,
    Permanent,
    RateLimited { retry_after_ms: Option<u64> },
    Transient,
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] vault_crypto::CryptoError),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("http sync error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("http status {status} ({kind:?}): {message}")]
    HttpStatus {
        status: u16,
        kind: SyncErrorKind,
        message: String,
    },
    #[error("sync error: {0}")]
    Sync(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("vault is locked")]
    Locked,
}
