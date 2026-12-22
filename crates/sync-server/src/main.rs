use std::net::SocketAddr;
use std::time::Duration;

use sync_server::auth::{
    RateLimiter, DEFAULT_RATE_LIMIT_MAX_KEYS, DEFAULT_RATE_LIMIT_MAX_REQUESTS,
    DEFAULT_RATE_LIMIT_WINDOW,
};
use sync_server::routes::{build_router_with_config, RouterConfig};
use sync_server::storage::Storage;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

fn parse_env_usize(key: &str, default: usize) -> Result<usize, Box<dyn std::error::Error>> {
    match std::env::var(key) {
        Ok(val) => Ok(val.parse()?),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(Box::new(e)),
    }
}

fn parse_env_u64(key: &str, default: u64) -> Result<u64, Box<dyn std::error::Error>> {
    match std::env::var(key) {
        Ok(val) => Ok(val.parse()?),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(Box::new(e)),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let bind: SocketAddr = std::env::var("VAULTNOTES_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8080".to_string())
        .parse()?;
    let db_path = std::env::var("VAULTNOTES_DB").unwrap_or_else(|_| "sync-server.db".to_string());
    let blob_dir = std::env::var("VAULTNOTES_BLOB_DIR").unwrap_or_else(|_| "blobs".to_string());

    let mut config = RouterConfig::default();
    let timeout_secs = parse_env_u64(
        "VAULTNOTES_REQUEST_TIMEOUT_SECS",
        config.request_timeout.as_secs(),
    )?;
    let max_concurrent = parse_env_usize(
        "VAULTNOTES_MAX_CONCURRENT_REQUESTS",
        config.max_concurrent_requests,
    )?;
    let rate_limit_max = parse_env_usize(
        "VAULTNOTES_RATE_LIMIT_MAX_REQUESTS",
        DEFAULT_RATE_LIMIT_MAX_REQUESTS,
    )?;
    let rate_limit_window_secs = parse_env_u64(
        "VAULTNOTES_RATE_LIMIT_WINDOW_SECS",
        DEFAULT_RATE_LIMIT_WINDOW.as_secs(),
    )?;

    config.request_timeout = Duration::from_secs(timeout_secs.max(1));
    config.max_concurrent_requests = max_concurrent.max(1);
    config.rate_limiter = RateLimiter::new(
        rate_limit_max,
        Duration::from_secs(rate_limit_window_secs.max(1)),
        DEFAULT_RATE_LIMIT_MAX_KEYS,
    );

    let storage = Storage::open(&db_path, &blob_dir)?;
    let app = build_router_with_config(storage, config.clone());

    tracing::info!(
        %bind,
        %db_path,
        %blob_dir,
        request_timeout_secs = config.request_timeout.as_secs(),
        max_concurrent_requests = config.max_concurrent_requests,
        rate_limit_max,
        rate_limit_window_secs,
        "vaultnotes sync-server listening"
    );
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
