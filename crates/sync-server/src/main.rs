mod auth;
mod routes;
mod storage;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;

use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::routes::build_router;
use crate::storage::Storage;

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

    let storage = Storage::open(&db_path, &blob_dir)?;
    let app = build_router(storage);

    tracing::info!(%bind, %db_path, %blob_dir, "vaultnotes sync-server listening");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
