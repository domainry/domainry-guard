mod api;
mod auth;
mod config;
mod contract;
mod detector;
mod error;
mod risk_backend;
mod service;
mod signer;
mod store;

use anyhow::{Context, Result};
use config::Config;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("Domainry Guard stopped: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let config = Config::from_environment()?;
    std::fs::create_dir_all(&config.data_dir).context("create Guard data directory")?;
    let callers = auth::Registry::load(&config.callers_file)?;
    let signer = signer::Signer::open(
        &config.signing_key_file,
        &config.data_dir.join("admission-public-keys"),
    )?;
    let store = store::Store::open(&config.data_dir.join("guard.db"))?;
    let risk_backends = risk_backend::RiskBackends::load(config.risk_backends_file.as_deref())?;
    let service = Arc::new(service::Service::new(store, signer, risk_backends));
    let app = api::router(service, Arc::new(callers));
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .context("bind Domainry Guard HTTP listener")?;
    eprintln!("Domainry Guard listening on {}", config.listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve Domainry Guard HTTP")
}

async fn shutdown_signal() {
    let interrupt = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl+C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {},
        () = terminate => {},
    }
}
