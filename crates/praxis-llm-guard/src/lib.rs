mod api;
mod auth;
mod config;
mod contract;
mod database;
mod detector;
mod error;
mod management;
mod management_security;
mod permission_catalog;
mod risk_backend;
mod secure_file;
mod service;
mod signer;
mod store;

pub mod admission {
    pub use crate::contract::{
        ADMISSION_AUDIENCE, ADMISSION_ISSUER, ADMISSION_TRUST_BUNDLE_VERSION, AdmissionArtifact,
        AdmissionClaims, AdmissionKind, AdmissionPublicKey, AdmissionTrustBundle, MessageUse,
        RuntimeAdmissionBinding, Verdict,
    };
    pub use praxis_llm_guard_admission::AdmissionVerifier;
}

use anyhow::{Context, Result};
use std::sync::Arc;

pub async fn run() -> Result<()> {
    let config = config::Config::from_environment()?;
    secure_file::prepare_private_directory(&config.data_dir, "Guard data directory")?;
    let permission_catalog = permission_catalog::PermissionCatalogPublisher::open(
        config.identity_endpoint.clone(),
        config.permission_catalog_tenant_id.clone(),
        config.workload_key_id.clone(),
        config.workload_private_key_file.clone(),
        &config.development_http_hosts,
    )?;
    permission_catalog.reconcile().await?;
    let authenticator = auth::Authenticator::open(
        config.identity_endpoint,
        config.identity_issuer,
        &config.identity_trust_bundle_file,
        config.development_http_hosts,
    )?;
    let signer = signer::Signer::open(
        &config.signing_key_file,
        &config.data_dir.join("admission-public-keys"),
    )?;
    let database = database::HostDatabase::open(config.database).await?;
    let management_security = Arc::new(management_security::ManagementSecurity::new(
        database.clone(),
    ));
    let store = store::Store::new(database);
    let risk_backends = risk_backend::RiskBackends::load(config.risk_backends_file.as_deref())?;
    let service = Arc::new(service::Service::new(store, signer, risk_backends));
    let app = api::router(
        service,
        Arc::new(authenticator),
        management_security,
        Arc::new(config.management_origins),
    )?;
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .context("bind Praxis LLM Guard HTTP listener")?;
    eprintln!("Praxis LLM Guard listening on {}", config.listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve Praxis LLM Guard HTTP")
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
