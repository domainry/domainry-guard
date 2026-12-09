use crate::database::DatabaseConfig;
use anyhow::{Context, Result, bail};
use std::{collections::HashSet, env, net::SocketAddr, path::PathBuf};
use url::Url;

const LISTEN_PORT: u16 = 31930;

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub database: DatabaseConfig,
    pub signing_key_file: PathBuf,
    pub risk_backends_file: Option<PathBuf>,
    pub identity_endpoint: Url,
    pub identity_issuer: String,
    pub identity_trust_bundle_file: PathBuf,
    pub permission_catalog_tenant_id: String,
    pub workload_key_id: String,
    pub workload_private_key_file: PathBuf,
    pub development_http_hosts: HashSet<String>,
    pub management_origins: HashSet<String>,
}

impl Config {
    pub fn from_environment() -> Result<Self> {
        let data_dir = optional_path("PRAXIS_LLM_GUARD_DATA_DIR")?.unwrap_or_else(default_data_dir);
        let data_dir = absolute(data_dir)?;
        let database = DatabaseConfig::from_environment(data_dir.join("guard.db"))?;
        let signing_key_file = absolute(
            optional_path("PRAXIS_LLM_GUARD_SIGNING_KEY_FILE")?
                .unwrap_or_else(|| data_dir.join("admission-signing.key")),
        )?;
        let risk_backends_file = optional_path("PRAXIS_LLM_GUARD_RISK_BACKENDS_FILE")?
            .map(absolute)
            .transpose()?;
        let identity_endpoint = required_url("PRAXIS_IDENTITY_ENDPOINT")?;
        let identity_issuer = required_value("PRAXIS_IDENTITY_RUNTIME_ISSUER")?;
        let identity_trust_bundle_file =
            absolute(required_path("PRAXIS_IDENTITY_TRUST_BUNDLE_FILE")?)?;
        let permission_catalog_tenant_id = required_value("PRAXIS_IDENTITY_CATALOG_TENANT_ID")?;
        let workload_key_id = required_value("PRAXIS_LLM_GUARD_WORKLOAD_KEY_ID")?;
        let workload_private_key_file =
            absolute(required_path("PRAXIS_LLM_GUARD_WORKLOAD_PRIVATE_KEY_FILE")?)?;
        let development_http_hosts = list("PRAXIS_LLM_GUARD_DEVELOPMENT_HTTP_HOSTS")?;
        let management_origins = origins("PRAXIS_LLM_GUARD_MANAGEMENT_ORIGINS")?;
        let host = env::var("PRAXIS_LLM_GUARD_LISTEN_HOST")
            .unwrap_or_else(|_| "127.0.0.1".to_owned())
            .trim()
            .to_owned();
        if host.is_empty() {
            bail!("PRAXIS_LLM_GUARD_LISTEN_HOST must not be empty");
        }
        let listen = format!("{host}:{LISTEN_PORT}")
            .parse()
            .context("PRAXIS_LLM_GUARD_LISTEN_HOST is invalid")?;
        Ok(Self {
            listen,
            data_dir,
            database,
            signing_key_file,
            risk_backends_file,
            identity_endpoint,
            identity_issuer,
            identity_trust_bundle_file,
            permission_catalog_tenant_id,
            workload_key_id,
            workload_private_key_file,
            development_http_hosts,
            management_origins,
        })
    }
}

fn required_value(name: &str) -> Result<String> {
    let value = env::var(name).unwrap_or_default().trim().to_owned();
    if value.is_empty() {
        bail!("{name} is required");
    }
    Ok(value)
}

fn required_path(name: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(required_value(name)?))
}

fn required_url(name: &str) -> Result<Url> {
    required_value(name)?
        .parse()
        .with_context(|| format!("{name} is invalid"))
}

fn list(name: &str) -> Result<HashSet<String>> {
    let value = env::var(name).unwrap_or_default();
    let mut result = HashSet::new();
    for item in value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        if item.len() > 253 || item.contains('/') || item.contains('@') {
            bail!("{name} contains an invalid host");
        }
        result.insert(item.to_ascii_lowercase());
    }
    Ok(result)
}

fn origins(name: &str) -> Result<HashSet<String>> {
    let values = list_values(name)?;
    let mut result = HashSet::new();
    for value in values {
        let origin: Url = value
            .parse()
            .with_context(|| format!("{name} contains an invalid origin"))?;
        if !matches!(origin.scheme(), "http" | "https")
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
        {
            bail!("{name} contains an invalid origin");
        }
        let mut normalized = format!("{}://{}", origin.scheme(), origin.host_str().unwrap());
        if let Some(port) = origin.port() {
            normalized.push(':');
            normalized.push_str(&port.to_string());
        }
        if !result.insert(normalized) {
            bail!("{name} contains a duplicate origin");
        }
    }
    if result.is_empty() {
        bail!("{name} must contain at least one exact origin");
    }
    Ok(result)
}

fn list_values(name: &str) -> Result<Vec<String>> {
    let value = env::var(name).unwrap_or_default();
    let mut result = Vec::new();
    for item in value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        if item == "*" || item == "null" || item.chars().any(char::is_whitespace) {
            bail!("{name} contains an unsafe value");
        }
        result.push(item.to_owned());
    }
    Ok(result)
}

fn optional_path(name: &str) -> Result<Option<PathBuf>> {
    let value = env::var(name).unwrap_or_default();
    let value = value.trim();
    Ok((!value.is_empty()).then(|| PathBuf::from(value)))
}

fn absolute(path: PathBuf) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path);
    }
    Ok(env::current_dir()
        .context("resolve current directory")?
        .join(path))
}

fn default_data_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".praxis-llm-guard")
}
