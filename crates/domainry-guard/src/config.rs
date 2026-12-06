use anyhow::{Context, Result, bail};
use std::{env, net::SocketAddr, path::PathBuf};

const LISTEN_PORT: u16 = 31930;

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub callers_file: PathBuf,
    pub signing_key_file: PathBuf,
    pub risk_backends_file: Option<PathBuf>,
}

impl Config {
    pub fn from_environment() -> Result<Self> {
        let data_dir = optional_path("DOMAINRY_GUARD_DATA_DIR")?.unwrap_or_else(default_data_dir);
        let data_dir = absolute(data_dir)?;
        let callers_file = absolute(
            optional_path("DOMAINRY_GUARD_CALLERS_FILE")?
                .unwrap_or_else(|| data_dir.join("service-callers.json")),
        )?;
        let signing_key_file = absolute(
            optional_path("DOMAINRY_GUARD_SIGNING_KEY_FILE")?
                .unwrap_or_else(|| data_dir.join("admission-signing.key")),
        )?;
        let risk_backends_file = optional_path("DOMAINRY_GUARD_RISK_BACKENDS_FILE")?
            .map(absolute)
            .transpose()?;
        let host = env::var("DOMAINRY_GUARD_LISTEN_HOST")
            .unwrap_or_else(|_| "127.0.0.1".to_owned())
            .trim()
            .to_owned();
        if host.is_empty() {
            bail!("DOMAINRY_GUARD_LISTEN_HOST must not be empty");
        }
        let listen = format!("{host}:{LISTEN_PORT}")
            .parse()
            .context("DOMAINRY_GUARD_LISTEN_HOST is invalid")?;
        Ok(Self {
            listen,
            data_dir,
            callers_file,
            signing_key_file,
            risk_backends_file,
        })
    }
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
        .join(".domainry-guard")
}
