use anyhow::{Context, Result, bail};
use domainry_guard_sdk::MessageSource;
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

const CONTRACT_VERSION: &str = "guard-service-callers-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Evaluate,
    Admission,
    Evidence,
    Review,
    Feedback,
    Policy,
    Detector,
    Metrics,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub caller_id: String,
    operations: HashSet<Operation>,
    sources: HashSet<String>,
}

impl Principal {
    pub fn allows(&self, operation: Operation) -> bool {
        self.operations.contains(&operation)
    }

    pub fn allows_source(&self, source: MessageSource) -> bool {
        self.sources.contains(source_name(source))
    }
}

#[derive(Debug)]
struct Caller {
    principal: Principal,
    token: Vec<u8>,
}

#[derive(Debug)]
pub struct Registry {
    callers: Vec<Caller>,
}

impl Registry {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            bail!("Guard callers file must use an absolute path");
        }
        let payload = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        if payload.is_empty() || payload.len() > 1 << 20 {
            bail!("Guard callers file size is invalid");
        }
        let config: CallersConfig =
            serde_json::from_slice(&payload).context("decode Guard callers file")?;
        if config.contract_version != CONTRACT_VERSION || config.callers.is_empty() {
            bail!("Guard callers contract is invalid");
        }
        let mut caller_ids = HashSet::new();
        let mut token_digests = HashSet::new();
        let mut callers = Vec::with_capacity(config.callers.len());
        for configured in config.callers {
            if !valid_identifier(&configured.caller_id)
                || !caller_ids.insert(configured.caller_id.clone())
            {
                bail!("Guard caller identity is invalid or duplicated");
            }
            if configured.operations.is_empty() {
                bail!("Guard caller {} has no operations", configured.caller_id);
            }
            let operations = configured.operations.into_iter().collect::<HashSet<_>>();
            let sources = configured
                .allowed_sources
                .into_iter()
                .map(source_name)
                .map(str::to_owned)
                .collect::<HashSet<_>>();
            if operations.contains(&Operation::Evaluate) != !sources.is_empty() {
                bail!(
                    "Guard caller {} must declare allowed_sources exactly when evaluate is allowed",
                    configured.caller_id
                );
            }
            let token_path = PathBuf::from(configured.token_file);
            validate_token_file(&token_path)?;
            let token =
                fs::read(&token_path).with_context(|| format!("read {}", token_path.display()))?;
            let token = trim_ascii(&token).to_vec();
            if token.len() < 32 || token.len() > 4096 {
                bail!("Guard caller token size is invalid");
            }
            let token_digest = sha256_hex(&token);
            if !token_digests.insert(token_digest) {
                bail!("Guard caller tokens must be unique");
            }
            callers.push(Caller {
                principal: Principal {
                    caller_id: configured.caller_id,
                    operations,
                    sources,
                },
                token,
            });
        }
        Ok(Self { callers })
    }

    pub fn authenticate(&self, authorization: Option<&str>) -> Option<Principal> {
        let token = authorization?.strip_prefix("Bearer ")?.trim().as_bytes();
        if token.is_empty() {
            return None;
        }
        self.callers.iter().find_map(|caller| {
            let matches = caller.token.len() == token.len()
                && bool::from(caller.token.as_slice().ct_eq(token));
            matches.then(|| caller.principal.clone())
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallersConfig {
    contract_version: String,
    callers: Vec<CallerConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallerConfig {
    caller_id: String,
    token_file: String,
    operations: Vec<Operation>,
    #[serde(default)]
    allowed_sources: Vec<MessageSource>,
}

fn validate_token_file(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("Guard caller token file must use an absolute path");
    }
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        bail!("Guard caller token path must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("Guard caller token file permissions are too broad");
        }
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    (3..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|value| {
            value.is_ascii_lowercase() || value.is_ascii_digit() || b"._-".contains(value)
        })
}

fn source_name(source: MessageSource) -> &'static str {
    match source {
        MessageSource::Desktop => "desktop",
        MessageSource::Web => "web",
        MessageSource::Mobile => "mobile",
        MessageSource::Agent => "agent",
        MessageSource::Automation => "automation",
        MessageSource::Integration => "integration",
        MessageSource::Api => "api",
    }
}

fn trim_ascii(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map(|index| index + 1)
        .unwrap_or(start);
    &value[start..end]
}

fn sha256_hex(value: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(value))
}
