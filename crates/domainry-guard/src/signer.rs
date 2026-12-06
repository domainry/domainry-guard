use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose};
use domainry_guard_sdk::{
    AdmissionClaims, AdmissionKind, CONTRACT_VERSION, CurrentKeyResponse, Verdict,
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs, path::Path, time::Duration};

const TOKEN_TTL: Duration = Duration::from_secs(10 * 60);
const POLICY_CONTEXT: &[u8] = b"domainry-guard-policy-release-v1\n";
const DETECTOR_CONTEXT: &[u8] = b"domainry-guard-detector-release-v1\n";

pub struct Signer {
    signing_key: SigningKey,
    public_keys: HashMap<String, VerifyingKey>,
    key_id: String,
}

impl Signer {
    pub fn open(signing_key_path: &Path, public_key_directory: &Path) -> Result<Self> {
        let signing_key = load_or_create_signing_key(signing_key_path)?;
        let verifying_key = signing_key.verifying_key();
        let key_id = public_key_id(&verifying_key);
        archive_public_key(public_key_directory, &key_id, &verifying_key)?;
        let public_keys = load_public_keys(public_key_directory)?;
        match public_keys.get(&key_id) {
            Some(archived) if archived == &verifying_key => {}
            _ => bail!("current Admission public key is not archived correctly"),
        }
        Ok(Self {
            signing_key,
            public_keys,
            key_id,
        })
    }

    pub fn expires_at(&self, now_millis: i64) -> i64 {
        now_millis.saturating_add(TOKEN_TTL.as_millis() as i64)
    }

    pub fn sign_admission(&self, claims: &AdmissionClaims) -> Result<String> {
        let payload = serde_json::to_vec(claims).context("encode Admission claims")?;
        let payload = general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let signed = format!("{}.{}", self.key_id, payload);
        let signature = self.signing_key.sign(signed.as_bytes());
        Ok(format!(
            "{}.{}",
            signed,
            general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }

    pub fn verify_admission(&self, token: &str, now_millis: i64) -> Result<AdmissionClaims> {
        let mut parts = token.split('.');
        let (Some(key_id), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            bail!("Admission token is malformed");
        };
        let key = self
            .public_keys
            .get(key_id)
            .context("Admission token signing key is unknown")?;
        let signature = general_purpose::URL_SAFE_NO_PAD
            .decode(signature)
            .context("decode Admission signature")?;
        let signature = Signature::from_slice(&signature).context("parse Admission signature")?;
        key.verify(format!("{key_id}.{payload}").as_bytes(), &signature)
            .context("verify Admission signature")?;
        let payload = general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .context("decode Admission payload")?;
        let claims: AdmissionClaims =
            serde_json::from_slice(&payload).context("decode Admission claims")?;
        if claims.contract_version != CONTRACT_VERSION
            || claims.expires_at <= now_millis
            || claims.issued_at > now_millis.saturating_add(60_000)
            || !matches!(claims.verdict, Verdict::Allow | Verdict::Sanitize)
        {
            bail!("Admission token is expired or invalid");
        }
        match claims.admission_kind {
            AdmissionKind::Automatic if !claims.review_id.is_empty() => {
                bail!("automatic Admission contains a review id")
            }
            AdmissionKind::HumanReview if claims.review_id.trim().is_empty() => {
                bail!("human-review Admission is missing its review id")
            }
            _ => {}
        }
        Ok(claims)
    }

    pub fn current_key(&self) -> CurrentKeyResponse {
        self.key(&self.key_id)
            .expect("current Admission public key exists")
    }

    pub fn key(&self, key_id: &str) -> Option<CurrentKeyResponse> {
        let key_id = key_id.trim();
        self.public_keys.get(key_id).map(|key| CurrentKeyResponse {
            algorithm: "Ed25519".to_owned(),
            key_id: key_id.to_owned(),
            public_key: general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes()),
        })
    }

    pub fn sign_policy_release(&self, payload: &[u8]) -> (String, String) {
        self.sign_release(POLICY_CONTEXT, payload)
    }

    pub fn verify_policy_release(&self, key_id: &str, signature: &str, payload: &[u8]) -> bool {
        self.verify_release(POLICY_CONTEXT, key_id, signature, payload)
    }

    pub fn sign_detector_release(&self, payload: &[u8]) -> (String, String) {
        self.sign_release(DETECTOR_CONTEXT, payload)
    }

    pub fn verify_detector_release(&self, key_id: &str, signature: &str, payload: &[u8]) -> bool {
        self.verify_release(DETECTOR_CONTEXT, key_id, signature, payload)
    }

    fn sign_release(&self, context: &[u8], payload: &[u8]) -> (String, String) {
        let mut signed = Vec::with_capacity(context.len() + payload.len());
        signed.extend_from_slice(context);
        signed.extend_from_slice(payload);
        let signature = self.signing_key.sign(&signed);
        (
            self.key_id.clone(),
            general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        )
    }

    fn verify_release(
        &self,
        context: &[u8],
        key_id: &str,
        signature: &str,
        payload: &[u8],
    ) -> bool {
        let Some(key) = self.public_keys.get(key_id) else {
            return false;
        };
        let Ok(signature) = general_purpose::URL_SAFE_NO_PAD.decode(signature) else {
            return false;
        };
        let Ok(signature) = Signature::from_slice(&signature) else {
            return false;
        };
        let mut signed = Vec::with_capacity(context.len() + payload.len());
        signed.extend_from_slice(context);
        signed.extend_from_slice(payload);
        key.verify(&signed, &signature).is_ok()
    }
}

fn load_or_create_signing_key(path: &Path) -> Result<SigningKey> {
    match fs::read(path) {
        Ok(encoded) => {
            validate_private_permissions(path)?;
            let encoded = std::str::from_utf8(&encoded)
                .context("Admission signing key is not UTF-8")?
                .trim();
            let bytes = general_purpose::STANDARD_NO_PAD
                .decode(encoded)
                .context("decode Admission signing key")?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("Admission signing key length is invalid"))?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).context("create Admission key directory")?;
            }
            let mut seed = [0_u8; 32];
            getrandom::fill(&mut seed).context("generate Admission signing key")?;
            let encoded = format!("{}\n", general_purpose::STANDARD_NO_PAD.encode(seed));
            write_private_file(path, encoded.as_bytes())?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(error) => Err(error).context("read Admission signing key"),
    }
}

fn archive_public_key(directory: &Path, key_id: &str, key: &VerifyingKey) -> Result<()> {
    fs::create_dir_all(directory).context("create Admission public-key directory")?;
    let path = directory.join(format!("{key_id}.pub"));
    let encoded = format!(
        "{}\n",
        general_purpose::STANDARD_NO_PAD.encode(key.as_bytes())
    );
    match fs::read(&path) {
        Ok(existing) if existing == encoded.as_bytes() => Ok(()),
        Ok(_) => bail!("archived Admission public key does not match its key_id"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_private_file(&path, encoded.as_bytes())
        }
        Err(error) => Err(error).context("read archived Admission public key"),
    }
}

fn load_public_keys(directory: &Path) -> Result<HashMap<String, VerifyingKey>> {
    let mut keys = HashMap::new();
    for entry in fs::read_dir(directory).context("read Admission public-key directory")? {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file()
            || path.extension().and_then(|value| value.to_str()) != Some("pub")
        {
            continue;
        }
        let key_id = path
            .file_stem()
            .and_then(|value| value.to_str())
            .context("Admission public-key filename is invalid")?
            .to_owned();
        let payload = fs::read_to_string(&path)?;
        let bytes = general_purpose::STANDARD_NO_PAD
            .decode(payload.trim())
            .context("decode archived Admission public key")?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("archived Admission public key length is invalid"))?;
        let key =
            VerifyingKey::from_bytes(&bytes).context("parse archived Admission public key")?;
        if public_key_id(&key) != key_id {
            bail!("archived Admission public key has the wrong key_id");
        }
        keys.insert(key_id, key);
    }
    Ok(keys)
}

fn public_key_id(key: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}

fn validate_private_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            bail!("Admission signing key must not be accessible by group or others");
        }
    }
    Ok(())
}

fn write_private_file(path: &Path, payload: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(payload)?;
    file.sync_all()?;
    Ok(())
}
