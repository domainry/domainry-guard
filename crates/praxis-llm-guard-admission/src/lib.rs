use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, time::Duration};

pub const CONTRACT_VERSION: &str = "conversation-message-admission-v1";
pub const ADMISSION_TRUST_BUNDLE_VERSION: &str = "praxis-llm-guard-admission-trust-bundle-v1";
pub const ADMISSION_ISSUER: &str = "praxis-llm-guard";
pub const ADMISSION_AUDIENCE: &str = "praxis-code-runtime";

const TOKEN_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_ADMISSION_TOKEN_BYTES: usize = 16 * 1024;
const MAX_TRUSTED_KEYS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageSource {
    Desktop,
    Web,
    Mobile,
    Agent,
    Automation,
    Integration,
    Api,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Block,
    RequireApproval,
    Sanitize,
    Quarantine,
}

impl Verdict {
    pub fn admitted(self) -> bool {
        matches!(self, Self::Allow | Self::Sanitize)
    }

    pub fn allowed_actions(self) -> Vec<DispositionAction> {
        match self {
            Self::Allow => vec![DispositionAction::Admit],
            Self::Sanitize => vec![DispositionAction::AdmitSanitized],
            Self::RequireApproval => vec![
                DispositionAction::RequestApproval,
                DispositionAction::Reject,
            ],
            Self::Quarantine => vec![DispositionAction::Quarantine, DispositionAction::Reject],
            Self::Block => vec![DispositionAction::Reject],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionAction {
    Admit,
    AdmitSanitized,
    Reject,
    RequestApproval,
    Quarantine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionKind {
    Automatic,
    HumanReview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageUse {
    Prompt,
    Steer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionClaims {
    pub contract_version: String,
    pub issuer: String,
    pub audience: String,
    pub decision_id: String,
    pub admission_kind: AdmissionKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub review_id: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub organization_id: String,
    pub user_id: String,
    pub role_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_id: String,
    pub source: MessageSource,
    pub workspace_id: String,
    pub session_id: String,
    pub conversation_revision: String,
    pub message_id: String,
    pub message_use: MessageUse,
    pub run_id: String,
    pub message_digest: String,
    pub canonical_message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
    pub verdict: Verdict,
    pub policy_revision: String,
    pub detector_release: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeAdmissionBinding<'a> {
    pub workspace_id: &'a str,
    pub session_id: &'a str,
    pub conversation_revision: &'a str,
    pub message_id: &'a str,
    pub message_use: MessageUse,
    pub run_id: &'a str,
    pub canonical_message_digest: &'a str,
}

impl AdmissionClaims {
    pub fn matches_runtime_binding(&self, binding: RuntimeAdmissionBinding<'_>) -> bool {
        self.workspace_id == binding.workspace_id
            && self.session_id == binding.session_id
            && self.conversation_revision == binding.conversation_revision
            && self.message_id == binding.message_id
            && self.message_use == binding.message_use
            && self.run_id == binding.run_id
            && self.canonical_message_digest == binding.canonical_message_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionPublicKey {
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionTrustBundle {
    pub contract_version: String,
    pub issuer: String,
    pub audience: String,
    pub keys: Vec<AdmissionPublicKey>,
}

pub struct AdmissionVerifier {
    public_keys: HashMap<String, VerifyingKey>,
}

impl AdmissionVerifier {
    pub fn from_trust_bundle(bundle: AdmissionTrustBundle) -> Result<Self> {
        if bundle.contract_version != ADMISSION_TRUST_BUNDLE_VERSION
            || bundle.issuer != ADMISSION_ISSUER
            || bundle.audience != ADMISSION_AUDIENCE
            || bundle.keys.is_empty()
            || bundle.keys.len() > MAX_TRUSTED_KEYS
        {
            bail!("Admission trust bundle identity is invalid");
        }
        let mut public_keys = HashMap::new();
        for configured in bundle.keys {
            if configured.algorithm != "Ed25519" {
                bail!("Admission public key algorithm is unsupported");
            }
            let encoded = general_purpose::URL_SAFE_NO_PAD
                .decode(configured.public_key)
                .context("decode Admission public key")?;
            let encoded: [u8; 32] = encoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("Admission public key length is invalid"))?;
            let key = VerifyingKey::from_bytes(&encoded).context("parse Admission public key")?;
            if public_key_id(&key) != configured.key_id {
                bail!("Admission public key does not match its key_id");
            }
            if public_keys.insert(configured.key_id, key).is_some() {
                bail!("Admission public key id is duplicated");
            }
        }
        Ok(Self { public_keys })
    }

    pub fn from_trust_bundle_json(payload: &[u8]) -> Result<Self> {
        if payload.is_empty() || payload.len() > 1 << 20 {
            bail!("Admission trust bundle size is invalid");
        }
        let bundle = serde_json::from_slice(payload).context("decode Admission trust bundle")?;
        Self::from_trust_bundle(bundle)
    }

    pub fn verify(&self, token: &str, now_millis: i64) -> Result<AdmissionClaims> {
        let token = token.trim();
        if token.is_empty() || token.len() > MAX_ADMISSION_TOKEN_BYTES {
            bail!("Admission token size is invalid");
        }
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
        let maximum_expiry = claims
            .issued_at
            .saturating_add(TOKEN_TTL.as_millis() as i64);
        if claims.contract_version != CONTRACT_VERSION
            || claims.issuer != ADMISSION_ISSUER
            || claims.audience != ADMISSION_AUDIENCE
            || claims.expires_at <= now_millis
            || claims.issued_at > now_millis.saturating_add(60_000)
            || claims.issued_at >= claims.expires_at
            || claims.expires_at > maximum_expiry
            || claims.verdict != Verdict::Allow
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

    pub fn verify_runtime_binding(
        &self,
        token: &str,
        binding: RuntimeAdmissionBinding<'_>,
        now_millis: i64,
    ) -> Result<AdmissionClaims> {
        let claims = self.verify(token, now_millis)?;
        if !claims.matches_runtime_binding(binding) {
            bail!("Admission token does not match the Runtime command");
        }
        Ok(claims)
    }
}

fn public_key_id(public_key: &VerifyingKey) -> String {
    let digest = Sha256::digest(public_key.as_bytes());
    hex::encode(&digest[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    const NOW: i64 = 1_800_000_000_000;

    fn fixture() -> (AdmissionVerifier, SigningKey) {
        let signing_key = SigningKey::from_bytes(&[11_u8; 32]);
        let public_key = signing_key.verifying_key();
        let verifier = AdmissionVerifier::from_trust_bundle(AdmissionTrustBundle {
            contract_version: ADMISSION_TRUST_BUNDLE_VERSION.to_owned(),
            issuer: ADMISSION_ISSUER.to_owned(),
            audience: ADMISSION_AUDIENCE.to_owned(),
            keys: vec![AdmissionPublicKey {
                algorithm: "Ed25519".to_owned(),
                key_id: public_key_id(&public_key),
                public_key: general_purpose::URL_SAFE_NO_PAD.encode(public_key.as_bytes()),
            }],
        })
        .unwrap();
        (verifier, signing_key)
    }

    fn claims() -> AdmissionClaims {
        AdmissionClaims {
            contract_version: CONTRACT_VERSION.to_owned(),
            issuer: ADMISSION_ISSUER.to_owned(),
            audience: ADMISSION_AUDIENCE.to_owned(),
            decision_id: "decision-a".to_owned(),
            admission_kind: AdmissionKind::Automatic,
            review_id: String::new(),
            tenant_id: "tenant-a".to_owned(),
            organization_id: "organization-a".to_owned(),
            user_id: "user-a".to_owned(),
            role_key: "developer".to_owned(),
            device_id: String::new(),
            source: MessageSource::Desktop,
            workspace_id: "workspace-a".to_owned(),
            session_id: "session-a".to_owned(),
            conversation_revision: "8".to_owned(),
            message_id: "message-a".to_owned(),
            message_use: MessageUse::Prompt,
            run_id: "run-a".to_owned(),
            message_digest: "1".repeat(64),
            canonical_message_digest: "2".repeat(64),
            attachment_digest: "3".repeat(64),
            context_digest: "4".repeat(64),
            verdict: Verdict::Allow,
            policy_revision: "policy-a".to_owned(),
            detector_release: "detector-a".to_owned(),
            nonce: "nonce-a".to_owned(),
            issued_at: NOW - 1_000,
            expires_at: NOW + 60_000,
        }
    }

    fn token(signing_key: &SigningKey, claims: &AdmissionClaims) -> String {
        let key_id = public_key_id(&signing_key.verifying_key());
        let payload = general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signed = format!("{key_id}.{payload}");
        let signature = signing_key.sign(signed.as_bytes());
        format!(
            "{signed}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    #[test]
    fn verifies_signature_lifetime_and_every_runtime_binding() {
        let (verifier, signing_key) = fixture();
        let claims = claims();
        let artifact = token(&signing_key, &claims);
        let exact = RuntimeAdmissionBinding {
            workspace_id: "workspace-a",
            session_id: "session-a",
            conversation_revision: "8",
            message_id: "message-a",
            message_use: MessageUse::Prompt,
            run_id: "run-a",
            canonical_message_digest: &claims.canonical_message_digest,
        };
        assert!(
            verifier
                .verify_runtime_binding(&artifact, exact, NOW)
                .is_ok()
        );

        let wrong_revision = RuntimeAdmissionBinding {
            conversation_revision: "9",
            ..exact
        };
        assert!(
            verifier
                .verify_runtime_binding(&artifact, wrong_revision, NOW)
                .is_err()
        );
        assert!(verifier.verify(&artifact, claims.expires_at).is_err());
    }
}
