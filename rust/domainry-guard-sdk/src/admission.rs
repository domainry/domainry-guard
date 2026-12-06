use crate::{
    AdmissionClaims, AdmissionKind, CONTRACT_VERSION, CurrentKeyResponse,
    DETECTOR_CONTRACT_VERSION, DetectorRelease, Error, MessageSource, POLICY_CONTRACT_VERSION,
    PolicyRelease, Result, Verdict,
};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub struct AdmissionExpectation<'a> {
    pub tenant_id: &'a str,
    pub organization_id: &'a str,
    pub user_id: &'a str,
    pub role_key: &'a str,
    pub device_id: &'a str,
    pub source: MessageSource,
    pub session_id: &'a str,
    pub conversation_revision: &'a str,
    pub message_id: &'a str,
    pub message_digest: &'a str,
    pub attachment_digest: &'a str,
    pub context_digest: &'a str,
}

#[derive(Clone)]
pub struct AdmissionVerifier {
    current_key_id: String,
    public_keys: HashMap<String, VerifyingKey>,
}

impl AdmissionVerifier {
    pub fn from_current_key(key: &CurrentKeyResponse) -> Result<Self> {
        let mut verifier = Self {
            current_key_id: key.key_id.clone(),
            public_keys: HashMap::new(),
        };
        verifier.add_key(key)?;
        Ok(verifier)
    }

    pub fn key_id(&self) -> &str {
        &self.current_key_id
    }

    pub fn add_key(&mut self, key: &CurrentKeyResponse) -> Result<()> {
        let public_key = parse_public_key(key)?;
        self.public_keys.insert(key.key_id.clone(), public_key);
        Ok(())
    }

    pub fn verify(
        &self,
        token: &str,
        expected: &AdmissionExpectation<'_>,
        now_millis: i64,
    ) -> Result<AdmissionClaims> {
        let claims = self.verify_claims(token, now_millis)?;
        validate_expectation(&claims, expected)?;
        Ok(claims)
    }

    pub fn verify_claims(&self, token: &str, now_millis: i64) -> Result<AdmissionClaims> {
        let mut parts = token.split('.');
        let (Some(key_id), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::MalformedToken);
        };
        let public_key = self
            .public_keys
            .get(key_id)
            .ok_or_else(|| Error::UnknownPublicKey(key_id.to_owned()))?;
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| Error::MalformedToken)?;
        let signature = Signature::from_slice(&signature).map_err(|_| Error::MalformedToken)?;
        let signed = format!("{key_id}.{payload}");
        public_key
            .verify(signed.as_bytes(), &signature)
            .map_err(|_| Error::InvalidSignature)?;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| Error::MalformedToken)?;
        let claims: AdmissionClaims =
            serde_json::from_slice(&payload).map_err(|_| Error::MalformedToken)?;
        validate_claims(&claims, now_millis)?;
        Ok(claims)
    }

    pub fn verify_policy_release(&self, release: &PolicyRelease) -> Result<()> {
        if release.definition.contract_version != POLICY_CONTRACT_VERSION {
            return Err(Error::InvalidClaims(
                "policy release identity is invalid".to_owned(),
            ));
        }
        let public_key = self
            .public_keys
            .get(&release.key_id)
            .ok_or_else(|| Error::UnknownPublicKey(release.key_id.clone()))?;
        let payload = serde_json::to_vec(&release.definition)
            .map_err(|_| Error::InvalidClaims("policy release payload is invalid".to_owned()))?;
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&release.signature)
            .map_err(|_| Error::InvalidSignature)?;
        let signature = Signature::from_slice(&signature).map_err(|_| Error::InvalidSignature)?;
        let mut signed = b"domainry-guard-policy-release-v1\n".to_vec();
        signed.extend_from_slice(&payload);
        public_key
            .verify(&signed, &signature)
            .map_err(|_| Error::InvalidSignature)
    }

    pub fn verify_detector_release(&self, release: &DetectorRelease) -> Result<()> {
        if release.definition.contract_version != DETECTOR_CONTRACT_VERSION {
            return Err(Error::InvalidClaims(
                "detector release identity is invalid".to_owned(),
            ));
        }
        let public_key = self
            .public_keys
            .get(&release.key_id)
            .ok_or_else(|| Error::UnknownPublicKey(release.key_id.clone()))?;
        let payload = serde_json::to_vec(&release.definition)
            .map_err(|_| Error::InvalidClaims("detector release payload is invalid".to_owned()))?;
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&release.signature)
            .map_err(|_| Error::InvalidSignature)?;
        let signature = Signature::from_slice(&signature).map_err(|_| Error::InvalidSignature)?;
        let mut signed = b"domainry-guard-detector-release-v1\n".to_vec();
        signed.extend_from_slice(&payload);
        public_key
            .verify(&signed, &signature)
            .map_err(|_| Error::InvalidSignature)
    }
}

fn parse_public_key(key: &CurrentKeyResponse) -> Result<VerifyingKey> {
    if key.algorithm != "Ed25519" || key.key_id.trim().is_empty() {
        return Err(Error::InvalidPublicKey);
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&key.public_key)
        .map_err(|_| Error::InvalidPublicKey)?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidPublicKey)?;
    let derived_key_id = Sha256::digest(bytes)
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if derived_key_id != key.key_id {
        return Err(Error::InvalidPublicKey);
    }
    VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidPublicKey)
}

fn validate_claims(claims: &AdmissionClaims, now_millis: i64) -> Result<()> {
    if claims.contract_version != CONTRACT_VERSION {
        return invalid("contract version does not match");
    }
    if !matches!(claims.verdict, Verdict::Allow | Verdict::Sanitize) {
        return invalid("verdict does not admit the message");
    }
    match claims.admission_kind {
        AdmissionKind::Automatic if !claims.review_id.is_empty() => {
            return invalid("automatic admission has a review id");
        }
        AdmissionKind::HumanReview if claims.review_id.is_empty() => {
            return invalid("human review admission is missing its review id");
        }
        _ => {}
    }
    if claims.expires_at <= now_millis {
        return invalid("token is expired");
    }
    if claims.issued_at > now_millis.saturating_add(60_000) {
        return invalid("issued_at is in the future");
    }
    if claims.decision_id.is_empty()
        || claims.tenant_id.is_empty()
        || claims.user_id.is_empty()
        || claims.role_key.is_empty()
        || claims.session_id.is_empty()
        || claims.conversation_revision.is_empty()
        || claims.message_id.is_empty()
        || claims.message_digest.is_empty()
        || claims.attachment_digest.is_empty()
        || claims.context_digest.is_empty()
        || claims.policy_revision.is_empty()
        || claims.detector_release.is_empty()
        || claims.nonce.is_empty()
    {
        return invalid("required evidence is missing");
    }
    Ok(())
}

fn validate_expectation(
    claims: &AdmissionClaims,
    expected: &AdmissionExpectation<'_>,
) -> Result<()> {
    let matches = claims.tenant_id == expected.tenant_id
        && claims.organization_id == expected.organization_id
        && claims.user_id == expected.user_id
        && claims.role_key == expected.role_key
        && claims.device_id == expected.device_id
        && claims.source == expected.source
        && claims.session_id == expected.session_id
        && claims.conversation_revision == expected.conversation_revision
        && claims.message_id == expected.message_id
        && claims.message_digest == expected.message_digest
        && claims.attachment_digest == expected.attachment_digest
        && claims.context_digest == expected.context_digest;
    if !matches {
        return invalid("token is bound to different message facts");
    }
    Ok(())
}

fn invalid<T>(message: &str) -> Result<T> {
    Err(Error::InvalidClaims(message.to_owned()))
}
