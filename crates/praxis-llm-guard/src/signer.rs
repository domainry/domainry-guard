use crate::contract::{
    ADMISSION_AUDIENCE, ADMISSION_ISSUER, ADMISSION_TRUST_BUNDLE_VERSION, AdmissionClaims,
    AdmissionPublicKey, AdmissionTrustBundle,
};
use crate::secure_file;
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use praxis_llm_guard_admission::AdmissionVerifier;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs, path::Path, time::Duration};
use zeroize::Zeroizing;

const TOKEN_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_KEY_FILE_BYTES: usize = 1024;
const POLICY_CONTEXT: &[u8] = b"praxis-llm-guard-policy-release-v1\n";
const DETECTOR_CONTEXT: &[u8] = b"praxis-llm-guard-detector-release-v1\n";

pub struct Signer {
    signing_key: SigningKey,
    verifier: AdmissionVerifier,
    public_keys: HashMap<String, VerifyingKey>,
    trust_bundle: AdmissionTrustBundle,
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
        let trust_bundle = admission_trust_bundle(&public_keys);
        let verifier = AdmissionVerifier::from_trust_bundle(trust_bundle.clone())?;
        Ok(Self {
            signing_key,
            verifier,
            public_keys,
            trust_bundle,
            key_id,
        })
    }

    pub fn expires_at(&self, now_millis: i64) -> i64 {
        now_millis.saturating_add(TOKEN_TTL.as_millis() as i64)
    }

    pub fn issued_at_for_expiry(&self, expires_at: i64) -> i64 {
        expires_at.saturating_sub(TOKEN_TTL.as_millis() as i64)
    }

    pub fn sign_admission(&self, claims: &AdmissionClaims) -> Result<String> {
        let payload =
            Zeroizing::new(serde_json::to_vec(claims).context("encode Admission claims")?);
        let payload = Zeroizing::new(general_purpose::URL_SAFE_NO_PAD.encode(payload.as_slice()));
        let signed = Zeroizing::new(format!("{}.{}", self.key_id, payload.as_str()));
        let signature = self.signing_key.sign(signed.as_bytes());
        Ok(format!(
            "{}.{}",
            signed.as_str(),
            general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }

    pub fn verify_admission(&self, token: &str, now_millis: i64) -> Result<AdmissionClaims> {
        self.verifier.verify(token, now_millis)
    }

    pub fn trust_bundle(&self) -> AdmissionTrustBundle {
        self.trust_bundle.clone()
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

fn admission_trust_bundle(public_keys: &HashMap<String, VerifyingKey>) -> AdmissionTrustBundle {
    let mut keys = public_keys
        .iter()
        .map(|(key_id, key)| AdmissionPublicKey {
            algorithm: "Ed25519".to_owned(),
            key_id: key_id.clone(),
            public_key: general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes()),
        })
        .collect::<Vec<_>>();
    keys.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    AdmissionTrustBundle {
        contract_version: ADMISSION_TRUST_BUNDLE_VERSION.to_owned(),
        issuer: ADMISSION_ISSUER.to_owned(),
        audience: ADMISSION_AUDIENCE.to_owned(),
        keys,
    }
}

fn load_or_create_signing_key(path: &Path) -> Result<SigningKey> {
    match secure_file::read_private_bytes(path, "Admission signing key", MAX_KEY_FILE_BYTES) {
        Ok(encoded) => {
            let encoded = std::str::from_utf8(&encoded)
                .context("Admission signing key is not UTF-8")?
                .trim();
            let bytes = Zeroizing::new(
                general_purpose::STANDARD_NO_PAD
                    .decode(encoded)
                    .context("decode Admission signing key")?,
            );
            let seed = Zeroizing::new(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("Admission signing key length is invalid"))?,
            );
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(error) if is_not_found(&error) => {
            let mut seed = Zeroizing::new([0_u8; 32]);
            getrandom::fill(seed.as_mut()).context("generate Admission signing key")?;
            let encoded = Zeroizing::new(format!(
                "{}\n",
                general_purpose::STANDARD_NO_PAD.encode(seed.as_slice())
            ));
            secure_file::write_private_new(
                path,
                "Admission signing key",
                encoded.as_bytes(),
                MAX_KEY_FILE_BYTES,
            )?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(error) => Err(error),
    }
}

fn archive_public_key(directory: &Path, key_id: &str, key: &VerifyingKey) -> Result<()> {
    secure_file::prepare_private_directory(directory, "Admission public-key directory")?;
    let path = directory.join(format!("{key_id}.pub"));
    let encoded = format!(
        "{}\n",
        general_purpose::STANDARD_NO_PAD.encode(key.as_bytes())
    );
    match secure_file::read_private_bytes(
        &path,
        "archived Admission public key",
        MAX_KEY_FILE_BYTES,
    ) {
        Ok(existing) if existing.as_slice() == encoded.as_bytes() => Ok(()),
        Ok(_) => bail!("archived Admission public key does not match its key_id"),
        Err(error) if is_not_found(&error) => secure_file::write_private_new(
            &path,
            "archived Admission public key",
            encoded.as_bytes(),
            MAX_KEY_FILE_BYTES,
        ),
        Err(error) => Err(error),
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
        let payload = secure_file::read_private_string(
            &path,
            "archived Admission public key",
            MAX_KEY_FILE_BYTES,
        )?;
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

fn is_not_found(error: &anyhow::Error) -> bool {
    error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{
        AdmissionKind, CONTRACT_VERSION, MessageSource, MessageUse, RuntimeAdmissionBinding,
        Verdict,
    };

    const NOW: i64 = 1_800_000_000_000;

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    fn verifier() -> AdmissionVerifier {
        let key = signing_key().verifying_key();
        AdmissionVerifier::from_trust_bundle(AdmissionTrustBundle {
            contract_version: ADMISSION_TRUST_BUNDLE_VERSION.to_owned(),
            issuer: ADMISSION_ISSUER.to_owned(),
            audience: ADMISSION_AUDIENCE.to_owned(),
            keys: vec![AdmissionPublicKey {
                algorithm: "Ed25519".to_owned(),
                key_id: public_key_id(&key),
                public_key: general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes()),
            }],
        })
        .expect("valid verifier")
    }

    fn claims() -> AdmissionClaims {
        AdmissionClaims {
            contract_version: CONTRACT_VERSION.to_owned(),
            issuer: ADMISSION_ISSUER.to_owned(),
            audience: ADMISSION_AUDIENCE.to_owned(),
            decision_id: "decision-1".to_owned(),
            admission_kind: AdmissionKind::Automatic,
            review_id: String::new(),
            tenant_id: "tenant-1".to_owned(),
            organization_id: "organization-1".to_owned(),
            user_id: "user-1".to_owned(),
            role_key: "developer".to_owned(),
            device_id: "device-1".to_owned(),
            source: MessageSource::Desktop,
            workspace_id: "workspace-1".to_owned(),
            session_id: "session-1".to_owned(),
            conversation_revision: "revision-7".to_owned(),
            message_id: "message-1".to_owned(),
            message_use: MessageUse::Prompt,
            run_id: "run-1".to_owned(),
            message_digest: "1".repeat(64),
            canonical_message_digest: "2".repeat(64),
            attachment_digest: "3".repeat(64),
            context_digest: "4".repeat(64),
            verdict: Verdict::Allow,
            policy_revision: "policy-1".to_owned(),
            detector_release: "detector-1".to_owned(),
            nonce: "nonce-1".to_owned(),
            issued_at: NOW - 1_000,
            expires_at: NOW + 60_000,
        }
    }

    fn token_for_payload(payload: &[u8]) -> String {
        let signing_key = signing_key();
        let key_id = public_key_id(&signing_key.verifying_key());
        let payload = general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let signed = format!("{key_id}.{payload}");
        let signature = signing_key.sign(signed.as_bytes());
        format!(
            "{signed}.{}",
            general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    fn token(claims: &AdmissionClaims) -> String {
        token_for_payload(&serde_json::to_vec(claims).expect("claims encode"))
    }

    fn binding<'a>(
        workspace_id: &'a str,
        session_id: &'a str,
        conversation_revision: &'a str,
        message_id: &'a str,
        message_use: MessageUse,
        run_id: &'a str,
        canonical_message_digest: &'a str,
    ) -> RuntimeAdmissionBinding<'a> {
        RuntimeAdmissionBinding {
            workspace_id,
            session_id,
            conversation_revision,
            message_id,
            message_use,
            run_id,
            canonical_message_digest,
        }
    }

    #[test]
    fn runtime_verifier_requires_every_exact_binding() {
        let claims = claims();
        let token = token(&claims);
        let verifier = verifier();
        let admitted_digest = "2".repeat(64);
        let mismatched_digest = "9".repeat(64);
        let exact = binding(
            "workspace-1",
            "session-1",
            "revision-7",
            "message-1",
            MessageUse::Prompt,
            "run-1",
            &admitted_digest,
        );
        verifier
            .verify_runtime_binding(&token, exact, NOW)
            .expect("exact binding is admitted");

        for mismatched in [
            binding(
                "workspace-2",
                "session-1",
                "revision-7",
                "message-1",
                MessageUse::Prompt,
                "run-1",
                &admitted_digest,
            ),
            binding(
                "workspace-1",
                "session-2",
                "revision-7",
                "message-1",
                MessageUse::Prompt,
                "run-1",
                &admitted_digest,
            ),
            binding(
                "workspace-1",
                "session-1",
                "revision-8",
                "message-1",
                MessageUse::Prompt,
                "run-1",
                &admitted_digest,
            ),
            binding(
                "workspace-1",
                "session-1",
                "revision-7",
                "message-2",
                MessageUse::Prompt,
                "run-1",
                &admitted_digest,
            ),
            binding(
                "workspace-1",
                "session-1",
                "revision-7",
                "message-1",
                MessageUse::Steer,
                "run-1",
                &admitted_digest,
            ),
            binding(
                "workspace-1",
                "session-1",
                "revision-7",
                "message-1",
                MessageUse::Prompt,
                "run-2",
                &admitted_digest,
            ),
            binding(
                "workspace-1",
                "session-1",
                "revision-7",
                "message-1",
                MessageUse::Prompt,
                "run-1",
                &mismatched_digest,
            ),
        ] {
            assert!(
                verifier
                    .verify_runtime_binding(&token, mismatched, NOW)
                    .is_err()
            );
        }
    }

    #[test]
    fn verifier_rejects_tampering_unknown_claims_and_unsupported_sanitize() {
        let verifier = verifier();
        let claims = claims();
        let mut tampered = token(&claims).into_bytes();
        let last = tampered.last_mut().expect("token byte");
        *last = if *last == b'A' { b'B' } else { b'A' };
        assert!(
            verifier
                .verify(std::str::from_utf8(&tampered).unwrap(), NOW)
                .is_err()
        );

        let mut unknown = serde_json::to_value(&claims).unwrap();
        unknown["unexpected"] = serde_json::json!(true);
        let unknown = token_for_payload(&serde_json::to_vec(&unknown).unwrap());
        assert!(verifier.verify(&unknown, NOW).is_err());

        let mut sanitize = claims;
        sanitize.verdict = Verdict::Sanitize;
        assert!(verifier.verify(&token(&sanitize), NOW).is_err());
    }

    #[test]
    fn verifier_rejects_invalid_lifetime_and_untrusted_key_material() {
        let verifier = verifier();
        let mut claims = claims();
        claims.expires_at = claims.issued_at + TOKEN_TTL.as_millis() as i64 + 1;
        assert!(verifier.verify(&token(&claims), NOW).is_err());

        let key = signing_key().verifying_key();
        let wrong_id = AdmissionPublicKey {
            algorithm: "Ed25519".to_owned(),
            key_id: "wrong-key".to_owned(),
            public_key: general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes()),
        };
        assert!(
            AdmissionVerifier::from_trust_bundle(AdmissionTrustBundle {
                contract_version: ADMISSION_TRUST_BUNDLE_VERSION.to_owned(),
                issuer: ADMISSION_ISSUER.to_owned(),
                audience: ADMISSION_AUDIENCE.to_owned(),
                keys: vec![wrong_id],
            })
            .is_err()
        );
        assert!(
            AdmissionVerifier::from_trust_bundle(AdmissionTrustBundle {
                contract_version: ADMISSION_TRUST_BUNDLE_VERSION.to_owned(),
                issuer: ADMISSION_ISSUER.to_owned(),
                audience: ADMISSION_AUDIENCE.to_owned(),
                keys: Vec::new(),
            })
            .is_err()
        );
    }

    #[test]
    fn verifier_rejects_wrong_trust_domain_and_claim_audience() {
        let key = signing_key().verifying_key();
        let public_key = AdmissionPublicKey {
            algorithm: "Ed25519".to_owned(),
            key_id: public_key_id(&key),
            public_key: general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes()),
        };
        let mut bundle = AdmissionTrustBundle {
            contract_version: ADMISSION_TRUST_BUNDLE_VERSION.to_owned(),
            issuer: "another-guard".to_owned(),
            audience: ADMISSION_AUDIENCE.to_owned(),
            keys: vec![public_key],
        };
        assert!(AdmissionVerifier::from_trust_bundle(bundle.clone()).is_err());

        bundle.issuer = ADMISSION_ISSUER.to_owned();
        let verifier = AdmissionVerifier::from_trust_bundle(bundle).unwrap();
        let mut wrong_audience = claims();
        wrong_audience.audience = "another-runtime".to_owned();
        assert!(verifier.verify(&token(&wrong_audience), NOW).is_err());
    }
}
