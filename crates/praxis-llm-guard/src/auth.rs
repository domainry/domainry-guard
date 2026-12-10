use crate::{contract::MessageSource, secure_file};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use reqwest::{Client, StatusCode, redirect::Policy};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;

const SERVICE_AUDIENCE: &str = "praxis-llm-guard";
const WORKLOAD_KEY_ASSURANCE: &str = "urn:praxis:assurance:workload-key-possession";
const MAX_IDENTITY_RESPONSE_BYTES: usize = 4 << 20;
const MAX_SERVICE_TOKEN_BYTES: usize = 16 << 10;
const MAX_SERVICE_TOKEN_TTL_SECONDS: i64 = 5 * 60;
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HumanOperation {
    MessageSubmit,
    Simulation,
    DecisionRead,
    FindingRead,
    FindingReview,
    FeedbackCreate,
    PolicyCreate,
    PolicyRead,
    PolicyActivate,
    PolicyDeactivate,
    DetectorCreate,
    DetectorRead,
    DetectorActivate,
    DetectorDeactivate,
}

impl HumanOperation {
    pub(crate) const fn permission(self) -> Permission {
        match self {
            Self::MessageSubmit => Permission::new("guard_message", "submit"),
            Self::Simulation => Permission::new("guard_simulation", "execute"),
            Self::DecisionRead => Permission::new("guard_conversation_decision", "read"),
            Self::FindingRead => Permission::new("guard_security_finding", "read"),
            Self::FindingReview => Permission::new("guard_security_finding", "review"),
            Self::FeedbackCreate => Permission::new("guard_security_feedback", "create"),
            Self::PolicyCreate => Permission::new("guard_policy_release", "create"),
            Self::PolicyRead => Permission::new("guard_policy_release", "read"),
            Self::PolicyActivate => Permission::new("guard_policy_release", "activate"),
            Self::PolicyDeactivate => Permission::new("guard_policy_release", "deactivate"),
            Self::DetectorCreate => Permission::new("guard_detector_release", "create"),
            Self::DetectorRead => Permission::new("guard_detector_release", "read"),
            Self::DetectorActivate => Permission::new("guard_detector_release", "activate"),
            Self::DetectorDeactivate => Permission::new("guard_detector_release", "deactivate"),
        }
    }

    const fn requires_reauthorization(self) -> bool {
        matches!(
            self,
            Self::FindingReview
                | Self::FeedbackCreate
                | Self::PolicyCreate
                | Self::PolicyActivate
                | Self::PolicyDeactivate
                | Self::DetectorCreate
                | Self::DetectorActivate
                | Self::DetectorDeactivate
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceOperation {
    Evaluate(MessageSource),
    ContextEvaluate,
    AdmissionTrustBundleRead,
    AdmissionConsume,
    MetricsRead,
}

impl ServiceOperation {
    fn grant(self) -> Grant {
        match self {
            Self::Evaluate(source) => Grant::new("guard_message", evaluation_action(source)),
            Self::ContextEvaluate => Grant::new("guard_context", "evaluate"),
            Self::AdmissionTrustBundleRead => Grant::new("guard_admission", "trust_bundle_read"),
            Self::AdmissionConsume => Grant::new("guard_admission", "consume"),
            Self::MetricsRead => Grant::new("guard_metrics", "read"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanPrincipal {
    pub tenant_id: String,
    pub user_id: String,
    pub role_key: String,
    pub organization_id: String,
    pub authorization_revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePrincipal {
    pub tenant_id: String,
    pub application_key: String,
    pub authorization_revision: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthorizationError {
    #[error("credential is invalid")]
    Invalid,
    #[error("principal is forbidden")]
    Forbidden,
    #[error("identity authority is unavailable")]
    Unavailable,
}

pub struct Authenticator {
    identity: IdentityClient,
    service_tokens: ServiceTokenVerifier,
}

impl Authenticator {
    pub fn open(
        identity_endpoint: Url,
        identity_issuer: String,
        trust_bundle: &Path,
        development_http_hosts: HashSet<String>,
    ) -> Result<Self> {
        Ok(Self {
            identity: IdentityClient::open(identity_endpoint, development_http_hosts)?,
            service_tokens: ServiceTokenVerifier::load(identity_issuer, trust_bundle)?,
        })
    }

    pub async fn authorize_human(
        &self,
        bearer_token: &str,
        operation: HumanOperation,
    ) -> std::result::Result<HumanPrincipal, AuthorizationError> {
        let principal = self
            .identity
            .authorize(bearer_token, operation.permission())
            .await?;
        if operation.requires_reauthorization() {
            self.identity
                .reauthorize(bearer_token, operation.permission(), &principal)
                .await?;
        }
        Ok(principal)
    }

    pub fn authorize_service(
        &self,
        bearer_token: &str,
        operation: ServiceOperation,
    ) -> std::result::Result<ServicePrincipal, AuthorizationError> {
        self.service_tokens.verify(bearer_token, operation.grant())
    }
}

struct IdentityClient {
    endpoint: Url,
    client: Client,
}

impl IdentityClient {
    fn open(endpoint: Url, development_http_hosts: HashSet<String>) -> Result<Self> {
        validate_identity_endpoint(&endpoint, &development_http_hosts)?;
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .context("build Identity HTTP client")?;
        Ok(Self { endpoint, client })
    }

    async fn authorize(
        &self,
        bearer_token: &str,
        permission: Permission,
    ) -> std::result::Result<HumanPrincipal, AuthorizationError> {
        validate_bearer_value(bearer_token)?;
        let session: SessionResponse = self
            .request_json(reqwest::Method::GET, "auth/session", bearer_token, None)
            .await?;
        if session.must_change_password
            || !valid_identifier(&session.session_id, 128)
            || !valid_identifier(&session.tenant_id, 128)
            || !valid_identifier(&session.subject_id, 128)
            || !valid_identifier(&session.authorization_revision, 256)
            || session.user.user_id != session.subject_id
            || session.user.status != "active"
            || !valid_identifier(&session.default_role, 128)
            || !session
                .roles
                .iter()
                .any(|role| role.key == session.default_role && role.status != "disabled")
        {
            return Err(AuthorizationError::Forbidden);
        }
        let request = serde_json::json!({
            "resource_type": permission.resource,
            "action": permission.action,
        });
        let bundle: AccessBundleResponse = self
            .request_json(
                reqwest::Method::POST,
                "identity/access-bundle",
                bearer_token,
                Some(request),
            )
            .await?;
        if bundle.contract_version != "domainry-identity-access-bundle-v6"
            || bundle.authorization_revision != session.authorization_revision
            || bundle.subject.tenant_id != session.tenant_id
            || bundle.subject.subject_id != session.subject_id
            || !unexpired_rfc3339(&bundle.expires_at)
            || !bundle.allows(permission)
        {
            return Err(AuthorizationError::Forbidden);
        }
        Ok(HumanPrincipal {
            tenant_id: session.tenant_id,
            user_id: session.subject_id,
            role_key: session.default_role,
            organization_id: bundle.subject.org_id,
            authorization_revision: bundle.authorization_revision,
        })
    }

    async fn reauthorize(
        &self,
        bearer_token: &str,
        permission: Permission,
        principal: &HumanPrincipal,
    ) -> std::result::Result<(), AuthorizationError> {
        let request = serde_json::json!({
            "access": {
                "object_key": permission.resource,
                "action": permission.action,
            },
            "facts": {},
        });
        let decision: ReauthorizationDecision = self
            .request_json(
                reqwest::Method::POST,
                "identity/reauthorize",
                bearer_token,
                Some(request),
            )
            .await?;
        if decision.user_id != principal.user_id
            || decision.object_key != permission.resource
            || decision.action != permission.action
            || !decision.field_key.is_empty()
            || !decision.record_id.is_empty()
            || decision.authorization_revision != principal.authorization_revision
        {
            return Err(AuthorizationError::Unavailable);
        }
        if !decision.allowed {
            return Err(AuthorizationError::Forbidden);
        }
        Ok(())
    }

    async fn request_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer_token: &str,
        body: Option<serde_json::Value>,
    ) -> std::result::Result<T, AuthorizationError> {
        let url = self
            .endpoint
            .join(path)
            .map_err(|_| AuthorizationError::Unavailable)?;
        let mut request = self
            .client
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {bearer_token}"),
            );
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?;
        match response.status() {
            StatusCode::UNAUTHORIZED => return Err(AuthorizationError::Invalid),
            StatusCode::FORBIDDEN => return Err(AuthorizationError::Forbidden),
            status if !status.is_success() => return Err(AuthorizationError::Unavailable),
            _ => {}
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if content_type != Some("application/json")
            || response
                .content_length()
                .is_some_and(|length| length > MAX_IDENTITY_RESPONSE_BYTES as u64)
        {
            return Err(AuthorizationError::Unavailable);
        }
        let mut payload = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| AuthorizationError::Unavailable)?
        {
            if payload.len().saturating_add(chunk.len()) > MAX_IDENTITY_RESPONSE_BYTES {
                return Err(AuthorizationError::Unavailable);
            }
            payload.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&payload).map_err(|_| AuthorizationError::Unavailable)
    }
}

struct ServiceTokenVerifier {
    issuer: String,
    keys: HashMap<String, VerifyingKey>,
}

impl ServiceTokenVerifier {
    fn load(issuer: String, trust_bundle: &Path) -> Result<Self> {
        let issuer = issuer.trim().trim_end_matches('/').to_owned();
        ensure!(!issuer.is_empty(), "Identity issuer is required");
        let payload =
            secure_file::read_config_bytes(trust_bundle, "Identity trust bundle", 64 << 10)?;
        let document: Jwks =
            serde_json::from_slice(&payload).context("decode Identity trust bundle")?;
        ensure!(
            (1..=16).contains(&document.keys.len()),
            "Identity trust bundle key count is invalid"
        );
        let mut keys = HashMap::new();
        for key in document.keys {
            ensure!(
                key.key_type == "OKP"
                    && key.key_use == "sig"
                    && key.algorithm == "EdDSA"
                    && key.curve == "Ed25519"
                    && valid_identifier(&key.key_id, 128),
                "Identity trust bundle contains an invalid key"
            );
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(key.x.as_bytes())
                .context("decode Identity verification key")?;
            let public_key: [u8; 32] = decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("Identity verification key size is invalid"))?;
            let verifying_key =
                VerifyingKey::from_bytes(&public_key).context("parse Identity verification key")?;
            ensure!(
                keys.insert(key.key_id, verifying_key).is_none(),
                "Identity trust bundle contains a duplicate key"
            );
        }
        Ok(Self { issuer, keys })
    }

    fn verify(
        &self,
        token: &str,
        required: Grant,
    ) -> std::result::Result<ServicePrincipal, AuthorizationError> {
        validate_bearer_value(token)?;
        if token.len() > MAX_SERVICE_TOKEN_BYTES || !required.valid() {
            return Err(AuthorizationError::Invalid);
        }
        let mut parts = token.split('.');
        let (Some(encoded_header), Some(encoded_payload), Some(encoded_signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthorizationError::Invalid);
        };
        let header: ServiceTokenHeader =
            serde_json::from_slice(&decode_segment(encoded_header, 4 << 10)?)
                .map_err(|_| AuthorizationError::Invalid)?;
        if header.algorithm != "EdDSA"
            || header.token_type != "praxis-service+jwt"
            || !header.critical.is_empty()
            || !valid_identifier(&header.key_id, 128)
        {
            return Err(AuthorizationError::Invalid);
        }
        let key = self
            .keys
            .get(&header.key_id)
            .ok_or(AuthorizationError::Invalid)?;
        let signature = Signature::from_slice(&decode_segment(encoded_signature, 64)?)
            .map_err(|_| AuthorizationError::Invalid)?;
        key.verify(
            format!("{encoded_header}.{encoded_payload}").as_bytes(),
            &signature,
        )
        .map_err(|_| AuthorizationError::Invalid)?;
        let claims: ServiceTokenClaims =
            serde_json::from_slice(&decode_segment(encoded_payload, 12 << 10)?)
                .map_err(|_| AuthorizationError::Invalid)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthorizationError::Unavailable)?
            .as_secs() as i64;
        if claims.issuer.trim_end_matches('/') != self.issuer
            || claims.audience != SERVICE_AUDIENCE
            || claims.principal_type != "service"
            || claims.subject != format!("service:{}", claims.application_key)
            || !valid_identifier(&claims.token_id, 128)
            || !valid_identifier(&claims.tenant_id, 128)
            || !valid_identifier(&claims.application_key, 128)
            || !valid_identifier(&claims.workload_key_id, 128)
            || !valid_identifier(&claims.authorization_revision, 256)
            || claims.assurance != WORKLOAD_KEY_ASSURANCE
            || claims.methods != ["workload_key"]
            || claims.not_before != claims.issued_at
            || claims.expires_at <= claims.issued_at
            || claims.expires_at - claims.issued_at > MAX_SERVICE_TOKEN_TTL_SECONDS
            || now < claims.issued_at - MAX_CLOCK_SKEW_SECONDS
            || now >= claims.expires_at
            || !(1..=16).contains(&claims.grants.len())
        {
            return Err(AuthorizationError::Invalid);
        }
        let mut previous = None;
        let mut allowed = false;
        for grant in &claims.grants {
            if !grant.valid() {
                return Err(AuthorizationError::Invalid);
            }
            let key = format!("{}\0{}", grant.resource, grant.action);
            if previous.as_ref().is_some_and(|previous| previous >= &key) {
                return Err(AuthorizationError::Invalid);
            }
            previous = Some(key);
            allowed |= grant == &required;
        }
        if !allowed {
            return Err(AuthorizationError::Forbidden);
        }
        Ok(ServicePrincipal {
            tenant_id: claims.tenant_id,
            application_key: claims.application_key,
            authorization_revision: claims.authorization_revision,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Permission {
    pub(crate) resource: &'static str,
    pub(crate) action: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReauthorizationDecision {
    user_id: String,
    #[serde(default)]
    object_key: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    field_key: String,
    #[serde(default)]
    record_id: String,
    allowed: bool,
    #[serde(default)]
    authorization_revision: String,
    #[serde(rename = "reason")]
    _reason: serde_json::Value,
}

impl Permission {
    const fn new(resource: &'static str, action: &'static str) -> Self {
        Self { resource, action }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    resource: String,
    action: String,
}

impl Grant {
    fn new(resource: &str, action: &str) -> Self {
        Self {
            resource: resource.to_owned(),
            action: action.to_owned(),
        }
    }

    fn valid(&self) -> bool {
        valid_capability_segment(&self.resource) && valid_capability_segment(&self.action)
    }
}

#[derive(Deserialize)]
struct SessionResponse {
    session_id: String,
    tenant_id: String,
    subject_id: String,
    authorization_revision: String,
    user: SessionUser,
    roles: Vec<SessionRole>,
    #[serde(default)]
    default_role: String,
    must_change_password: bool,
}

#[derive(Deserialize)]
struct SessionUser {
    user_id: String,
    status: String,
}

#[derive(Deserialize)]
struct SessionRole {
    key: String,
    #[serde(default)]
    status: String,
}

#[derive(Deserialize)]
struct AccessBundleResponse {
    contract_version: String,
    authorization_revision: String,
    expires_at: String,
    subject: AccessSubject,
    function_grants: Vec<FunctionGrant>,
    data_policies: Vec<DataPolicy>,
    #[serde(default)]
    guardrails: Vec<Guardrail>,
}

impl AccessBundleResponse {
    fn allows(&self, permission: Permission) -> bool {
        if self.function_grants.iter().any(|grant| !grant.valid())
            || self.data_policies.iter().any(|policy| !policy.valid())
        {
            return false;
        }
        let function_allowed = self.function_grants.iter().any(|grant| {
            grant.resource == permission.resource
                && grant.action == permission.action
                && grant.effect == "allow"
        });
        let function_denied = self.function_grants.iter().any(|grant| {
            grant.resource == permission.resource
                && grant.action == permission.action
                && grant.effect == "deny"
        });
        let data_allowed = self.data_policies.iter().any(|policy| {
            policy.resource == permission.resource
                && policy.action == permission.action
                && policy.effect == "allow"
                && policy.data_scopes == ["all"]
                && policy
                    .predicate
                    .as_ref()
                    .is_none_or(serde_json::Value::is_null)
        });
        let data_denied = self.data_policies.iter().any(|policy| {
            policy.resource == permission.resource
                && policy.action == permission.action
                && policy.effect == "deny"
        });
        let guardrail_denied = self.guardrails.iter().any(|guardrail| {
            (guardrail.resource.is_empty()
                || guardrail.resource == "*"
                || guardrail.resource == permission.resource)
                && (guardrail.action.is_empty()
                    || guardrail.action == "*"
                    || guardrail.action == permission.action)
                && guardrail.effect == "deny"
                && guardrail.field.is_empty()
                && guardrail.predicate.is_none()
        });
        function_allowed && data_allowed && !function_denied && !data_denied && !guardrail_denied
    }
}

#[derive(Deserialize)]
struct AccessSubject {
    tenant_id: String,
    subject_id: String,
    #[serde(default)]
    org_id: String,
}

#[derive(Deserialize)]
struct FunctionGrant {
    resource: String,
    action: String,
    effect: String,
}

impl FunctionGrant {
    fn valid(&self) -> bool {
        valid_capability_segment(&self.resource)
            && self.resource != "*"
            && valid_capability_segment(&self.action)
            && self.action != "*"
            && matches!(self.effect.as_str(), "allow" | "deny")
    }
}

#[derive(Deserialize)]
struct DataPolicy {
    key: String,
    resource: String,
    action: String,
    effect: String,
    #[serde(default)]
    data_scopes: Vec<String>,
    #[serde(default)]
    predicate: Option<serde_json::Value>,
}

impl DataPolicy {
    fn valid(&self) -> bool {
        !self.key.trim().is_empty()
            && valid_capability_segment(&self.resource)
            && self.resource != "*"
            && valid_capability_segment(&self.action)
            && matches!(self.effect.as_str(), "allow" | "deny")
    }
}

#[derive(Deserialize)]
struct Guardrail {
    #[serde(default)]
    resource: String,
    #[serde(default)]
    action: String,
    effect: String,
    #[serde(default)]
    field: String,
    #[serde(default)]
    predicate: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwk {
    #[serde(rename = "kty")]
    key_type: String,
    #[serde(rename = "use")]
    key_use: String,
    #[serde(rename = "alg")]
    algorithm: String,
    #[serde(rename = "kid")]
    key_id: String,
    #[serde(rename = "crv")]
    curve: String,
    x: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceTokenHeader {
    #[serde(rename = "alg")]
    algorithm: String,
    #[serde(rename = "kid")]
    key_id: String,
    #[serde(rename = "typ")]
    token_type: String,
    #[serde(rename = "crit", default)]
    critical: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceTokenClaims {
    #[serde(rename = "iss")]
    issuer: String,
    #[serde(rename = "sub")]
    subject: String,
    #[serde(rename = "aud")]
    audience: String,
    #[serde(rename = "exp")]
    expires_at: i64,
    #[serde(rename = "iat")]
    issued_at: i64,
    #[serde(rename = "nbf")]
    not_before: i64,
    #[serde(rename = "jti")]
    token_id: String,
    principal_type: String,
    tenant_id: String,
    application_key: String,
    workload_key_id: String,
    authorization_revision: String,
    grants: Vec<Grant>,
    #[serde(rename = "acr")]
    assurance: String,
    #[serde(rename = "amr")]
    methods: Vec<String>,
}

fn validate_identity_endpoint(
    endpoint: &Url,
    development_http_hosts: &HashSet<String>,
) -> Result<()> {
    ensure!(
        endpoint.username().is_empty()
            && endpoint.password().is_none()
            && endpoint.query().is_none()
            && endpoint.fragment().is_none(),
        "Identity endpoint must not contain credentials, query, or fragment"
    );
    let host = endpoint
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Identity endpoint host is required"))?;
    match endpoint.scheme() {
        "https" => {}
        "http" if development_http_hosts.contains(host) => {}
        _ => bail!("Identity endpoint must use HTTPS outside explicit development hosts"),
    }
    Ok(())
}

fn decode_segment(value: &str, maximum: usize) -> std::result::Result<Vec<u8>, AuthorizationError> {
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| AuthorizationError::Invalid)?;
    if decoded.is_empty() || decoded.len() > maximum {
        return Err(AuthorizationError::Invalid);
    }
    Ok(decoded)
}

fn validate_bearer_value(value: &str) -> std::result::Result<(), AuthorizationError> {
    if value.is_empty()
        || value != value.trim()
        || value.len() > MAX_SERVICE_TOKEN_BYTES
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(AuthorizationError::Invalid);
    }
    Ok(())
}

fn evaluation_action(source: MessageSource) -> &'static str {
    match source {
        MessageSource::Desktop => "evaluate_desktop",
        MessageSource::Web => "evaluate_web",
        MessageSource::Mobile => "evaluate_mobile",
        MessageSource::Agent => "evaluate_agent",
        MessageSource::Automation => "evaluate_automation",
        MessageSource::Integration => "evaluate_integration",
        MessageSource::Api => "evaluate_api",
    }
}

fn unexpired_rfc3339(value: &str) -> bool {
    OffsetDateTime::parse(value, &Rfc3339)
        .is_ok_and(|expires_at| expires_at > OffsetDateTime::now_utc())
}

fn valid_identifier(value: &str, maximum: usize) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= maximum
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(byte))
}

fn valid_capability_segment(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.:-".contains(byte)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn allowed_bundle(permission: Permission) -> AccessBundleResponse {
        AccessBundleResponse {
            contract_version: "domainry-identity-access-bundle-v6".to_owned(),
            authorization_revision: "revision-1".to_owned(),
            expires_at: "2099-01-01T00:00:00Z".to_owned(),
            subject: AccessSubject {
                tenant_id: "tenant-1".to_owned(),
                subject_id: "user-1".to_owned(),
                org_id: String::new(),
            },
            function_grants: vec![FunctionGrant {
                resource: permission.resource.to_owned(),
                action: permission.action.to_owned(),
                effect: "allow".to_owned(),
            }],
            data_policies: vec![DataPolicy {
                key: "guard-policy-read-all".to_owned(),
                resource: permission.resource.to_owned(),
                action: permission.action.to_owned(),
                effect: "allow".to_owned(),
                data_scopes: vec!["all".to_owned()],
                predicate: None,
            }],
            guardrails: Vec::new(),
        }
    }

    fn service_claims(now: i64) -> serde_json::Value {
        serde_json::json!({
            "iss": "https://identity.example.test/runtime",
            "sub": "service:praxis-enterprise-adapter",
            "aud": SERVICE_AUDIENCE,
            "exp": now + 120,
            "iat": now,
            "nbf": now,
            "jti": "token-1",
            "principal_type": "service",
            "tenant_id": "tenant-1",
            "application_key": "praxis-enterprise-adapter",
            "workload_key_id": "adapter-key-1",
            "authorization_revision": "revision-1",
            "grants": [{"resource": "guard_message", "action": "evaluate_api"}],
            "acr": WORKLOAD_KEY_ASSURANCE,
            "amr": ["workload_key"]
        })
    }

    fn sign_service_token(signing_key: &SigningKey, claims: &serde_json::Value) -> String {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": "identity-key-1",
            "typ": "praxis-service+jwt"
        });
        let encoded_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).unwrap());
        let encoded_claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{encoded_header}.{encoded_claims}");
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing_key.sign(input.as_bytes()).to_bytes());
        format!("{input}.{signature}")
    }

    fn service_token_verifier(signing_key: &SigningKey) -> ServiceTokenVerifier {
        ServiceTokenVerifier {
            issuer: "https://identity.example.test/runtime".to_owned(),
            keys: HashMap::from([("identity-key-1".to_owned(), signing_key.verifying_key())]),
        }
    }

    #[test]
    fn each_message_source_has_a_distinct_service_grant() {
        let sources = [
            MessageSource::Desktop,
            MessageSource::Web,
            MessageSource::Mobile,
            MessageSource::Agent,
            MessageSource::Automation,
            MessageSource::Integration,
            MessageSource::Api,
        ];
        let actions = sources
            .into_iter()
            .map(evaluation_action)
            .collect::<HashSet<_>>();
        assert_eq!(actions.len(), sources.len());
    }

    #[test]
    fn access_bundle_requires_both_function_and_data_grants() {
        let permission = Permission::new("guard_policy_release", "read");
        let bundle = AccessBundleResponse {
            contract_version: "domainry-identity-access-bundle-v6".to_owned(),
            authorization_revision: "revision-1".to_owned(),
            expires_at: "2099-01-01T00:00:00Z".to_owned(),
            subject: AccessSubject {
                tenant_id: "tenant-1".to_owned(),
                subject_id: "user-1".to_owned(),
                org_id: String::new(),
            },
            function_grants: vec![FunctionGrant {
                resource: permission.resource.to_owned(),
                action: permission.action.to_owned(),
                effect: "allow".to_owned(),
            }],
            data_policies: Vec::new(),
            guardrails: Vec::new(),
        };
        assert!(!bundle.allows(permission));
    }

    #[test]
    fn access_bundle_requires_exact_all_scope_and_honors_deny_overrides() {
        let permission = Permission::new("guard_policy_release", "read");
        let mut bundle = allowed_bundle(permission);
        assert!(bundle.allows(permission));

        bundle.data_policies[0].data_scopes = vec!["owner".to_owned()];
        assert!(!bundle.allows(permission));

        bundle = allowed_bundle(permission);
        bundle.function_grants.push(FunctionGrant {
            resource: permission.resource.to_owned(),
            action: permission.action.to_owned(),
            effect: "deny".to_owned(),
        });
        assert!(!bundle.allows(permission));

        bundle = allowed_bundle(permission);
        bundle.guardrails.push(Guardrail {
            resource: "*".to_owned(),
            action: "*".to_owned(),
            effect: "deny".to_owned(),
            field: String::new(),
            predicate: None,
        });
        assert!(!bundle.allows(permission));
    }

    #[test]
    fn service_token_rejects_wrong_audience_grant_expiry_and_unknown_claims() {
        let signing_key = SigningKey::from_bytes(&[9_u8; 32]);
        let verifier = service_token_verifier(&signing_key);
        let required = Grant::new("guard_message", "evaluate_api");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let valid = service_claims(now);
        assert!(
            verifier
                .verify(&sign_service_token(&signing_key, &valid), required.clone())
                .is_ok()
        );

        let mut wrong_audience = service_claims(now);
        wrong_audience["aud"] = serde_json::Value::String("praxis-secret".to_owned());
        assert!(matches!(
            verifier.verify(
                &sign_service_token(&signing_key, &wrong_audience),
                required.clone()
            ),
            Err(AuthorizationError::Invalid)
        ));

        let mut wrong_grant = service_claims(now);
        wrong_grant["grants"] =
            serde_json::json!([{"resource": "guard_metrics", "action": "read"}]);
        assert!(matches!(
            verifier.verify(
                &sign_service_token(&signing_key, &wrong_grant),
                required.clone()
            ),
            Err(AuthorizationError::Forbidden)
        ));

        let mut expired = service_claims(now - 180);
        expired["exp"] = serde_json::json!(now - 60);
        assert!(matches!(
            verifier.verify(
                &sign_service_token(&signing_key, &expired),
                required.clone()
            ),
            Err(AuthorizationError::Invalid)
        ));

        let mut unknown = service_claims(now);
        unknown["caller_supplied_tenant"] = serde_json::json!("tenant-2");
        assert!(matches!(
            verifier.verify(&sign_service_token(&signing_key, &unknown), required),
            Err(AuthorizationError::Invalid)
        ));
    }
}
