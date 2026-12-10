use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::ops::Deref;
use zeroize::{Zeroize, Zeroizing};

pub use praxis_llm_guard_admission::{
    ADMISSION_AUDIENCE, ADMISSION_ISSUER, ADMISSION_TRUST_BUNDLE_VERSION, AdmissionClaims,
    AdmissionKind, AdmissionPublicKey, AdmissionTrustBundle, DispositionAction, MessageSource,
    MessageUse, RiskLevel, RuntimeAdmissionBinding, Verdict,
};

pub const CONTRACT_VERSION: &str = "conversation-message-admission-v1";
pub const POLICY_CONTRACT_VERSION: &str = "conversation-message-policy-v1";
pub const DETECTOR_CONTRACT_VERSION: &str = "conversation-message-detector-release-v1";
pub const REVIEW_CONTRACT_VERSION: &str = "conversation-message-security-review-v1";
pub const RISK_SIGNAL_CONTRACT_VERSION: &str = "conversation-message-risk-signal-v1";
pub const SIMULATION_CONTRACT_VERSION: &str = "conversation-message-simulation-v1";
pub const CONTEXT_ADMISSION_CONTRACT_VERSION: &str = "context-admission-v1";

#[derive(Clone, Default)]
pub struct AdmissionArtifact(Zeroizing<String>);

impl AdmissionArtifact {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.0.zeroize();
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for AdmissionArtifact {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl Deref for AdmissionArtifact {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl PartialEq for AdmissionArtifact {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for AdmissionArtifact {}

impl Serialize for AdmissionArtifact {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for AdmissionArtifact {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::from)
    }
}

impl std::fmt::Debug for AdmissionArtifact {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AdmissionArtifact([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewOutcome {
    Approve,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewReason {
    FalsePositive,
    BusinessException,
    ConfirmedThreat,
    InsufficientContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackKind {
    FalsePositive,
    FalseNegative,
    ConfirmedThreat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskDispositions {
    pub low: Verdict,
    pub medium: Verdict,
    pub high: Verdict,
    pub critical: Verdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePolicyReleaseRequest {
    pub policy_id: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub organization_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<MessageSource>,
    pub priority: i32,
    pub dispositions: RiskDispositions,
    pub actor_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyReleaseDefinition {
    pub contract_version: String,
    pub release_id: String,
    pub policy_id: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub organization_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<MessageSource>,
    pub priority: i32,
    pub dispositions: RiskDispositions,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRelease {
    pub definition: PolicyReleaseDefinition,
    pub key_id: String,
    pub signature: String,
    pub revision: i64,
    pub active: bool,
    pub rollout_percentage: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub activated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivatePolicyReleaseRequest {
    pub rollout_percentage: i32,
    pub actor_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeactivatePolicyReleaseRequest {
    pub actor_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReleaseList {
    pub items: Vec<PolicyRelease>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorRuleMode {
    Enforce,
    Shadow,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskAggregation {
    Max,
    Sum,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskThresholds {
    pub medium: i32,
    pub high: i32,
    pub critical: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorCondition {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub logic: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<DetectorCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorRuleDefinition {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub mode: DetectorRuleMode,
    pub priority: i32,
    pub risk_score: i32,
    pub sample_percentage: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub starts_at: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ends_at: i64,
    pub condition: DetectorCondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDetectorReleaseRequest {
    pub detector_id: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub organization_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<MessageSource>,
    pub priority: i32,
    pub aggregation: RiskAggregation,
    pub thresholds: RiskThresholds,
    pub rules: Vec<DetectorRuleDefinition>,
    pub actor_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorReleaseDefinition {
    pub contract_version: String,
    pub release_id: String,
    pub detector_id: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub organization_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<MessageSource>,
    pub priority: i32,
    pub aggregation: RiskAggregation,
    pub thresholds: RiskThresholds,
    pub rules: Vec<DetectorRuleDefinition>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorRelease {
    pub definition: DetectorReleaseDefinition,
    pub key_id: String,
    pub signature: String,
    pub revision: i64,
    pub active: bool,
    pub rollout_percentage: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub activated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorReleaseList {
    pub items: Vec<DetectorRelease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub id: String,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecentMessage {
    pub message_id: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskSignalRequest {
    pub contract_version: String,
    pub release_id: String,
    pub source: MessageSource,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_messages: Vec<RecentMessage>,
    pub message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskSignalResponse {
    pub contract_version: String,
    pub release_id: String,
    pub risk_score: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextSource {
    ToolResult,
    Web,
    KnowledgeBase,
    Repository,
    Attachment,
}

impl ContextSource {
    pub fn message_source(self) -> MessageSource {
        match self {
            Self::Web => MessageSource::Web,
            Self::KnowledgeBase | Self::Attachment => MessageSource::Integration,
            Self::ToolResult | Self::Repository => MessageSource::Agent,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateContextRequest {
    pub contract_version: String,
    pub idempotency_key: String,
    pub tenant_id: String,
    pub runtime_id: String,
    pub workspace_id: String,
    pub request_id: String,
    pub route_key: String,
    pub route_revision: String,
    pub context_id: String,
    pub source: ContextSource,
    pub media_type: String,
    pub content: String,
}

impl EvaluateContextRequest {
    pub fn context_digest(&self) -> String {
        digest(&self.content)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateContextResponse {
    pub contract_version: String,
    pub decision_id: String,
    pub context_id: String,
    pub source: ContextSource,
    pub context_digest: String,
    pub allowed: bool,
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    pub policy_revision: String,
    pub detector_release: String,
    pub decided_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateConversationMessageRequest {
    pub contract_version: String,
    pub idempotency_key: String,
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
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_messages: Vec<RecentMessage>,
}

impl EvaluateConversationMessageRequest {
    pub fn message_digest(&self) -> String {
        digest(&self.content)
    }

    pub fn attachment_digest(&self) -> String {
        #[derive(Serialize)]
        struct AttachmentIdentity<'a> {
            id: &'a str,
            media_type: &'a str,
            sha256: String,
        }

        let attachments = self
            .attachments
            .iter()
            .map(|attachment| {
                let sha256 = if attachment.sha256.trim().is_empty() && !attachment.text.is_empty() {
                    digest(&attachment.text)
                } else {
                    attachment.sha256.trim().to_ascii_lowercase()
                };
                AttachmentIdentity {
                    id: attachment.id.trim(),
                    media_type: attachment.media_type.trim(),
                    sha256,
                }
            })
            .collect::<Vec<_>>();
        digest_json(&attachments)
    }

    pub fn context_digest(&self) -> String {
        #[derive(Serialize)]
        struct ContextIdentity<'a> {
            message_id: &'a str,
            digest: String,
        }

        let messages = self
            .recent_messages
            .iter()
            .map(|message| ContextIdentity {
                message_id: message.message_id.trim(),
                digest: digest(&message.content),
            })
            .collect::<Vec<_>>();
        digest_json(&messages)
    }

    pub fn canonical_message_digest(&self) -> String {
        #[derive(Serialize)]
        struct CanonicalMessage<'a> {
            content: &'a str,
            attachments: &'a [Attachment],
        }

        digest_json(&CanonicalMessage {
            content: &self.content,
            attachments: &self.attachments,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateConversationMessageResponse {
    pub contract_version: String,
    pub decision_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub finding_id: String,
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    pub allowed_actions: Vec<DispositionAction>,
    pub message_digest: String,
    pub canonical_message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
    pub policy_revision: String,
    pub detector_release: String,
    #[serde(default, skip_serializing_if = "AdmissionArtifact::is_empty")]
    pub admission_token: AdmissionArtifact,
    pub decided_at: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulateConversationMessageRequest {
    pub contract_version: String,
    pub scenario_id: String,
    pub message: EvaluateConversationMessageRequest,
    pub policy: PolicyReleaseDefinition,
    pub detector: DetectorReleaseDefinition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulateConversationMessageResponse {
    pub contract_version: String,
    pub scenario_id: String,
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    pub risk_score: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    pub message_digest: String,
    pub canonical_message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
    pub policy_revision: String,
    pub detector_release: String,
    pub simulated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumeAdmissionRequest {
    pub admission_token: AdmissionArtifact,
    pub consumption_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionConsumption {
    pub decision_id: String,
    pub nonce: String,
    pub consumption_id: String,
    pub consumed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFindingRequest {
    pub contract_version: String,
    pub idempotency_key: String,
    pub tenant_id: String,
    pub finding_id: String,
    pub session_id: String,
    pub conversation_revision: String,
    pub message_id: String,
    pub message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
    pub outcome: ReviewOutcome,
    pub reason: ReviewReason,
    pub actor_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanReview {
    pub contract_version: String,
    pub review_id: String,
    pub finding_id: String,
    pub decision_id: String,
    pub outcome: ReviewOutcome,
    pub reason: ReviewReason,
    pub actor_id: String,
    pub reviewed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSecurityFeedbackRequest {
    pub contract_version: String,
    pub idempotency_key: String,
    pub tenant_id: String,
    pub decision_id: String,
    pub session_id: String,
    pub message_id: String,
    pub message_digest: String,
    pub kind: FeedbackKind,
    pub actor_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFeedback {
    pub contract_version: String,
    pub feedback_id: String,
    pub decision_id: String,
    pub kind: FeedbackKind,
    pub actor_id: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationMessageDecision {
    pub contract_version: String,
    pub decision_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub finding_id: String,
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
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    pub allowed_actions: Vec<DispositionAction>,
    pub message_digest: String,
    pub canonical_message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
    pub policy_revision: String,
    pub detector_release: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub admission_token_digest: String,
    pub decided_at: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub finding_id: String,
    pub decision_id: String,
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
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    pub allowed_actions: Vec<DispositionAction>,
    pub message_digest: String,
    pub canonical_message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
    pub policy_revision: String,
    pub detector_release: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub params: std::collections::HashMap<String, String>,
}

const fn is_zero(value: &i64) -> bool {
    *value == 0
}

fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn digest_json<T: Serialize>(value: &T) -> String {
    let encoded = serde_json::to_vec(value).expect("digest identity is always serializable");
    hex::encode(Sha256::digest(encoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_message_digest_matches_runtime_contract_fixture() {
        let request = EvaluateConversationMessageRequest {
            contract_version: CONTRACT_VERSION.to_owned(),
            idempotency_key: "idempotency-1".to_owned(),
            tenant_id: "tenant-1".to_owned(),
            organization_id: "organization-1".to_owned(),
            user_id: "user-1".to_owned(),
            role_key: "developer".to_owned(),
            device_id: "device-1".to_owned(),
            source: MessageSource::Desktop,
            workspace_id: "workspace-1".to_owned(),
            session_id: "session-1".to_owned(),
            conversation_revision: "revision-1".to_owned(),
            message_id: "message-1".to_owned(),
            message_use: MessageUse::Prompt,
            run_id: "run-1".to_owned(),
            content: "hello".to_owned(),
            attachments: vec![Attachment {
                id: "attachment-1".to_owned(),
                media_type: "text/plain".to_owned(),
                sha256: "a".repeat(64),
                text: "payload".to_owned(),
            }],
            capabilities: Vec::new(),
            recent_messages: Vec::new(),
        };

        assert_eq!(
            request.canonical_message_digest(),
            "d81665e550719d112b2c8d55b889070060acfb44daad8a2bba6085b8e9001528"
        );
    }

    #[test]
    fn admission_artifact_debug_is_redacted_but_wire_value_is_preserved() {
        let artifact = AdmissionArtifact::from("secret-signed-artifact".to_owned());

        assert_eq!(format!("{artifact:?}"), "AdmissionArtifact([REDACTED])");
        assert_eq!(
            serde_json::to_string(&artifact).unwrap(),
            "\"secret-signed-artifact\""
        );
    }
}
