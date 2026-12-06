use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CONTRACT_VERSION: &str = "conversation-message-admission-v1";
pub const POLICY_CONTRACT_VERSION: &str = "conversation-message-policy-v1";
pub const DETECTOR_CONTRACT_VERSION: &str = "conversation-message-detector-release-v1";
pub const REVIEW_CONTRACT_VERSION: &str = "conversation-message-security-review-v1";
pub const RISK_SIGNAL_CONTRACT_VERSION: &str = "conversation-message-risk-signal-v1";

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
pub struct RiskThresholds {
    pub medium: i32,
    pub high: i32,
    pub critical: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct Attachment {
    pub id: String,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub session_id: String,
    pub conversation_revision: String,
    pub message_id: String,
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
    pub attachment_digest: String,
    pub context_digest: String,
    pub policy_revision: String,
    pub detector_release: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub admission_token: String,
    pub decided_at: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionClaims {
    pub contract_version: String,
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
    pub session_id: String,
    pub conversation_revision: String,
    pub message_id: String,
    pub message_digest: String,
    pub attachment_digest: String,
    pub context_digest: String,
    pub verdict: Verdict,
    pub policy_revision: String,
    pub detector_release: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumeAdmissionRequest {
    pub admission_token: String,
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
pub struct CurrentKeyResponse {
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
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
    pub session_id: String,
    pub conversation_revision: String,
    pub message_id: String,
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    pub allowed_actions: Vec<DispositionAction>,
    pub message_digest: String,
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
    pub session_id: String,
    pub conversation_revision: String,
    pub message_id: String,
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    pub allowed_actions: Vec<DispositionAction>,
    pub message_digest: String,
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
