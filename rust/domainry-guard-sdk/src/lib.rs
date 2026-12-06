mod admission;
mod client;
mod contract;

pub use admission::{AdmissionExpectation, AdmissionVerifier};
pub use client::{AdmittedConversationMessage, GuardClient};
pub use contract::{
    ActivatePolicyReleaseRequest, AdmissionClaims, AdmissionConsumption, AdmissionKind, Attachment,
    CONTRACT_VERSION, ConsumeAdmissionRequest, ConversationMessageDecision,
    CreateDetectorReleaseRequest, CreatePolicyReleaseRequest, CreateSecurityFeedbackRequest,
    CurrentKeyResponse, DETECTOR_CONTRACT_VERSION, DeactivatePolicyReleaseRequest,
    DetectorCondition, DetectorRelease, DetectorReleaseDefinition, DetectorReleaseList,
    DetectorRuleDefinition, DetectorRuleMode, DispositionAction, ErrorResponse,
    EvaluateConversationMessageRequest, EvaluateConversationMessageResponse, FeedbackKind,
    HumanReview, MessageSource, POLICY_CONTRACT_VERSION, PolicyRelease, PolicyReleaseDefinition,
    PolicyReleaseList, REVIEW_CONTRACT_VERSION, RISK_SIGNAL_CONTRACT_VERSION, RecentMessage,
    ReviewFindingRequest, ReviewOutcome, ReviewReason, RiskAggregation, RiskDispositions,
    RiskLevel, RiskSignalRequest, RiskSignalResponse, RiskThresholds, SecurityFeedback,
    SecurityFinding, Verdict,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Guard request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("Guard returned HTTP {status}: {code}: {message}")]
    Response {
        status: reqwest::StatusCode,
        code: String,
        message: String,
    },
    #[error("AdmissionToken is malformed")]
    MalformedToken,
    #[error("AdmissionToken signature is invalid")]
    InvalidSignature,
    #[error("AdmissionToken claims are invalid: {0}")]
    InvalidClaims(String),
    #[error("Guard public key is invalid")]
    InvalidPublicKey,
    #[error("Guard public key is unknown: {0}")]
    UnknownPublicKey(String),
    #[error("Guard rejected the message with verdict {verdict:?} ({decision_id})")]
    Rejected {
        decision_id: String,
        finding_id: String,
        verdict: Verdict,
        risk_level: RiskLevel,
        reason_codes: Vec<String>,
    },
    #[error("Guard response does not match the evaluated message: {0}")]
    ResponseMismatch(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
