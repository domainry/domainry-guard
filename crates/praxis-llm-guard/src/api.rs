use crate::{
    auth::{
        Authenticator, AuthorizationError, HumanOperation, HumanPrincipal, ServiceOperation,
        ServicePrincipal,
    },
    contract::{
        ActivatePolicyReleaseRequest, Attachment, ConsumeAdmissionRequest, ContextSource,
        CreateDetectorReleaseRequest, CreatePolicyReleaseRequest, CreateSecurityFeedbackRequest,
        DeactivatePolicyReleaseRequest, DetectorReleaseDefinition, DetectorRuleDefinition,
        EvaluateContextRequest, FeedbackKind, MessageSource, MessageUse, PolicyReleaseDefinition,
        RecentMessage, ReviewFindingRequest, ReviewOutcome, ReviewReason, RiskAggregation,
        RiskDispositions, RiskThresholds, SimulateConversationMessageRequest,
    },
    error::{AppError, AppResult},
    management,
    management_security::{ManagementSecurity, TransportRejectionObserver},
    service::{ManagementCommand, Service},
};
use anyhow::Result;
use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{
        HeaderMap, HeaderValue, Method, Request, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE, ETAG, IF_MATCH, ORIGIN},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use praxis_protocol::management_axum::{
    ManagementHttpHooks, ManagementPolicy, ManagementRouter,
    bearer_token as management_bearer_token,
};
use serde::{Deserialize, de};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fmt, sync::Arc};

const SUBJECT_TOKEN_HEADER: &str = "x-praxis-subject-token";
const MAX_REQUEST_BODY_BYTES: usize = 6 << 20;

#[derive(Clone)]
struct AppState {
    service: Arc<Service>,
    authenticator: Arc<Authenticator>,
    management_security: Arc<ManagementSecurity>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateMessageBody {
    contract_version: String,
    idempotency_key: String,
    source: MessageSource,
    workspace_id: String,
    session_id: String,
    conversation_revision: String,
    message_id: String,
    message_use: MessageUse,
    run_id: String,
    content: String,
    #[serde(default)]
    attachments: Vec<Attachment>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    recent_messages: Vec<RecentMessage>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateContextBody {
    contract_version: String,
    idempotency_key: String,
    runtime_id: String,
    workspace_id: String,
    request_id: String,
    route_key: String,
    route_revision: String,
    context_id: String,
    source: ContextSource,
    media_type: String,
    content: String,
}

impl EvaluateContextBody {
    fn bind(self, principal: &ServicePrincipal) -> EvaluateContextRequest {
        EvaluateContextRequest {
            contract_version: self.contract_version,
            idempotency_key: self.idempotency_key,
            tenant_id: principal.tenant_id.clone(),
            runtime_id: self.runtime_id,
            workspace_id: self.workspace_id,
            request_id: self.request_id,
            route_key: self.route_key,
            route_revision: self.route_revision,
            context_id: self.context_id,
            source: self.source,
            media_type: self.media_type,
            content: self.content,
        }
    }
}

impl EvaluateMessageBody {
    fn bind(
        self,
        principal: &HumanPrincipal,
    ) -> crate::contract::EvaluateConversationMessageRequest {
        crate::contract::EvaluateConversationMessageRequest {
            contract_version: self.contract_version,
            idempotency_key: self.idempotency_key,
            tenant_id: principal.tenant_id.clone(),
            organization_id: principal.organization_id.clone(),
            user_id: principal.user_id.clone(),
            role_key: principal.role_key.clone(),
            device_id: String::new(),
            source: self.source,
            workspace_id: self.workspace_id,
            session_id: self.session_id,
            conversation_revision: self.conversation_revision,
            message_id: self.message_id,
            message_use: self.message_use,
            run_id: self.run_id,
            content: self.content,
            attachments: self.attachments,
            capabilities: self.capabilities,
            recent_messages: self.recent_messages,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulateMessageBody {
    contract_version: String,
    scenario_id: String,
    message: EvaluateMessageBody,
    policy: SimulationPolicyBody,
    detector: SimulationDetectorBody,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulationPolicyBody {
    contract_version: String,
    release_id: String,
    policy_id: String,
    #[serde(default)]
    organization_id: String,
    #[serde(default)]
    role_key: String,
    #[serde(default)]
    source: Option<MessageSource>,
    priority: i32,
    dispositions: RiskDispositions,
    created_at: i64,
}

impl SimulationPolicyBody {
    fn bind(self, tenant_id: &str) -> PolicyReleaseDefinition {
        PolicyReleaseDefinition {
            contract_version: self.contract_version,
            release_id: self.release_id,
            policy_id: self.policy_id,
            tenant_id: tenant_id.to_owned(),
            organization_id: self.organization_id,
            role_key: self.role_key,
            source: self.source,
            priority: self.priority,
            dispositions: self.dispositions,
            created_at: self.created_at,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulationDetectorBody {
    contract_version: String,
    release_id: String,
    detector_id: String,
    #[serde(default)]
    organization_id: String,
    #[serde(default)]
    role_key: String,
    #[serde(default)]
    source: Option<MessageSource>,
    priority: i32,
    aggregation: RiskAggregation,
    thresholds: RiskThresholds,
    rules: Vec<DetectorRuleDefinition>,
    created_at: i64,
}

impl SimulationDetectorBody {
    fn bind(self, tenant_id: &str) -> DetectorReleaseDefinition {
        DetectorReleaseDefinition {
            contract_version: self.contract_version,
            release_id: self.release_id,
            detector_id: self.detector_id,
            tenant_id: tenant_id.to_owned(),
            organization_id: self.organization_id,
            role_key: self.role_key,
            source: self.source,
            priority: self.priority,
            aggregation: self.aggregation,
            thresholds: self.thresholds,
            rules: self.rules,
            created_at: self.created_at,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewFindingBody {
    contract_version: String,
    idempotency_key: String,
    finding_id: String,
    session_id: String,
    conversation_revision: String,
    message_id: String,
    message_digest: String,
    attachment_digest: String,
    context_digest: String,
    outcome: ReviewOutcome,
    reason: ReviewReason,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityFeedbackBody {
    contract_version: String,
    idempotency_key: String,
    decision_id: String,
    session_id: String,
    message_id: String,
    message_digest: String,
    kind: FeedbackKind,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePolicyReleaseBody {
    policy_id: String,
    #[serde(default)]
    organization_id: String,
    #[serde(default)]
    role_key: String,
    #[serde(default)]
    source: Option<MessageSource>,
    priority: i32,
    dispositions: RiskDispositions,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateDetectorReleaseBody {
    detector_id: String,
    #[serde(default)]
    organization_id: String,
    #[serde(default)]
    role_key: String,
    #[serde(default)]
    source: Option<MessageSource>,
    priority: i32,
    aggregation: RiskAggregation,
    thresholds: RiskThresholds,
    rules: Vec<DetectorRuleDefinition>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateReleaseBody {
    rollout_percentage: i32,
}

pub fn router(
    service: Arc<Service>,
    authenticator: Arc<Authenticator>,
    management_security: Arc<ManagementSecurity>,
    management_origins: Arc<HashSet<String>>,
) -> Result<Router> {
    let state = AppState {
        service,
        authenticator,
        management_security: Arc::clone(&management_security),
    };
    let data = Router::new()
        .route("/live", get(live))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics))
        .route("/v1/conversation-messages/evaluate", post(evaluate))
        .route("/v1/contexts/evaluate", post(evaluate_context))
        .route("/v1/admission-trust-bundle", get(admission_trust_bundle))
        .route("/v1/admissions/consume", post(consume_admission))
        .layer(DefaultBodyLimit::max(6 << 20))
        .layer(middleware::from_fn(service_transport));
    let management = ManagementRouter::<AppState>::new(
        management::policies(management_origins.as_ref())?,
        ManagementHttpHooks::default().with_observer(Arc::new(TransportRejectionObserver::new(
            management_security,
        ))),
    )?
    .bind(management::SIMULATION_EXECUTE, simulate)?
    .bind(management::DECISION_READ, decision)?
    .bind(management::FINDING_LIST, list_findings)?
    .bind(management::FINDING_READ, finding)?
    .bind(management::FINDING_REVIEW, review_finding)?
    .bind(management::FEEDBACK_CREATE, create_feedback)?
    .bind(management::POLICY_CREATE, create_policy_release)?
    .bind(management::POLICY_LIST, list_policy_releases)?
    .bind(management::POLICY_ACTIVATE, activate_policy_release)?
    .bind(management::POLICY_DEACTIVATE, deactivate_policy_release)?
    .bind(management::DETECTOR_CREATE, create_detector_release)?
    .bind(management::DETECTOR_LIST, list_detector_releases)?
    .bind(management::DETECTOR_ACTIVATE, activate_detector_release)?
    .bind(management::DETECTOR_DEACTIVATE, deactivate_detector_release)?
    .finish()?;
    Ok(data.merge(management).with_state(state))
}

async fn live() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ready"}))
}

async fn ready(State(state): State<AppState>) -> AppResult<Json<serde_json::Value>> {
    state.service.ready().await?;
    Ok(Json(serde_json::json!({"status": "ready"})))
}

async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    authorize_service(&state, &headers, ServiceOperation::MetricsRead)?;
    Ok((
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        state.service.metrics().await?,
    )
        .into_response())
}

async fn evaluate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<EvaluateMessageBody>,
) -> AppResult<Json<crate::contract::EvaluateConversationMessageResponse>> {
    let service = authorize_service(&state, &headers, ServiceOperation::Evaluate(input.source))?;
    let subject_token = unique_header(&headers, SUBJECT_TOKEN_HEADER).ok_or_else(|| {
        AppError::unauthorized(
            "guard.subject_credential_invalid",
            "Subject credential is invalid",
        )
    })?;
    let subject =
        authorize_human_token(&state, subject_token, HumanOperation::MessageSubmit).await?;
    require_same_tenant(&service, &subject)?;
    Ok(Json(state.service.evaluate(input.bind(&subject)).await?))
}

async fn evaluate_context(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<EvaluateContextBody>,
) -> AppResult<Json<crate::contract::EvaluateContextResponse>> {
    let principal = authorize_service(&state, &headers, ServiceOperation::ContextEvaluate)?;
    Ok(Json(
        state
            .service
            .evaluate_context(input.bind(&principal))
            .await?,
    ))
}

async fn simulate(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Json(input): Json<SimulateMessageBody>,
) -> AppResult<Json<crate::contract::SimulateConversationMessageResponse>> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::Simulation).await?;
    let policy = input.policy.bind(&principal.tenant_id);
    let detector = input.detector.bind(&principal.tenant_id);
    let input = SimulateConversationMessageRequest {
        contract_version: input.contract_version,
        scenario_id: input.scenario_id,
        message: input.message.bind(&principal),
        policy,
        detector,
    };
    Ok(Json(state.service.simulate(input).await?))
}

async fn admission_trust_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<crate::contract::AdmissionTrustBundle>> {
    authorize_service(&state, &headers, ServiceOperation::AdmissionTrustBundleRead)?;
    Ok(Json(state.service.admission_trust_bundle()))
}

async fn consume_admission(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ConsumeAdmissionRequest>,
) -> AppResult<Json<crate::contract::AdmissionConsumption>> {
    let principal = authorize_service(&state, &headers, ServiceOperation::AdmissionConsume)?;
    Ok(Json(
        state
            .service
            .consume_admission(input, &principal.tenant_id)
            .await?,
    ))
}

async fn decision(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Path(decision_id): Path<String>,
) -> AppResult<Json<crate::contract::ConversationMessageDecision>> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::DecisionRead).await?;
    let decision = state
        .service
        .decision(&principal.tenant_id, &decision_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found(
                "guard.decision_not_found",
                "Conversation message decision was not found",
            )
        })?;
    Ok(Json(decision))
}

async fn finding(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Path(finding_id): Path<String>,
) -> AppResult<Json<crate::contract::SecurityFinding>> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::FindingRead).await?;
    let finding = state
        .service
        .finding(&principal.tenant_id, &finding_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found("guard.finding_not_found", "Security finding was not found")
        })?;
    Ok(Json(finding))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingQuery {
    #[serde(default)]
    status: String,
    #[serde(default = "default_limit")]
    limit: usize,
}

async fn list_findings(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Query(query): Query<FindingQuery>,
) -> AppResult<Json<crate::store::FindingList>> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::FindingRead).await?;
    Ok(Json(
        state
            .service
            .list_findings(&principal.tenant_id, &query.status, query.limit)
            .await?,
    ))
}

async fn review_finding(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Path(finding_id): Path<String>,
    Json(input): Json<ReviewFindingBody>,
) -> AppResult<Json<crate::contract::HumanReview>> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::FindingReview).await?;
    if let Err(error) = require_body_idempotency_match(&headers, &input.idempotency_key) {
        record_management_rejection(
            &state,
            &principal,
            &policy,
            &headers,
            "idempotency_mismatch",
        )
        .await;
        return Err(error);
    }
    if input.finding_id.trim() != finding_id.trim() {
        record_management_rejection(
            &state,
            &principal,
            &policy,
            &headers,
            "resource_binding_mismatch",
        )
        .await;
        return Err(AppError::bad_request(
            "Finding path and request body do not match",
        ));
    }
    let input = ReviewFindingRequest {
        contract_version: input.contract_version,
        idempotency_key: input.idempotency_key,
        tenant_id: principal.tenant_id,
        finding_id: input.finding_id,
        session_id: input.session_id,
        conversation_revision: input.conversation_revision,
        message_id: input.message_id,
        message_digest: input.message_digest,
        attachment_digest: input.attachment_digest,
        context_digest: input.context_digest,
        outcome: input.outcome,
        reason: input.reason,
        actor_id: principal.user_id,
    };
    Ok(Json(state.service.review_finding(input).await?))
}

async fn create_feedback(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Json(input): Json<SecurityFeedbackBody>,
) -> AppResult<(StatusCode, Json<crate::contract::SecurityFeedback>)> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::FeedbackCreate).await?;
    if let Err(error) = require_body_idempotency_match(&headers, &input.idempotency_key) {
        record_management_rejection(
            &state,
            &principal,
            &policy,
            &headers,
            "idempotency_mismatch",
        )
        .await;
        return Err(error);
    }
    let input = CreateSecurityFeedbackRequest {
        contract_version: input.contract_version,
        idempotency_key: input.idempotency_key,
        tenant_id: principal.tenant_id,
        decision_id: input.decision_id,
        session_id: input.session_id,
        message_id: input.message_id,
        message_digest: input.message_digest,
        kind: input.kind,
        actor_id: principal.user_id,
    };
    Ok((
        StatusCode::CREATED,
        Json(state.service.create_feedback(input).await?),
    ))
}

async fn create_policy_release(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Json(input): Json<CreatePolicyReleaseBody>,
) -> AppResult<(StatusCode, HeaderMap, Json<crate::contract::PolicyRelease>)> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::PolicyCreate).await?;
    let command = management_command(&headers, &policy, false)?;
    let input = CreatePolicyReleaseRequest {
        policy_id: input.policy_id,
        tenant_id: principal.tenant_id,
        organization_id: input.organization_id,
        role_key: input.role_key,
        source: input.source,
        priority: input.priority,
        dispositions: input.dispositions,
        actor_id: principal.user_id,
    };
    let release = state.service.create_policy_release(input, command).await?;
    Ok((
        StatusCode::CREATED,
        release_version_headers(release.revision)?,
        Json(release),
    ))
}

async fn list_policy_releases(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
) -> AppResult<Json<crate::contract::PolicyReleaseList>> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::PolicyRead).await?;
    Ok(Json(
        state
            .service
            .list_policy_releases(&principal.tenant_id)
            .await?,
    ))
}

async fn activate_policy_release(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
    Json(input): Json<ActivateReleaseBody>,
) -> AppResult<(HeaderMap, Json<crate::contract::PolicyRelease>)> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::PolicyActivate).await?;
    let input = ActivatePolicyReleaseRequest {
        rollout_percentage: input.rollout_percentage,
        actor_id: principal.user_id.clone(),
    };
    let command = management_command(&headers, &policy, true)?;
    let release = state
        .service
        .set_policy_release_active(
            &principal.tenant_id,
            &release_id,
            true,
            input.rollout_percentage,
            &input.actor_id,
            command,
        )
        .await?
        .ok_or_else(|| {
            AppError::not_found(
                "guard.policy_release_not_found",
                "Policy release was not found",
            )
        })?;
    Ok((release_version_headers(release.revision)?, Json(release)))
}

async fn deactivate_policy_release(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
) -> AppResult<(HeaderMap, Json<crate::contract::PolicyRelease>)> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::PolicyDeactivate).await?;
    let input = DeactivatePolicyReleaseRequest {
        actor_id: principal.user_id.clone(),
    };
    let command = management_command(&headers, &policy, true)?;
    let release = state
        .service
        .set_policy_release_active(
            &principal.tenant_id,
            &release_id,
            false,
            0,
            &input.actor_id,
            command,
        )
        .await?
        .ok_or_else(|| {
            AppError::not_found(
                "guard.policy_release_not_found",
                "Policy release was not found",
            )
        })?;
    Ok((release_version_headers(release.revision)?, Json(release)))
}

async fn create_detector_release(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Json(input): Json<CreateDetectorReleaseBody>,
) -> AppResult<(
    StatusCode,
    HeaderMap,
    Json<crate::contract::DetectorRelease>,
)> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::DetectorCreate).await?;
    let command = management_command(&headers, &policy, false)?;
    let input = CreateDetectorReleaseRequest {
        detector_id: input.detector_id,
        tenant_id: principal.tenant_id,
        organization_id: input.organization_id,
        role_key: input.role_key,
        source: input.source,
        priority: input.priority,
        aggregation: input.aggregation,
        thresholds: input.thresholds,
        rules: input.rules,
        actor_id: principal.user_id,
    };
    let release = state
        .service
        .create_detector_release(input, command)
        .await?;
    Ok((
        StatusCode::CREATED,
        release_version_headers(release.revision)?,
        Json(release),
    ))
}

async fn list_detector_releases(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
) -> AppResult<Json<crate::contract::DetectorReleaseList>> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::DetectorRead).await?;
    Ok(Json(
        state
            .service
            .list_detector_releases(&principal.tenant_id)
            .await?,
    ))
}

async fn activate_detector_release(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
    Json(input): Json<ActivateReleaseBody>,
) -> AppResult<(HeaderMap, Json<crate::contract::DetectorRelease>)> {
    let principal =
        authorize_management(&state, &headers, &policy, HumanOperation::DetectorActivate).await?;
    let input = ActivatePolicyReleaseRequest {
        rollout_percentage: input.rollout_percentage,
        actor_id: principal.user_id.clone(),
    };
    let command = management_command(&headers, &policy, true)?;
    let release = state
        .service
        .set_detector_release_active(
            &principal.tenant_id,
            &release_id,
            true,
            input.rollout_percentage,
            &input.actor_id,
            command,
        )
        .await?
        .ok_or_else(|| {
            AppError::not_found(
                "guard.detector_release_not_found",
                "Detector release was not found",
            )
        })?;
    Ok((release_version_headers(release.revision)?, Json(release)))
}

async fn deactivate_detector_release(
    State(state): State<AppState>,
    Extension(policy): Extension<ManagementPolicy>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
) -> AppResult<(HeaderMap, Json<crate::contract::DetectorRelease>)> {
    let principal = authorize_management(
        &state,
        &headers,
        &policy,
        HumanOperation::DetectorDeactivate,
    )
    .await?;
    let input = DeactivatePolicyReleaseRequest {
        actor_id: principal.user_id.clone(),
    };
    let command = management_command(&headers, &policy, true)?;
    let release = state
        .service
        .set_detector_release_active(
            &principal.tenant_id,
            &release_id,
            false,
            0,
            &input.actor_id,
            command,
        )
        .await?
        .ok_or_else(|| {
            AppError::not_found(
                "guard.detector_release_not_found",
                "Detector release was not found",
            )
        })?;
    Ok((release_version_headers(release.revision)?, Json(release)))
}

async fn authorize_management(
    state: &AppState,
    headers: &HeaderMap,
    policy: &ManagementPolicy,
    operation: HumanOperation,
) -> AppResult<HumanPrincipal> {
    let policy = policy.get();
    let origin_digest = request_origin_digest(headers);
    let permission = operation.permission();
    if policy.exact_permission.resource != permission.resource
        || policy.exact_permission.action != permission.action
    {
        return Err(AppError::unavailable(
            "guard.management_policy_invalid",
            "Management endpoint policy is unavailable",
        ));
    }
    let token = management_bearer_token(headers).ok_or_else(|| {
        AppError::unauthorized("guard.bearer_required", "Bearer authentication is required")
    })?;
    let principal = match state.authenticator.authorize_human(token, operation).await {
        Ok(principal) => principal,
        Err(error) => {
            let reason = match &error {
                AuthorizationError::Invalid => "authentication_invalid",
                AuthorizationError::Forbidden => "authorization_denied",
                AuthorizationError::Unavailable => "identity_unavailable",
            };
            let _ = state
                .management_security
                .record_unattributed_handler_rejection(policy, reason, &origin_digest)
                .await;
            return Err(map_authorization_error(error));
        }
    };
    let decision = match state.management_security.allow(&principal, policy).await {
        Ok(decision) => decision,
        Err(_) => {
            let _ = state
                .management_security
                .record_handler_rejection(
                    &principal,
                    policy,
                    "rate_limit_unavailable",
                    &origin_digest,
                )
                .await;
            return Err(AppError::unavailable(
                "guard.rate_limit_unavailable",
                "Management rate limiter is unavailable",
            ));
        }
    };
    if !decision.allowed {
        let _ = state
            .management_security
            .record_handler_rejection(&principal, policy, "rate_limited", &origin_digest)
            .await;
        return Err(AppError::rate_limited(
            decision.retry_after.as_secs().max(1),
        ));
    }
    Ok(principal)
}

fn request_origin_digest(headers: &HeaderMap) -> String {
    unique_header(headers, ORIGIN.as_str()).map_or_else(String::new, |origin| {
        hex::encode(Sha256::digest(origin.as_bytes()))
    })
}

async fn record_management_rejection(
    state: &AppState,
    principal: &HumanPrincipal,
    policy: &ManagementPolicy,
    headers: &HeaderMap,
    reason: &str,
) {
    let _ = state
        .management_security
        .record_handler_rejection(
            principal,
            policy.get(),
            reason,
            &request_origin_digest(headers),
        )
        .await;
}

fn require_body_idempotency_match(headers: &HeaderMap, body_key: &str) -> AppResult<()> {
    let header_key = unique_header(headers, "idempotency-key")
        .ok_or_else(|| AppError::bad_request("Idempotency-Key header is required"))?;
    if header_key != body_key {
        return Err(AppError::bad_request(
            "Idempotency-Key header and request body do not match",
        ));
    }
    Ok(())
}

fn management_command(
    headers: &HeaderMap,
    policy: &ManagementPolicy,
    expected_revision_required: bool,
) -> AppResult<ManagementCommand> {
    let idempotency_key = unique_header(headers, "idempotency-key")
        .ok_or_else(|| AppError::bad_request("Idempotency-Key header is required"))?;
    let expected_revision = if expected_revision_required {
        Some(expected_revision(headers)?)
    } else {
        None
    };
    Ok(ManagementCommand {
        endpoint_policy: policy.get().id.clone(),
        idempotency_key: idempotency_key.to_owned(),
        expected_revision,
    })
}

fn expected_revision(headers: &HeaderMap) -> AppResult<i64> {
    let value = unique_header(headers, IF_MATCH.as_str())
        .ok_or_else(|| AppError::bad_request("If-Match header is required"))?;
    let Some(value) = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    else {
        return Err(AppError::bad_request(
            "If-Match must be a strong quoted release revision",
        ));
    };
    if value.is_empty() || value.len() > 19 || value.starts_with('0') {
        return Err(AppError::bad_request(
            "If-Match release revision is invalid",
        ));
    }
    value
        .parse::<i64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| AppError::bad_request("If-Match release revision is invalid"))
}

fn release_version_headers(revision: i64) -> AppResult<HeaderMap> {
    let value = HeaderValue::from_str(&format!("\"{revision}\""))
        .map_err(|_| AppError::internal("release revision header is invalid"))?;
    let mut headers = HeaderMap::new();
    headers.insert(ETAG, value);
    Ok(headers)
}

async fn authorize_human_token(
    state: &AppState,
    token: &str,
    operation: HumanOperation,
) -> AppResult<HumanPrincipal> {
    state
        .authenticator
        .authorize_human(token, operation)
        .await
        .map_err(map_authorization_error)
}

fn authorize_service(
    state: &AppState,
    headers: &HeaderMap,
    operation: ServiceOperation,
) -> AppResult<ServicePrincipal> {
    let token = bearer_token(headers)?;
    state
        .authenticator
        .authorize_service(token, operation)
        .map_err(map_authorization_error)
}

fn bearer_token(headers: &HeaderMap) -> AppResult<&str> {
    let authorization = unique_header(headers, AUTHORIZATION.as_str()).ok_or_else(|| {
        AppError::unauthorized("guard.unauthorized", "Bearer credential is invalid")
    })?;
    authorization
        .strip_prefix("Bearer ")
        .ok_or_else(|| AppError::unauthorized("guard.unauthorized", "Bearer credential is invalid"))
}

fn map_authorization_error(error: AuthorizationError) -> AppError {
    match error {
        AuthorizationError::Invalid => {
            AppError::unauthorized("guard.unauthorized", "Credential is invalid")
        }
        AuthorizationError::Forbidden => {
            AppError::forbidden("guard.forbidden", "Principal is not allowed")
        }
        AuthorizationError::Unavailable => AppError::unavailable(
            "guard.identity_unavailable",
            "Identity authority is unavailable",
        ),
    }
}

fn unique_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn require_same_tenant(service: &ServicePrincipal, subject: &HumanPrincipal) -> AppResult<()> {
    if service.tenant_id != subject.tenant_id {
        return Err(AppError::forbidden(
            "guard.tenant_scope_mismatch",
            "Service and subject tenant scopes do not match",
        ));
    }
    Ok(())
}

async fn service_transport(request: Request<Body>, next: Next) -> Response {
    if forbidden_identity_headers(request.headers()) {
        return secure_error(AppError::bad_request(
            "Caller-authored identity headers are forbidden",
        ));
    }
    if request.headers().contains_key(ORIGIN) {
        return secure_error(AppError::forbidden(
            "guard.origin_forbidden",
            "Browser origin is not allowed for service endpoints",
        ));
    }
    let request = match validate_json_body(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    let mut response = next.run(request).await;
    apply_security_headers(&mut response);
    response
}

async fn validate_json_body(request: Request<Body>) -> Result<Request<Body>, Response> {
    if request.method() != Method::POST {
        return Ok(request);
    }
    let mut content_types = request.headers().get_all(CONTENT_TYPE).iter();
    let content_type = content_types.next().and_then(|value| value.to_str().ok());
    if content_types.next().is_some() || content_type != Some("application/json") {
        return Err(secure_error(AppError::unsupported_media_type()));
    }
    let (parts, body) = request.into_parts();
    let payload = to_bytes(body, MAX_REQUEST_BODY_BYTES)
        .await
        .map_err(|_| secure_error(AppError::payload_too_large()))?;
    if serde_json::from_slice::<NoDuplicateJson>(&payload).is_err() {
        return Err(secure_error(AppError::bad_request(
            "Request JSON is invalid",
        )));
    }
    Ok(Request::from_parts(parts, Body::from(payload)))
}

fn secure_error(error: AppError) -> Response {
    let mut response = error.into_response();
    apply_security_headers(&mut response);
    response
}

fn apply_security_headers(response: &mut Response) {
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
    );
    response
        .headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    response.headers_mut().insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
}

fn forbidden_identity_headers(headers: &HeaderMap) -> bool {
    [
        "x-tenant-id",
        "x-domainry-tenant-id",
        "x-user-id",
        "x-role-key",
        "x-principal",
        "x-authenticated-user",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
}

struct NoDuplicateJson;

impl<'de> Deserialize<'de> for NoDuplicateJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDuplicateJsonVisitor)
    }
}

struct NoDuplicateJsonVisitor;

impl<'de> de::Visitor<'de> for NoDuplicateJsonVisitor {
    type Value = NoDuplicateJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object fields")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom("duplicate JSON object field"));
            }
            map.next_value::<NoDuplicateJson>()?;
        }
        Ok(NoDuplicateJson)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        while sequence.next_element::<NoDuplicateJson>()?.is_some() {}
        Ok(NoDuplicateJson)
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(NoDuplicateJson)
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(NoDuplicateJson)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(NoDuplicateJson)
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(NoDuplicateJson)
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(NoDuplicateJson)
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(NoDuplicateJson)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicateJson)
    }
}

const fn default_limit() -> usize {
    50
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_header_must_be_unique_and_textual() {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer valid-token"),
        );
        assert_eq!(
            unique_header(&headers, AUTHORIZATION.as_str()),
            Some("Bearer valid-token")
        );

        headers.append(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer second-token"),
        );
        assert!(unique_header(&headers, AUTHORIZATION.as_str()).is_none());

        let mut invalid = HeaderMap::new();
        invalid.insert(
            AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").expect("header bytes"),
        );
        assert!(unique_header(&invalid, AUTHORIZATION.as_str()).is_none());
    }

    #[test]
    fn release_revision_uses_strong_positive_decimal_etags() {
        for (value, expected) in [("\"1\"", 1_i64), ("\"9223372036854775807\"", i64::MAX)] {
            let mut headers = HeaderMap::new();
            headers.insert(IF_MATCH, HeaderValue::from_static(value));
            assert_eq!(expected_revision(&headers).unwrap(), expected);
            assert_eq!(
                release_version_headers(expected)
                    .unwrap()
                    .get(ETAG)
                    .unwrap(),
                value
            );
        }

        for value in [
            "1",
            "W/\"1\"",
            "\"0\"",
            "\"01\"",
            "\"-1\"",
            "\"9223372036854775808\"",
            "\"1\", \"2\"",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(IF_MATCH, HeaderValue::from_static(value));
            assert!(expected_revision(&headers).is_err(), "accepted {value}");
        }

        let mut duplicate = HeaderMap::new();
        duplicate.append(IF_MATCH, HeaderValue::from_static("\"1\""));
        duplicate.append(IF_MATCH, HeaderValue::from_static("\"1\""));
        assert!(expected_revision(&duplicate).is_err());
    }

    #[test]
    fn evaluate_body_rejects_caller_reported_identity() {
        let body = serde_json::json!({
            "contract_version": "conversation-message-admission-v1",
            "idempotency_key": "message-1",
            "source": "api",
            "workspace_id": "workspace-1",
            "session_id": "session-1",
            "conversation_revision": "revision-1",
            "message_id": "message-1",
            "message_use": "prompt",
            "run_id": "run-1",
            "content": "Explain this function"
        });
        assert!(serde_json::from_value::<EvaluateMessageBody>(body.clone()).is_ok());
        for identity in ["tenant_id", "user_id", "role_key", "actor_id"] {
            let mut tampered = body.clone();
            tampered[identity] = serde_json::json!("attacker-controlled");
            assert!(
                serde_json::from_value::<EvaluateMessageBody>(tampered).is_err(),
                "caller-reported {identity} was accepted"
            );
        }
    }

    #[test]
    fn duplicate_json_names_are_rejected_at_every_depth() {
        assert!(
            serde_json::from_str::<NoDuplicateJson>(
                r#"{"message":{"content":"safe","content":"poisoned"}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<NoDuplicateJson>(r#"[{"tenant_id":"a","tenant_id":"b"}]"#)
                .is_err()
        );
    }
}
