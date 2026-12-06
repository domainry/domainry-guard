use crate::{
    auth::{Operation, Principal, Registry},
    error::{AppError, AppResult},
    service::Service,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use domainry_guard_sdk::{
    ActivatePolicyReleaseRequest, ConsumeAdmissionRequest, CreateDetectorReleaseRequest,
    CreatePolicyReleaseRequest, CreateSecurityFeedbackRequest, DeactivatePolicyReleaseRequest,
    EvaluateConversationMessageRequest, ReviewFindingRequest,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone)]
struct AppState {
    service: Arc<Service>,
    callers: Arc<Registry>,
}

pub fn router(service: Arc<Service>, callers: Arc<Registry>) -> Router {
    let state = AppState { service, callers };
    Router::new()
        .route("/live", get(live))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics))
        .route("/v1/conversation-messages/evaluate", post(evaluate))
        .route(
            "/v1/conversation-message-decisions/{decision_id}",
            get(decision),
        )
        .route("/v1/security-findings", get(list_findings))
        .route("/v1/security-findings/{finding_id}", get(finding))
        .route(
            "/v1/security-findings/{finding_id}/review",
            post(review_finding),
        )
        .route("/v1/security-feedback", post(create_feedback))
        .route("/v1/admission-keys/current", get(current_key))
        .route("/v1/admission-keys/{key_id}", get(admission_key))
        .route("/v1/admissions/consume", post(consume_admission))
        .route(
            "/v1/policy-releases",
            post(create_policy_release).get(list_policy_releases),
        )
        .route(
            "/v1/policy-releases/{release_id}/activate",
            post(activate_policy_release),
        )
        .route(
            "/v1/policy-releases/{release_id}/deactivate",
            post(deactivate_policy_release),
        )
        .route(
            "/v1/detector-releases",
            post(create_detector_release).get(list_detector_releases),
        )
        .route(
            "/v1/detector-releases/{release_id}/activate",
            post(activate_detector_release),
        )
        .route(
            "/v1/detector-releases/{release_id}/deactivate",
            post(deactivate_detector_release),
        )
        .layer(DefaultBodyLimit::max(6 << 20))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn live() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ready"}))
}

async fn ready(State(state): State<AppState>) -> AppResult<Json<serde_json::Value>> {
    state.service.ready()?;
    Ok(Json(serde_json::json!({"status": "ready"})))
}

async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    authorize(&state, &headers, Operation::Metrics)?;
    Ok((
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        state.service.metrics()?,
    )
        .into_response())
}

async fn evaluate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<EvaluateConversationMessageRequest>,
) -> AppResult<Json<domainry_guard_sdk::EvaluateConversationMessageResponse>> {
    let principal = authorize(&state, &headers, Operation::Evaluate)?;
    if !principal.allows_source(input.source) {
        return Err(AppError::forbidden(
            "guard.source_forbidden",
            "Service caller cannot submit this message source",
        ));
    }
    Ok(Json(state.service.evaluate(input).await?))
}

async fn current_key(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<domainry_guard_sdk::CurrentKeyResponse>> {
    authorize(&state, &headers, Operation::Admission)?;
    Ok(Json(state.service.current_key()))
}

async fn admission_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> AppResult<Json<domainry_guard_sdk::CurrentKeyResponse>> {
    authorize(&state, &headers, Operation::Admission)?;
    state
        .service
        .admission_key(&key_id)
        .map(Json)
        .ok_or_else(|| {
            AppError::not_found(
                "guard.admission_key_not_found",
                "Admission public key was not found",
            )
        })
}

async fn consume_admission(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ConsumeAdmissionRequest>,
) -> AppResult<Json<domainry_guard_sdk::AdmissionConsumption>> {
    authorize(&state, &headers, Operation::Admission)?;
    Ok(Json(state.service.consume_admission(input)?))
}

async fn decision(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(decision_id): Path<String>,
) -> AppResult<Json<domainry_guard_sdk::ConversationMessageDecision>> {
    authorize(&state, &headers, Operation::Evidence)?;
    state
        .service
        .decision(&decision_id)?
        .map(Json)
        .ok_or_else(|| {
            AppError::not_found(
                "guard.decision_not_found",
                "Conversation message decision was not found",
            )
        })
}

async fn finding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(finding_id): Path<String>,
) -> AppResult<Json<domainry_guard_sdk::SecurityFinding>> {
    authorize(&state, &headers, Operation::Evidence)?;
    state
        .service
        .finding(&finding_id)?
        .map(Json)
        .ok_or_else(|| {
            AppError::not_found("guard.finding_not_found", "Security finding was not found")
        })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingQuery {
    tenant_id: String,
    #[serde(default)]
    status: String,
    #[serde(default = "default_limit")]
    limit: usize,
}

async fn list_findings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<FindingQuery>,
) -> AppResult<Json<crate::store::FindingList>> {
    authorize(&state, &headers, Operation::Evidence)?;
    Ok(Json(state.service.list_findings(
        &query.tenant_id,
        &query.status,
        query.limit,
    )?))
}

async fn review_finding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(finding_id): Path<String>,
    Json(input): Json<ReviewFindingRequest>,
) -> AppResult<Json<domainry_guard_sdk::HumanReview>> {
    authorize(&state, &headers, Operation::Review)?;
    if input.finding_id.trim() != finding_id.trim() {
        return Err(AppError::bad_request(
            "Finding path and request body do not match",
        ));
    }
    Ok(Json(state.service.review_finding(input)?))
}

async fn create_feedback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateSecurityFeedbackRequest>,
) -> AppResult<(StatusCode, Json<domainry_guard_sdk::SecurityFeedback>)> {
    authorize(&state, &headers, Operation::Feedback)?;
    Ok((
        StatusCode::CREATED,
        Json(state.service.create_feedback(input)?),
    ))
}

async fn create_policy_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreatePolicyReleaseRequest>,
) -> AppResult<(StatusCode, Json<domainry_guard_sdk::PolicyRelease>)> {
    authorize(&state, &headers, Operation::Policy)?;
    Ok((
        StatusCode::CREATED,
        Json(state.service.create_policy_release(input)?),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantQuery {
    tenant_id: String,
}

async fn list_policy_releases(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TenantQuery>,
) -> AppResult<Json<domainry_guard_sdk::PolicyReleaseList>> {
    authorize(&state, &headers, Operation::Policy)?;
    Ok(Json(state.service.list_policy_releases(&query.tenant_id)?))
}

async fn activate_policy_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
    Json(input): Json<ActivatePolicyReleaseRequest>,
) -> AppResult<Json<domainry_guard_sdk::PolicyRelease>> {
    authorize(&state, &headers, Operation::Policy)?;
    state
        .service
        .set_policy_release_active(&release_id, true, input.rollout_percentage, &input.actor_id)?
        .map(Json)
        .ok_or_else(|| {
            AppError::not_found(
                "guard.policy_release_not_found",
                "Policy release was not found",
            )
        })
}

async fn deactivate_policy_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
    Json(input): Json<DeactivatePolicyReleaseRequest>,
) -> AppResult<Json<domainry_guard_sdk::PolicyRelease>> {
    authorize(&state, &headers, Operation::Policy)?;
    state
        .service
        .set_policy_release_active(&release_id, false, 0, &input.actor_id)?
        .map(Json)
        .ok_or_else(|| {
            AppError::not_found(
                "guard.policy_release_not_found",
                "Policy release was not found",
            )
        })
}

async fn create_detector_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateDetectorReleaseRequest>,
) -> AppResult<(StatusCode, Json<domainry_guard_sdk::DetectorRelease>)> {
    authorize(&state, &headers, Operation::Detector)?;
    Ok((
        StatusCode::CREATED,
        Json(state.service.create_detector_release(input)?),
    ))
}

async fn list_detector_releases(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TenantQuery>,
) -> AppResult<Json<domainry_guard_sdk::DetectorReleaseList>> {
    authorize(&state, &headers, Operation::Detector)?;
    Ok(Json(
        state.service.list_detector_releases(&query.tenant_id)?,
    ))
}

async fn activate_detector_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
    Json(input): Json<ActivatePolicyReleaseRequest>,
) -> AppResult<Json<domainry_guard_sdk::DetectorRelease>> {
    authorize(&state, &headers, Operation::Detector)?;
    state
        .service
        .set_detector_release_active(&release_id, true, input.rollout_percentage, &input.actor_id)?
        .map(Json)
        .ok_or_else(|| {
            AppError::not_found(
                "guard.detector_release_not_found",
                "Detector release was not found",
            )
        })
}

async fn deactivate_detector_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
    Json(input): Json<DeactivatePolicyReleaseRequest>,
) -> AppResult<Json<domainry_guard_sdk::DetectorRelease>> {
    authorize(&state, &headers, Operation::Detector)?;
    state
        .service
        .set_detector_release_active(&release_id, false, 0, &input.actor_id)?
        .map(Json)
        .ok_or_else(|| {
            AppError::not_found(
                "guard.detector_release_not_found",
                "Detector release was not found",
            )
        })
}

fn authorize(state: &AppState, headers: &HeaderMap, operation: Operation) -> AppResult<Principal> {
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    let principal = state.callers.authenticate(authorization).ok_or_else(|| {
        AppError::unauthorized("guard.unauthorized", "Service credential is invalid")
    })?;
    if !principal.allows(operation) {
        return Err(AppError::forbidden(
            "guard.operation_forbidden",
            format!(
                "Service caller {} cannot perform this operation",
                principal.caller_id
            ),
        ));
    }
    Ok(principal)
}

async fn security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

const fn default_limit() -> usize {
    50
}
