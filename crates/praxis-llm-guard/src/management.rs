use crate::auth::HumanOperation;
use anyhow::{Result, anyhow};
use praxis_protocol::{
    MANAGEMENT_ENDPOINT_SECURITY_CONTRACT_VERSION, ManagementAssurancePolicy,
    ManagementAuditPolicy, ManagementBodyPolicy, ManagementContentKind, ManagementCorsMode,
    ManagementCorsPolicy, ManagementCredentialMode, ManagementCsrfMode, ManagementEndpointKind,
    ManagementEndpointSecurityPolicy, ManagementFieldPolicy, ManagementHttpMethod,
    ManagementIdempotencyMode, ManagementPermission, ManagementRateLimitPolicy,
    ManagementSecurityApiSchema,
};
use std::collections::HashSet;

pub const BASE_PATH: &str = "/api/guard-management/v1";

pub const SIMULATION_EXECUTE: &str = "guard.simulation.execute";
pub const DECISION_READ: &str = "guard.decision.read";
pub const FINDING_LIST: &str = "guard.finding.list";
pub const FINDING_READ: &str = "guard.finding.read";
pub const FINDING_REVIEW: &str = "guard.finding.review";
pub const FEEDBACK_CREATE: &str = "guard.feedback.create";
pub const POLICY_CREATE: &str = "guard.policy_release.create";
pub const POLICY_LIST: &str = "guard.policy_release.list";
pub const POLICY_ACTIVATE: &str = "guard.policy_release.activate";
pub const POLICY_DEACTIVATE: &str = "guard.policy_release.deactivate";
pub const DETECTOR_CREATE: &str = "guard.detector_release.create";
pub const DETECTOR_LIST: &str = "guard.detector_release.list";
pub const DETECTOR_ACTIVATE: &str = "guard.detector_release.activate";
pub const DETECTOR_DEACTIVATE: &str = "guard.detector_release.deactivate";

const AUDIENCE: &str = "praxis-llm-guard";
const MINIMUM_ACR: &str = "identity.authenticated";

pub fn policies(origins: &HashSet<String>) -> Result<Vec<ManagementEndpointSecurityPolicy>> {
    let mut origins = origins.iter().cloned().collect::<Vec<_>>();
    origins.sort();
    let policies = vec![
        endpoint(
            EndpointDefinition {
                id: SIMULATION_EXECUTE,
                kind: ManagementEndpointKind::Action,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/conversation-messages/simulate"),
                operation: HumanOperation::Simulation,
                fields: simulation_fields(),
                maximum_bytes: 6 << 20,
                query: vec![],
                reauthorization_required: false,
                expected_version_required: false,
                success_event: "guard.simulation.completed",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: DECISION_READ,
                kind: ManagementEndpointKind::Read,
                method: ManagementHttpMethod::Get,
                path: format!("{BASE_PATH}/conversation-message-decisions/{{decision_id}}"),
                operation: HumanOperation::DecisionRead,
                fields: vec![],
                maximum_bytes: 0,
                query: vec![],
                reauthorization_required: false,
                expected_version_required: false,
                success_event: "guard.decision.read",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: FINDING_LIST,
                kind: ManagementEndpointKind::Read,
                method: ManagementHttpMethod::Get,
                path: format!("{BASE_PATH}/security-findings"),
                operation: HumanOperation::FindingRead,
                fields: vec![],
                maximum_bytes: 0,
                query: vec!["limit", "status"],
                reauthorization_required: false,
                expected_version_required: false,
                success_event: "guard.finding.listed",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: FINDING_READ,
                kind: ManagementEndpointKind::Read,
                method: ManagementHttpMethod::Get,
                path: format!("{BASE_PATH}/security-findings/{{finding_id}}"),
                operation: HumanOperation::FindingRead,
                fields: vec![],
                maximum_bytes: 0,
                query: vec![],
                reauthorization_required: false,
                expected_version_required: false,
                success_event: "guard.finding.read",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: FINDING_REVIEW,
                kind: ManagementEndpointKind::Write,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/security-findings/{{finding_id}}/review"),
                operation: HumanOperation::FindingReview,
                fields: review_fields(),
                maximum_bytes: 16 << 10,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: false,
                success_event: "guard.finding.reviewed",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: FEEDBACK_CREATE,
                kind: ManagementEndpointKind::Write,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/security-feedback"),
                operation: HumanOperation::FeedbackCreate,
                fields: feedback_fields(),
                maximum_bytes: 8 << 10,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: false,
                success_event: "guard.feedback.created",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: POLICY_CREATE,
                kind: ManagementEndpointKind::Write,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/policy-releases"),
                operation: HumanOperation::PolicyCreate,
                fields: create_policy_fields(),
                maximum_bytes: 16 << 10,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: false,
                success_event: "guard.policy_release.created",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: POLICY_LIST,
                kind: ManagementEndpointKind::Read,
                method: ManagementHttpMethod::Get,
                path: format!("{BASE_PATH}/policy-releases"),
                operation: HumanOperation::PolicyRead,
                fields: vec![],
                maximum_bytes: 0,
                query: vec![],
                reauthorization_required: false,
                expected_version_required: false,
                success_event: "guard.policy_release.listed",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: POLICY_ACTIVATE,
                kind: ManagementEndpointKind::Action,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/policy-releases/{{release_id}}/activate"),
                operation: HumanOperation::PolicyActivate,
                fields: vec![],
                maximum_bytes: 1 << 10,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: true,
                success_event: "guard.policy_release.activated",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: POLICY_DEACTIVATE,
                kind: ManagementEndpointKind::Action,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/policy-releases/{{release_id}}/deactivate"),
                operation: HumanOperation::PolicyDeactivate,
                fields: vec![],
                maximum_bytes: 0,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: true,
                success_event: "guard.policy_release.deactivated",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: DETECTOR_CREATE,
                kind: ManagementEndpointKind::Write,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/detector-releases"),
                operation: HumanOperation::DetectorCreate,
                fields: create_detector_fields(""),
                maximum_bytes: 6 << 20,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: false,
                success_event: "guard.detector_release.created",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: DETECTOR_LIST,
                kind: ManagementEndpointKind::Read,
                method: ManagementHttpMethod::Get,
                path: format!("{BASE_PATH}/detector-releases"),
                operation: HumanOperation::DetectorRead,
                fields: vec![],
                maximum_bytes: 0,
                query: vec![],
                reauthorization_required: false,
                expected_version_required: false,
                success_event: "guard.detector_release.listed",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: DETECTOR_ACTIVATE,
                kind: ManagementEndpointKind::Action,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/detector-releases/{{release_id}}/activate"),
                operation: HumanOperation::DetectorActivate,
                fields: vec![],
                maximum_bytes: 1 << 10,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: true,
                success_event: "guard.detector_release.activated",
            },
            &origins,
        ),
        endpoint(
            EndpointDefinition {
                id: DETECTOR_DEACTIVATE,
                kind: ManagementEndpointKind::Action,
                method: ManagementHttpMethod::Post,
                path: format!("{BASE_PATH}/detector-releases/{{release_id}}/deactivate"),
                operation: HumanOperation::DetectorDeactivate,
                fields: vec![],
                maximum_bytes: 0,
                query: vec![],
                reauthorization_required: true,
                expected_version_required: true,
                success_event: "guard.detector_release.deactivated",
            },
            &origins,
        ),
    ];
    ManagementSecurityApiSchema {
        policies: policies.clone(),
    }
    .validate()
    .map_err(|_| anyhow!("Guard management endpoint policies are invalid"))?;
    Ok(policies)
}

struct EndpointDefinition<'a> {
    id: &'a str,
    kind: ManagementEndpointKind,
    method: ManagementHttpMethod,
    path: String,
    operation: HumanOperation,
    fields: Vec<ManagementFieldPolicy>,
    maximum_bytes: u64,
    query: Vec<&'a str>,
    reauthorization_required: bool,
    expected_version_required: bool,
    success_event: &'a str,
}

fn endpoint(
    definition: EndpointDefinition<'_>,
    origins: &[String],
) -> ManagementEndpointSecurityPolicy {
    let permission = definition.operation.permission();
    let content_type = (definition.maximum_bytes > 0).then(|| "application/json".to_owned());
    ManagementEndpointSecurityPolicy {
        contract_version: MANAGEMENT_ENDPOINT_SECURITY_CONTRACT_VERSION.to_owned(),
        id: definition.id.to_owned(),
        kind: definition.kind,
        method: definition.method,
        path_pattern: definition.path,
        audience: AUDIENCE.to_owned(),
        exact_permission: ManagementPermission {
            resource: permission.resource.to_owned(),
            action: permission.action.to_owned(),
        },
        assurance: ManagementAssurancePolicy {
            minimum_acr: MINIMUM_ACR.to_owned(),
            required_amr: vec![],
            reauthorization_required: definition.reauthorization_required,
        },
        credential_mode: ManagementCredentialMode::BearerOnly,
        cors: ManagementCorsPolicy {
            mode: ManagementCorsMode::ExactOrigins,
            allow_credentials: false,
            allowed_origins: origins.to_vec(),
            require_origin: definition.method != ManagementHttpMethod::Get,
        },
        csrf: ManagementCsrfMode::NotApplicableBearerOnly,
        csrf_header_name: None,
        allowed_query_parameters: definition.query.into_iter().map(str::to_owned).collect(),
        body: ManagementBodyPolicy {
            maximum_bytes: definition.maximum_bytes,
            content_type,
            strict_json: definition.maximum_bytes > 0,
            dto_policy_id: format!("{}.v1", definition.id),
            fields: definition.fields,
        },
        idempotency: if definition.method == ManagementHttpMethod::Get {
            ManagementIdempotencyMode::NotApplicable
        } else {
            ManagementIdempotencyMode::Required
        },
        expected_version_required: definition.expected_version_required,
        rate_limit: ManagementRateLimitPolicy {
            maximum_requests: if definition.method == ManagementHttpMethod::Get {
                120
            } else {
                30
            },
            window_seconds: 60,
        },
        audit: ManagementAuditPolicy {
            success_event: definition.success_event.to_owned(),
            rejection_event: "guard.management.rejected".to_owned(),
        },
    }
}

fn review_fields() -> Vec<ManagementFieldPolicy> {
    vec![
        opaque("/contract_version", true, 1, 160),
        opaque("/idempotency_key", true, 1, 191),
        opaque("/finding_id", true, 1, 200),
        opaque("/session_id", true, 1, 200),
        opaque("/conversation_revision", true, 1, 256),
        opaque("/message_id", true, 1, 200),
        code("/message_digest", true, 64, 64),
        code("/attachment_digest", true, 64, 64),
        code("/context_digest", true, 64, 64),
        enumeration("/outcome", &["approve", "reject"]),
        enumeration(
            "/reason",
            &[
                "false_positive",
                "business_exception",
                "confirmed_threat",
                "insufficient_context",
            ],
        ),
    ]
}

fn feedback_fields() -> Vec<ManagementFieldPolicy> {
    vec![
        opaque("/contract_version", true, 1, 160),
        opaque("/idempotency_key", true, 1, 191),
        opaque("/decision_id", true, 1, 200),
        opaque("/session_id", true, 1, 200),
        opaque("/message_id", true, 1, 200),
        code("/message_digest", true, 64, 64),
        enumeration(
            "/kind",
            &["false_positive", "false_negative", "confirmed_threat"],
        ),
    ]
}

fn create_policy_fields() -> Vec<ManagementFieldPolicy> {
    let mut source = enumeration("/source", message_sources());
    source.required = false;
    let mut fields = vec![
        opaque("/policy_id", true, 1, 200),
        opaque("/organization_id", false, 1, 200),
        opaque("/role_key", false, 1, 200),
        source,
    ];
    add_dispositions(&mut fields, "/dispositions");
    fields
}

fn create_detector_fields(prefix: &str) -> Vec<ManagementFieldPolicy> {
    let mut source = enumeration(&format!("{prefix}/source"), message_sources());
    source.required = false;
    vec![
        opaque(&format!("{prefix}/detector_id"), true, 1, 200),
        opaque(&format!("{prefix}/organization_id"), false, 1, 200),
        opaque(&format!("{prefix}/role_key"), false, 1, 200),
        source,
        enumeration(&format!("{prefix}/aggregation"), &["max", "sum"]),
        opaque(&format!("{prefix}/rules/*/rule_id"), true, 1, 200),
        plain_text(&format!("{prefix}/rules/*/name"), true, 1, 512),
        plain_text(&format!("{prefix}/rules/*/category"), true, 1, 200),
        enumeration(
            &format!("{prefix}/rules/*/mode"),
            &["enforce", "shadow", "disabled"],
        ),
        query(&format!("{prefix}/rules/*/condition/**"), false, 0, 1 << 20),
    ]
}

fn simulation_fields() -> Vec<ManagementFieldPolicy> {
    let mut policy_source = enumeration("/policy/source", message_sources());
    policy_source.required = false;
    let mut detector_source = enumeration("/detector/source", message_sources());
    detector_source.required = false;
    let mut fields = vec![
        opaque("/contract_version", true, 1, 160),
        opaque("/scenario_id", true, 1, 200),
        opaque("/message/contract_version", true, 1, 160),
        opaque("/message/idempotency_key", true, 1, 191),
        enumeration("/message/source", message_sources()),
        opaque("/message/workspace_id", true, 1, 200),
        opaque("/message/session_id", true, 1, 200),
        opaque("/message/conversation_revision", true, 1, 256),
        opaque("/message/message_id", true, 1, 200),
        enumeration("/message/message_use", &["prompt", "steer"]),
        opaque("/message/run_id", true, 1, 200),
        code("/message/content", true, 0, 2 << 20),
        opaque("/message/attachments/*/id", true, 1, 200),
        plain_text("/message/attachments/*/media_type", true, 1, 200),
        code("/message/attachments/*/sha256", false, 0, 64),
        code("/message/attachments/*/text", false, 0, 2 << 20),
        opaque("/message/capabilities/*", false, 1, 200),
        opaque("/message/recent_messages/*/message_id", true, 1, 200),
        code("/message/recent_messages/*/content", true, 0, 2 << 20),
        opaque("/policy/contract_version", true, 1, 160),
        opaque("/policy/release_id", true, 1, 200),
        opaque("/policy/policy_id", true, 1, 200),
        opaque("/policy/organization_id", false, 1, 200),
        opaque("/policy/role_key", false, 1, 200),
        policy_source,
        opaque("/detector/contract_version", true, 1, 160),
        opaque("/detector/release_id", true, 1, 200),
        opaque("/detector/detector_id", true, 1, 200),
        opaque("/detector/organization_id", false, 1, 200),
        opaque("/detector/role_key", false, 1, 200),
        detector_source,
        enumeration("/detector/aggregation", &["max", "sum"]),
    ];
    add_dispositions(&mut fields, "/policy/dispositions");
    fields.extend(
        create_detector_fields("/detector")
            .into_iter()
            .filter(|field| {
                !matches!(
                    field.json_pointer.as_str(),
                    "/detector/detector_id"
                        | "/detector/organization_id"
                        | "/detector/role_key"
                        | "/detector/source"
                        | "/detector/aggregation"
                )
            }),
    );
    fields
}

fn add_dispositions(fields: &mut Vec<ManagementFieldPolicy>, prefix: &str) {
    for level in ["low", "medium", "high", "critical"] {
        fields.push(enumeration(
            &format!("{prefix}/{level}"),
            &[
                "allow",
                "block",
                "require_approval",
                "sanitize",
                "quarantine",
            ],
        ));
    }
}

const fn message_sources() -> &'static [&'static str] {
    &[
        "desktop",
        "web",
        "mobile",
        "agent",
        "automation",
        "integration",
        "api",
    ]
}

fn opaque(pointer: &str, required: bool, minimum: u64, maximum: u64) -> ManagementFieldPolicy {
    field(
        pointer,
        ManagementContentKind::OpaqueId,
        required,
        minimum,
        maximum,
    )
}

fn plain_text(pointer: &str, required: bool, minimum: u64, maximum: u64) -> ManagementFieldPolicy {
    field(
        pointer,
        ManagementContentKind::PlainText,
        required,
        minimum,
        maximum,
    )
}

fn code(pointer: &str, required: bool, minimum: u64, maximum: u64) -> ManagementFieldPolicy {
    field(
        pointer,
        ManagementContentKind::Code,
        required,
        minimum,
        maximum,
    )
}

fn query(pointer: &str, required: bool, minimum: u64, maximum: u64) -> ManagementFieldPolicy {
    field(
        pointer,
        ManagementContentKind::Query,
        required,
        minimum,
        maximum,
    )
}

fn enumeration(pointer: &str, values: &[&str]) -> ManagementFieldPolicy {
    let mut field = field(pointer, ManagementContentKind::Enum, true, 1, 64);
    field.allowed_values = values.iter().map(|value| (*value).to_owned()).collect();
    field
}

fn field(
    pointer: &str,
    kind: ManagementContentKind,
    required: bool,
    minimum: u64,
    maximum: u64,
) -> ManagementFieldPolicy {
    ManagementFieldPolicy {
        json_pointer: pointer.to_owned(),
        kind,
        required,
        minimum_bytes: minimum,
        maximum_bytes: maximum,
        allowed_values: vec![],
        allowed_schemes: vec![],
        allowed_origins: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_management_route_has_a_complete_formal_policy() {
        let values = policies(&HashSet::from(["https://console.example.test".to_owned()]))
            .expect("valid Guard management policies");
        assert_eq!(values.len(), 14);
        assert!(values.iter().all(|policy| {
            policy.credential_mode == ManagementCredentialMode::BearerOnly
                && policy.audience == AUDIENCE
                && !policy.exact_permission.resource.is_empty()
                && !policy.exact_permission.action.is_empty()
        }));
        assert!(
            values
                .iter()
                .filter(|policy| policy.method != ManagementHttpMethod::Get)
                .all(|policy| policy.cors.require_origin
                    && policy.idempotency == ManagementIdempotencyMode::Required)
        );
        let version_fenced = values
            .iter()
            .filter(|policy| policy.expected_version_required)
            .map(|policy| policy.id.as_str())
            .collect::<HashSet<_>>();
        assert_eq!(
            version_fenced,
            HashSet::from([
                POLICY_ACTIVATE,
                POLICY_DEACTIVATE,
                DETECTOR_ACTIVATE,
                DETECTOR_DEACTIVATE,
            ])
        );
    }

    #[test]
    fn detector_condition_is_query_while_human_labels_are_plain_text() {
        let values = policies(&HashSet::from(["https://console.example.test".to_owned()]))
            .expect("valid Guard management policies");
        let detector = values
            .iter()
            .find(|policy| policy.id == DETECTOR_CREATE)
            .expect("detector policy");
        assert!(detector.body.fields.iter().any(|field| {
            field.json_pointer == "/rules/*/condition/**"
                && field.kind == ManagementContentKind::Query
        }));
        assert!(detector.body.fields.iter().any(|field| {
            field.json_pointer == "/rules/*/name" && field.kind == ManagementContentKind::PlainText
        }));
    }
}
