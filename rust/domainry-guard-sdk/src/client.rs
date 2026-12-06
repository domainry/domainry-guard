use crate::{
    ActivatePolicyReleaseRequest, AdmissionClaims, AdmissionConsumption, AdmissionExpectation,
    AdmissionVerifier, CONTRACT_VERSION, ConsumeAdmissionRequest, ConversationMessageDecision,
    CreateDetectorReleaseRequest, CreatePolicyReleaseRequest, CreateSecurityFeedbackRequest,
    CurrentKeyResponse, DeactivatePolicyReleaseRequest, DetectorRelease, DetectorReleaseList,
    Error, ErrorResponse, EvaluateConversationMessageRequest, EvaluateConversationMessageResponse,
    HumanReview, PolicyRelease, PolicyReleaseList, Result, ReviewFindingRequest, SecurityFeedback,
    SecurityFinding,
};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AdmittedConversationMessage {
    pub decision: EvaluateConversationMessageResponse,
    pub claims: AdmissionClaims,
}

#[derive(Debug, Clone)]
pub struct GuardClient {
    endpoint: String,
    token: String,
    http: reqwest::Client,
}

impl GuardClient {
    pub fn new(endpoint: impl Into<String>, token: impl Into<String>) -> Result<Self> {
        let endpoint = endpoint.into().trim().trim_end_matches('/').to_owned();
        let token = token.into().trim().to_owned();
        if endpoint.is_empty() || token.is_empty() {
            return Err(Error::InvalidClaims(
                "Guard endpoint and service token are required".to_owned(),
            ));
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            endpoint,
            token,
            http,
        })
    }

    pub async fn evaluate_conversation_message(
        &self,
        request: &EvaluateConversationMessageRequest,
    ) -> Result<EvaluateConversationMessageResponse> {
        self.send(
            self.http
                .post(format!(
                    "{}/v1/conversation-messages/evaluate",
                    self.endpoint
                ))
                .json(request),
        )
        .await
    }

    pub async fn current_key(&self) -> Result<CurrentKeyResponse> {
        self.send(
            self.http
                .get(format!("{}/v1/admission-keys/current", self.endpoint)),
        )
        .await
    }

    pub async fn admission_key(&self, key_id: &str) -> Result<CurrentKeyResponse> {
        self.send(self.http.get(format!(
            "{}/v1/admission-keys/{}",
            self.endpoint,
            encode_path_segment(key_id)
        )))
        .await
    }

    pub async fn consume_admission(
        &self,
        admission_token: &str,
        consumption_id: &str,
    ) -> Result<AdmissionConsumption> {
        self.send(
            self.http
                .post(format!("{}/v1/admissions/consume", self.endpoint))
                .json(&ConsumeAdmissionRequest {
                    admission_token: admission_token.to_owned(),
                    consumption_id: consumption_id.to_owned(),
                }),
        )
        .await
    }

    pub async fn decision(&self, decision_id: &str) -> Result<ConversationMessageDecision> {
        self.send(self.http.get(format!(
            "{}/v1/conversation-message-decisions/{}",
            self.endpoint,
            encode_path_segment(decision_id)
        )))
        .await
    }

    pub async fn finding(&self, finding_id: &str) -> Result<SecurityFinding> {
        self.send(self.http.get(format!(
            "{}/v1/security-findings/{}",
            self.endpoint,
            encode_path_segment(finding_id)
        )))
        .await
    }

    pub async fn review_finding(&self, input: &ReviewFindingRequest) -> Result<HumanReview> {
        self.send(
            self.http
                .post(format!(
                    "{}/v1/security-findings/{}/review",
                    self.endpoint,
                    encode_path_segment(&input.finding_id)
                ))
                .json(input),
        )
        .await
    }

    pub async fn create_security_feedback(
        &self,
        input: &CreateSecurityFeedbackRequest,
    ) -> Result<SecurityFeedback> {
        self.send(
            self.http
                .post(format!("{}/v1/security-feedback", self.endpoint))
                .json(input),
        )
        .await
    }

    pub async fn create_policy_release(
        &self,
        input: &CreatePolicyReleaseRequest,
    ) -> Result<PolicyRelease> {
        self.send(
            self.http
                .post(format!("{}/v1/policy-releases", self.endpoint))
                .json(input),
        )
        .await
    }

    pub async fn list_policy_releases(&self, tenant_id: &str) -> Result<PolicyReleaseList> {
        self.send(self.http.get(format!(
            "{}/v1/policy-releases?tenant_id={}",
            self.endpoint,
            encode_query_value(tenant_id)
        )))
        .await
    }

    pub async fn activate_policy_release(
        &self,
        release_id: &str,
        input: &ActivatePolicyReleaseRequest,
    ) -> Result<PolicyRelease> {
        self.send(
            self.http
                .post(format!(
                    "{}/v1/policy-releases/{}/activate",
                    self.endpoint,
                    encode_path_segment(release_id)
                ))
                .json(input),
        )
        .await
    }

    pub async fn deactivate_policy_release(
        &self,
        release_id: &str,
        input: &DeactivatePolicyReleaseRequest,
    ) -> Result<PolicyRelease> {
        self.send(
            self.http
                .post(format!(
                    "{}/v1/policy-releases/{}/deactivate",
                    self.endpoint,
                    encode_path_segment(release_id)
                ))
                .json(input),
        )
        .await
    }

    pub async fn create_detector_release(
        &self,
        input: &CreateDetectorReleaseRequest,
    ) -> Result<DetectorRelease> {
        self.send(
            self.http
                .post(format!("{}/v1/detector-releases", self.endpoint))
                .json(input),
        )
        .await
    }

    pub async fn list_detector_releases(&self, tenant_id: &str) -> Result<DetectorReleaseList> {
        self.send(self.http.get(format!(
            "{}/v1/detector-releases?tenant_id={}",
            self.endpoint,
            encode_query_value(tenant_id)
        )))
        .await
    }

    pub async fn activate_detector_release(
        &self,
        release_id: &str,
        input: &ActivatePolicyReleaseRequest,
    ) -> Result<DetectorRelease> {
        self.send(
            self.http
                .post(format!(
                    "{}/v1/detector-releases/{}/activate",
                    self.endpoint,
                    encode_path_segment(release_id)
                ))
                .json(input),
        )
        .await
    }

    pub async fn deactivate_detector_release(
        &self,
        release_id: &str,
        input: &DeactivatePolicyReleaseRequest,
    ) -> Result<DetectorRelease> {
        self.send(
            self.http
                .post(format!(
                    "{}/v1/detector-releases/{}/deactivate",
                    self.endpoint,
                    encode_path_segment(release_id)
                ))
                .json(input),
        )
        .await
    }

    pub async fn evaluate_and_verify(
        &self,
        request: &EvaluateConversationMessageRequest,
        verifier: &AdmissionVerifier,
        now_millis: i64,
    ) -> Result<AdmittedConversationMessage> {
        let decision = self.evaluate_conversation_message(request).await?;
        if decision.contract_version != CONTRACT_VERSION {
            return Err(Error::ResponseMismatch("contract version"));
        }
        if decision.message_digest != request.message_digest() {
            return Err(Error::ResponseMismatch("message digest"));
        }
        if decision.attachment_digest != request.attachment_digest() {
            return Err(Error::ResponseMismatch("attachment digest"));
        }
        if decision.context_digest != request.context_digest() {
            return Err(Error::ResponseMismatch("context digest"));
        }
        if decision.allowed_actions != decision.verdict.allowed_actions() {
            return Err(Error::ResponseMismatch("allowed actions"));
        }
        if !decision.verdict.admitted() {
            return Err(Error::Rejected {
                decision_id: decision.decision_id,
                finding_id: decision.finding_id,
                verdict: decision.verdict,
                risk_level: decision.risk_level,
                reason_codes: decision.reason_codes,
            });
        }
        if decision.admission_token.is_empty() {
            return Err(Error::ResponseMismatch("admission token"));
        }
        let expected = AdmissionExpectation {
            tenant_id: &request.tenant_id,
            organization_id: &request.organization_id,
            user_id: &request.user_id,
            role_key: &request.role_key,
            device_id: &request.device_id,
            source: request.source,
            session_id: &request.session_id,
            conversation_revision: &request.conversation_revision,
            message_id: &request.message_id,
            message_digest: &decision.message_digest,
            attachment_digest: &decision.attachment_digest,
            context_digest: &decision.context_digest,
        };
        let claims = verifier.verify(&decision.admission_token, &expected, now_millis)?;
        if claims.decision_id != decision.decision_id {
            return Err(Error::ResponseMismatch("decision id"));
        }
        if claims.verdict != decision.verdict {
            return Err(Error::ResponseMismatch("verdict"));
        }
        if claims.policy_revision != decision.policy_revision {
            return Err(Error::ResponseMismatch("policy revision"));
        }
        if claims.detector_release != decision.detector_release {
            return Err(Error::ResponseMismatch("detector release"));
        }
        if claims.expires_at != decision.expires_at {
            return Err(Error::ResponseMismatch("expiration"));
        }
        Ok(AdmittedConversationMessage { decision, claims })
    }

    async fn send<T: serde::de::DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T> {
        let response = request.bearer_auth(&self.token).send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response.json().await?);
        }
        let failure = response
            .json::<ErrorResponse>()
            .await
            .unwrap_or(ErrorResponse {
                code: "guard.response_invalid".to_owned(),
                message: "Guard returned an unreadable error response".to_owned(),
                request_id: String::new(),
                params: Default::default(),
            });
        Err(Error::Response {
            status,
            code: failure.code,
            message: failure.message,
        })
    }
}

fn encode_path_segment(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                vec![char::from(byte)]
            } else {
                format!("%{byte:02X}").chars().collect()
            }
        })
        .collect()
}

fn encode_query_value(value: &str) -> String {
    encode_path_segment(value).replace("%20", "+")
}
