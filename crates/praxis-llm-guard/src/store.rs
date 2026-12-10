use crate::{
    contract::{
        ConversationMessageDecision, EvaluateContextResponse, HumanReview, SecurityFeedback,
        SecurityFinding,
    },
    database::{DatabaseDialect, HostDatabase},
};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sqlx::{Any, AssertSqlSafe, Row, Transaction, any::AnyRow};

pub struct Store {
    database: HostDatabase,
}

#[derive(Debug, Clone)]
pub struct StoredDecision {
    pub tenant_id: String,
    pub idempotency_key: String,
    pub request_fingerprint: String,
    pub message_fingerprint: String,
    pub response_json: Vec<u8>,
    pub evidence: ConversationMessageDecision,
    pub active_nonce: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct StoredContextDecision {
    pub fingerprint: String,
    pub response: EvaluateContextResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumptionStatus {
    Consumed,
    AlreadyUsed,
    Expired,
    Revoked,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingStatus {
    All,
    Pending,
    Reviewed,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingList {
    pub total: usize,
    pub items: Vec<FindingListItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingListItem {
    #[serde(flatten)]
    pub finding: SecurityFinding,
    pub review_status: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub review_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub review_outcome: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub review_reason: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub reviewed_at: i64,
}

#[derive(Debug, Clone)]
pub struct StoredReview {
    pub fingerprint: String,
    pub response: HumanReview,
}

#[derive(Debug, Clone)]
pub struct StoredFeedback {
    pub fingerprint: String,
    pub response: SecurityFeedback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRelease<T> {
    pub payload: T,
    pub revision: i64,
    pub active: bool,
    pub rollout_percentage: i32,
    pub activated_at: i64,
}

pub struct ManagementWriteContext<'a> {
    pub user_id: &'a str,
    pub endpoint_policy: &'a str,
    pub idempotency_key_digest: &'a str,
    pub request_fingerprint: &'a str,
}

pub enum ManagementWriteResult<T> {
    Applied(T),
    Replayed(T),
    IdempotencyConflict,
    NotFound,
    VersionConflict,
}

pub struct ReleaseStateChange<'a> {
    pub active: bool,
    pub rollout_percentage: i32,
    pub expected_revision: i64,
    pub management: ManagementWriteContext<'a>,
    pub occurred_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct MonitoringSnapshot {
    pub decisions: u64,
    pub pending_findings: u64,
    pub reviews: u64,
    pub feedback: u64,
}

impl Store {
    pub const fn new(database: HostDatabase) -> Self {
        Self { database }
    }

    pub async fn ready(&self) -> Result<()> {
        self.database.ready().await
    }

    pub async fn find_decision(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredDecision>> {
        let sql = self.sql(
            "SELECT tenant_id, idempotency_key, request_fingerprint, message_fingerprint, response_json, evidence_json, COALESCE(active_nonce, ''), expires_at FROM guard_decisions WHERE tenant_id = ? AND idempotency_key = ?",
        );
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(idempotency_key)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        row.map(decode_decision).transpose()
    }

    pub async fn find_message_decision(
        &self,
        tenant_id: &str,
        session_id: &str,
        message_id: &str,
    ) -> Result<Option<StoredDecision>> {
        let sql = self.sql(
            "SELECT tenant_id, idempotency_key, request_fingerprint, message_fingerprint, response_json, evidence_json, COALESCE(active_nonce, ''), expires_at FROM guard_decisions WHERE tenant_id = ? AND session_id = ? AND message_id = ?",
        );
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(session_id)
                .bind(message_id)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        row.map(decode_decision).transpose()
    }

    pub async fn save_decision(&self, value: &StoredDecision) -> Result<()> {
        let response_json = json_bytes_text(&value.response_json)?;
        let evidence_json = json_text(&value.evidence)?;
        let finding_id = optional_text(&value.evidence.finding_id);
        let active_nonce = optional_text(&value.active_nonce);
        let mut transaction = database(self.database.pool().begin().await)?;
        let sql = self.sql(
            "INSERT INTO guard_decisions (tenant_id, idempotency_key, decision_id, session_id, message_id, finding_id, request_fingerprint, message_fingerprint, response_json, evidence_json, active_nonce, expires_at, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(&value.tenant_id)
                .bind(&value.idempotency_key)
                .bind(&value.evidence.decision_id)
                .bind(&value.evidence.session_id)
                .bind(&value.evidence.message_id)
                .bind(finding_id)
                .bind(&value.request_fingerprint)
                .bind(&value.message_fingerprint)
                .bind(response_json)
                .bind(evidence_json)
                .bind(active_nonce)
                .bind(value.expires_at)
                .bind(value.evidence.decided_at)
                .execute(&mut *transaction)
                .await,
        )?;
        if !value.active_nonce.is_empty() {
            let sql = self.sql(
                "INSERT INTO guard_admission_nonces (nonce, decision_id, expires_at) VALUES (?, ?, ?)",
            );
            database(
                sqlx::query(AssertSqlSafe(sql))
                    .bind(&value.active_nonce)
                    .bind(&value.evidence.decision_id)
                    .bind(value.expires_at)
                    .execute(&mut *transaction)
                    .await,
            )?;
        }
        append_audit(
            &mut transaction,
            self.database.dialect(),
            AuditEvent {
                tenant_id: &value.tenant_id,
                actor_id: "guard",
                action: "decision.created",
                resource_type: "conversation_message_decision",
                resource_id: &value.evidence.decision_id,
                details: serde_json::json!({
                    "verdict": value.evidence.verdict,
                    "risk_level": value.evidence.risk_level,
                    "policy_revision": value.evidence.policy_revision,
                    "detector_release": value.evidence.detector_release,
                }),
                occurred_at: value.evidence.decided_at,
            },
        )
        .await?;
        database(transaction.commit().await)
    }

    pub async fn context_decision(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredContextDecision>> {
        let sql = self.sql(
            "SELECT request_fingerprint, response_json FROM guard_context_decisions WHERE tenant_id = ? AND idempotency_key = ?",
        );
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(idempotency_key)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        row.map(|row| {
            let fingerprint: String = column(&row, 0)?;
            let response: String = column(&row, 1)?;
            Ok(StoredContextDecision {
                fingerprint,
                response: json_decode(&response)?,
            })
        })
        .transpose()
    }

    pub async fn save_context_decision(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        fingerprint: &str,
        response: &EvaluateContextResponse,
    ) -> Result<()> {
        let response_json = json_text(response)?;
        let source = enum_text(response.source)?;
        let verdict = enum_text(response.verdict)?;
        let risk_level = enum_text(response.risk_level)?;
        let mut transaction = database(self.database.pool().begin().await)?;
        let sql = self.sql(
            "INSERT INTO guard_context_decisions (decision_id, tenant_id, idempotency_key, request_fingerprint, context_id, source, context_digest, verdict, risk_level, response_json, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(&response.decision_id)
                .bind(tenant_id)
                .bind(idempotency_key)
                .bind(fingerprint)
                .bind(&response.context_id)
                .bind(source)
                .bind(&response.context_digest)
                .bind(verdict)
                .bind(risk_level)
                .bind(response_json)
                .bind(response.decided_at)
                .execute(&mut *transaction)
                .await,
        )?;
        append_audit(
            &mut transaction,
            self.database.dialect(),
            AuditEvent {
                tenant_id,
                actor_id: "guard",
                action: "context.decision_created",
                resource_type: "context_admission_decision",
                resource_id: &response.decision_id,
                details: serde_json::json!({
                    "source": response.source,
                    "verdict": response.verdict,
                    "risk_level": response.risk_level,
                    "policy_revision": response.policy_revision,
                    "detector_release": response.detector_release,
                }),
                occurred_at: response.decided_at,
            },
        )
        .await?;
        database(transaction.commit().await)
    }

    pub async fn replace_decision_response(
        &self,
        stored: &StoredDecision,
        response_json: &[u8],
        evidence: &ConversationMessageDecision,
        nonce: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<bool> {
        let next_response = json_bytes_text(response_json)?;
        let previous_response = json_bytes_text(&stored.response_json)?;
        let evidence_json = json_text(evidence)?;
        let mut transaction = database(self.database.pool().begin().await)?;
        if !stored.active_nonce.is_empty() {
            let sql = self.sql(
                "SELECT consumed_at FROM guard_admission_nonces WHERE nonce = ? AND decision_id = ?",
            );
            let consumed_at: Option<i64> = database(
                sqlx::query_scalar(AssertSqlSafe(sql))
                    .bind(&stored.active_nonce)
                    .bind(&stored.evidence.decision_id)
                    .fetch_optional(&mut *transaction)
                    .await,
            )?
            .flatten();
            if consumed_at.is_some() {
                database(transaction.rollback().await)?;
                return Ok(false);
            }
        }
        let sql = self.sql(
            "UPDATE guard_decisions SET response_json = ?, evidence_json = ?, active_nonce = ?, expires_at = ? WHERE tenant_id = ? AND idempotency_key = ? AND request_fingerprint = ? AND response_json = ?",
        );
        let updated = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(next_response)
                .bind(evidence_json)
                .bind(nonce)
                .bind(expires_at)
                .bind(&stored.tenant_id)
                .bind(&stored.idempotency_key)
                .bind(&stored.request_fingerprint)
                .bind(previous_response)
                .execute(&mut *transaction)
                .await,
        )?
        .rows_affected();
        if updated != 1 {
            database(transaction.rollback().await)?;
            return Ok(false);
        }
        if !stored.active_nonce.is_empty() {
            let sql = self.sql(
                "UPDATE guard_admission_nonces SET revoked_at = ? WHERE nonce = ? AND consumed_at IS NULL AND revoked_at IS NULL",
            );
            database(
                sqlx::query(AssertSqlSafe(sql))
                    .bind(issued_at)
                    .bind(&stored.active_nonce)
                    .execute(&mut *transaction)
                    .await,
            )?;
        }
        let sql = self.sql(
            "INSERT INTO guard_admission_nonces (nonce, decision_id, expires_at) VALUES (?, ?, ?)",
        );
        database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(nonce)
                .bind(&evidence.decision_id)
                .bind(expires_at)
                .execute(&mut *transaction)
                .await,
        )?;
        database(transaction.commit().await)?;
        Ok(true)
    }

    pub async fn consume_admission(
        &self,
        nonce: &str,
        decision_id: &str,
        consumption_id: &str,
        expires_at: i64,
        consumed_at: i64,
    ) -> Result<(ConsumptionStatus, i64)> {
        let mut transaction = database(self.database.pool().begin().await)?;
        let sql = self.sql(
            "UPDATE guard_admission_nonces SET consumption_id = ?, consumed_at = ? WHERE nonce = ? AND decision_id = ? AND expires_at = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?",
        );
        let updated = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(consumption_id)
                .bind(consumed_at)
                .bind(nonce)
                .bind(decision_id)
                .bind(expires_at)
                .bind(consumed_at)
                .execute(&mut *transaction)
                .await,
        )?
        .rows_affected();
        if updated == 1 {
            database(transaction.commit().await)?;
            return Ok((ConsumptionStatus::Consumed, consumed_at));
        }
        let sql = self.sql(
            "SELECT decision_id, expires_at, consumption_id, consumed_at, revoked_at FROM guard_admission_nonces WHERE nonce = ?",
        );
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(nonce)
                .fetch_optional(&mut *transaction)
                .await,
        )?;
        database(transaction.rollback().await)?;
        let Some(row) = row else {
            return Ok((ConsumptionStatus::NotFound, 0));
        };
        let stored_decision: String = column(&row, 0)?;
        let stored_expiry: i64 = column(&row, 1)?;
        let stored_consumption: Option<String> = column(&row, 2)?;
        let stored_consumed_at: Option<i64> = column(&row, 3)?;
        let revoked_at: Option<i64> = column(&row, 4)?;
        if stored_decision != decision_id || stored_expiry != expires_at {
            return Ok((ConsumptionStatus::NotFound, 0));
        }
        if revoked_at.is_some() {
            return Ok((ConsumptionStatus::Revoked, 0));
        }
        if let Some(value) = stored_consumed_at {
            if stored_consumption.as_deref() == Some(consumption_id) {
                return Ok((ConsumptionStatus::Consumed, value));
            }
            return Ok((ConsumptionStatus::AlreadyUsed, 0));
        }
        if stored_expiry <= consumed_at {
            return Ok((ConsumptionStatus::Expired, 0));
        }
        Ok((ConsumptionStatus::AlreadyUsed, 0))
    }

    pub async fn decision(
        &self,
        tenant_id: &str,
        decision_id: &str,
    ) -> Result<Option<ConversationMessageDecision>> {
        let sql = self.sql(
            "SELECT evidence_json FROM guard_decisions WHERE tenant_id = ? AND decision_id = ?",
        );
        let payload: Option<String> = database(
            sqlx::query_scalar(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(decision_id)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        payload.map(|value| json_decode(&value)).transpose()
    }

    pub async fn finding(
        &self,
        tenant_id: &str,
        finding_id: &str,
    ) -> Result<Option<SecurityFinding>> {
        let sql = self.sql(
            "SELECT evidence_json FROM guard_decisions WHERE tenant_id = ? AND finding_id = ?",
        );
        let payload: Option<String> = database(
            sqlx::query_scalar(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(finding_id)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        payload
            .map(|value| {
                json_decode::<ConversationMessageDecision>(&value).map(finding_from_decision)
            })
            .transpose()
    }

    pub async fn list_findings(
        &self,
        tenant_id: &str,
        status: FindingStatus,
        limit: usize,
    ) -> Result<FindingList> {
        let status_sql = match status {
            FindingStatus::All => "1 = 1",
            FindingStatus::Pending => "review.review_id IS NULL",
            FindingStatus::Reviewed => "review.review_id IS NOT NULL",
        };
        let count_sql = self.sql(&format!(
            "SELECT COUNT(*) FROM guard_decisions AS decision LEFT JOIN guard_reviews AS review ON review.tenant_id = decision.tenant_id AND review.finding_id = decision.finding_id WHERE decision.tenant_id = ? AND decision.finding_id IS NOT NULL AND {status_sql}"
        ));
        let total: i64 = database(
            sqlx::query_scalar(AssertSqlSafe(count_sql))
                .bind(tenant_id)
                .fetch_one(self.database.pool())
                .await,
        )?;
        let items_sql = self.sql(&format!(
            "SELECT decision.evidence_json, COALESCE(review.review_id, ''), COALESCE(review.outcome, ''), COALESCE(review.reason, ''), COALESCE(review.reviewed_at, 0) FROM guard_decisions AS decision LEFT JOIN guard_reviews AS review ON review.tenant_id = decision.tenant_id AND review.finding_id = decision.finding_id WHERE decision.tenant_id = ? AND decision.finding_id IS NOT NULL AND {status_sql} ORDER BY decision.decided_at DESC LIMIT ?"
        ));
        let rows = database(
            sqlx::query(AssertSqlSafe(items_sql))
                .bind(tenant_id)
                .bind(i64::try_from(limit)?)
                .fetch_all(self.database.pool())
                .await,
        )?;
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let evidence: String = column(&row, 0)?;
            let review_id: String = column(&row, 1)?;
            items.push(FindingListItem {
                finding: finding_from_decision(json_decode(&evidence)?),
                review_status: if review_id.is_empty() {
                    "pending"
                } else {
                    "reviewed"
                },
                review_id,
                review_outcome: column(&row, 2)?,
                review_reason: column(&row, 3)?,
                reviewed_at: column(&row, 4)?,
            });
        }
        Ok(FindingList {
            total: usize::try_from(total)?,
            items,
        })
    }

    pub async fn review_by_finding(
        &self,
        tenant_id: &str,
        finding_id: &str,
    ) -> Result<Option<StoredReview>> {
        let sql = self.sql(
            "SELECT request_fingerprint, response_json FROM guard_reviews WHERE tenant_id = ? AND finding_id = ?",
        );
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(finding_id)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        decode_stored_review(row)
    }

    pub async fn review_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredReview>> {
        let sql = self.sql(
            "SELECT request_fingerprint, response_json FROM guard_reviews WHERE tenant_id = ? AND idempotency_key = ?",
        );
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(idempotency_key)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        decode_stored_review(row)
    }

    pub async fn save_review(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        fingerprint: &str,
        review: &HumanReview,
    ) -> Result<()> {
        let response = json_text(review)?;
        let outcome = enum_text(review.outcome)?;
        let reason = enum_text(review.reason)?;
        let mut transaction = database(self.database.pool().begin().await)?;
        let sql = self.sql(
            "INSERT INTO guard_reviews (review_id, tenant_id, idempotency_key, request_fingerprint, finding_id, decision_id, outcome, reason, actor_id, response_json, reviewed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(&review.review_id)
                .bind(tenant_id)
                .bind(idempotency_key)
                .bind(fingerprint)
                .bind(&review.finding_id)
                .bind(&review.decision_id)
                .bind(&outcome)
                .bind(&reason)
                .bind(&review.actor_id)
                .bind(response)
                .bind(review.reviewed_at)
                .execute(&mut *transaction)
                .await,
        )?;
        append_audit(
            &mut transaction,
            self.database.dialect(),
            AuditEvent {
                tenant_id,
                actor_id: &review.actor_id,
                action: "finding.reviewed",
                resource_type: "security_finding",
                resource_id: &review.finding_id,
                details: serde_json::json!({"outcome": outcome, "reason": reason}),
                occurred_at: review.reviewed_at,
            },
        )
        .await?;
        database(transaction.commit().await)
    }

    pub async fn feedback_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredFeedback>> {
        let sql = self.sql(
            "SELECT request_fingerprint, response_json FROM guard_feedback WHERE tenant_id = ? AND idempotency_key = ?",
        );
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(idempotency_key)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        row.map(|row| {
            let response: String = column(&row, 1)?;
            Ok(StoredFeedback {
                fingerprint: column(&row, 0)?,
                response: json_decode(&response)?,
            })
        })
        .transpose()
    }

    pub async fn save_feedback(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        fingerprint: &str,
        feedback: &SecurityFeedback,
    ) -> Result<()> {
        let response = json_text(feedback)?;
        let kind = enum_text(feedback.kind)?;
        let mut transaction = database(self.database.pool().begin().await)?;
        let sql = self.sql(
            "INSERT INTO guard_feedback (feedback_id, tenant_id, idempotency_key, request_fingerprint, decision_id, kind, actor_id, response_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(&feedback.feedback_id)
                .bind(tenant_id)
                .bind(idempotency_key)
                .bind(fingerprint)
                .bind(&feedback.decision_id)
                .bind(&kind)
                .bind(&feedback.actor_id)
                .bind(response)
                .bind(feedback.created_at)
                .execute(&mut *transaction)
                .await,
        )?;
        append_audit(
            &mut transaction,
            self.database.dialect(),
            AuditEvent {
                tenant_id,
                actor_id: &feedback.actor_id,
                action: "security_feedback.created",
                resource_type: "conversation_message_decision",
                resource_id: &feedback.decision_id,
                details: serde_json::json!({"kind": kind}),
                occurred_at: feedback.created_at,
            },
        )
        .await?;
        database(transaction.commit().await)
    }

    pub async fn insert_release_idempotent<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        release_id: &str,
        tenant_id: &str,
        payload: &T,
        management: ManagementWriteContext<'_>,
        created_at: i64,
    ) -> Result<ManagementWriteResult<T>> {
        let table = release_table(kind)?;
        let payload = json_text(payload)?;
        let mut transaction = database(self.database.pool().begin().await)?;
        match reserve_management_receipt::<T>(
            &mut transaction,
            self.database.dialect(),
            tenant_id,
            &management,
            ManagementReceiptPayload {
                resource_type: kind,
                resource_id: release_id,
                response_json: &payload,
                created_at,
            },
        )
        .await?
        {
            ReceiptReservation::Reserved => {}
            ReceiptReservation::Replayed(response) => {
                database(transaction.commit().await)?;
                return Ok(ManagementWriteResult::Replayed(response));
            }
            ReceiptReservation::Conflict => {
                database(transaction.rollback().await)?;
                return Ok(ManagementWriteResult::IdempotencyConflict);
            }
        }
        let sql = self.sql(&format!(
            "INSERT INTO {table} (release_id, tenant_id, payload_json, created_at) VALUES (?, ?, ?, ?)"
        ));
        database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(release_id)
                .bind(tenant_id)
                .bind(&payload)
                .bind(created_at)
                .execute(&mut *transaction)
                .await,
        )?;
        let action = format!("{kind}.created");
        append_audit(
            &mut transaction,
            self.database.dialect(),
            AuditEvent {
                tenant_id,
                actor_id: management.user_id,
                action: &action,
                resource_type: kind,
                resource_id: release_id,
                details: serde_json::json!({}),
                occurred_at: created_at,
            },
        )
        .await?;
        database(transaction.commit().await)?;
        Ok(ManagementWriteResult::Applied(json_decode(&payload)?))
    }

    pub async fn release<T: DeserializeOwned>(
        &self,
        kind: &str,
        tenant_id: &str,
        release_id: &str,
    ) -> Result<Option<StoredRelease<T>>> {
        let table = release_table(kind)?;
        let sql = self.sql(&format!(
            "SELECT payload_json, revision, active, rollout_percentage, COALESCE(activated_at, 0) FROM {table} WHERE tenant_id = ? AND release_id = ?"
        ));
        let row = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(release_id)
                .fetch_optional(self.database.pool())
                .await,
        )?;
        row.map(decode_release).transpose()
    }

    pub async fn list_releases<T: DeserializeOwned>(
        &self,
        kind: &str,
        tenant_id: &str,
        active_only: bool,
    ) -> Result<Vec<StoredRelease<T>>> {
        let table = release_table(kind)?;
        let sql = self.sql(&format!(
            "SELECT payload_json, revision, active, rollout_percentage, COALESCE(activated_at, 0) FROM {table} WHERE tenant_id = ? AND (? = 0 OR active = 1) ORDER BY created_at DESC"
        ));
        let rows = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(if active_only { 1_i64 } else { 0_i64 })
                .fetch_all(self.database.pool())
                .await,
        )?;
        rows.into_iter().map(decode_release).collect()
    }

    pub async fn set_release_active_idempotent<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        tenant_id: &str,
        release_id: &str,
        change: ReleaseStateChange<'_>,
    ) -> Result<ManagementWriteResult<StoredRelease<T>>> {
        let table = release_table(kind)?;
        let mut transaction = database(self.database.pool().begin().await)?;
        if let Some(receipt) = load_management_receipt::<StoredRelease<T>>(
            &mut transaction,
            self.database.dialect(),
            tenant_id,
            &change.management,
        )
        .await?
        {
            database(transaction.commit().await)?;
            return Ok(
                if receipt.request_fingerprint == change.management.request_fingerprint {
                    ManagementWriteResult::Replayed(receipt.response)
                } else {
                    ManagementWriteResult::IdempotencyConflict
                },
            );
        }
        let select = self.database.dialect().render(&format!(
            "SELECT payload_json, revision, active, rollout_percentage, COALESCE(activated_at, 0) FROM {table} WHERE tenant_id = ? AND release_id = ?"
        ));
        let row = database(
            sqlx::query(AssertSqlSafe(select))
                .bind(tenant_id)
                .bind(release_id)
                .fetch_optional(&mut *transaction)
                .await,
        )?;
        let Some(row) = row else {
            database(transaction.rollback().await)?;
            return Ok(ManagementWriteResult::NotFound);
        };
        let stored = decode_release::<T>(row)?;
        if stored.revision != change.expected_revision {
            database(transaction.rollback().await)?;
            return Ok(ManagementWriteResult::VersionConflict);
        }
        let next_revision = stored
            .revision
            .checked_add(1)
            .filter(|_| stored.revision > 0)
            .ok_or_else(|| anyhow!("Guard release revision is invalid"))?;
        let active_value = if change.active { 1_i64 } else { 0_i64 };
        let activated_at = change.active.then_some(change.occurred_at);
        let response = StoredRelease {
            payload: stored.payload,
            revision: next_revision,
            active: change.active,
            rollout_percentage: change.rollout_percentage,
            activated_at: activated_at.unwrap_or_default(),
        };
        let response_json = json_text(&response)?;
        match reserve_management_receipt::<StoredRelease<T>>(
            &mut transaction,
            self.database.dialect(),
            tenant_id,
            &change.management,
            ManagementReceiptPayload {
                resource_type: kind,
                resource_id: release_id,
                response_json: &response_json,
                created_at: change.occurred_at,
            },
        )
        .await?
        {
            ReceiptReservation::Reserved => {}
            ReceiptReservation::Replayed(response) => {
                database(transaction.commit().await)?;
                return Ok(ManagementWriteResult::Replayed(response));
            }
            ReceiptReservation::Conflict => {
                database(transaction.rollback().await)?;
                return Ok(ManagementWriteResult::IdempotencyConflict);
            }
        }
        let sql = self.sql(&format!(
            "UPDATE {table} SET active = ?, rollout_percentage = ?, activated_at = ?, revision = ? WHERE tenant_id = ? AND release_id = ? AND revision = ?"
        ));
        let updated = database(
            sqlx::query(AssertSqlSafe(sql))
                .bind(active_value)
                .bind(i64::from(change.rollout_percentage))
                .bind(activated_at)
                .bind(response.revision)
                .bind(tenant_id)
                .bind(release_id)
                .bind(change.expected_revision)
                .execute(&mut *transaction)
                .await,
        )?
        .rows_affected();
        if updated == 0 {
            database(transaction.rollback().await)?;
            return Ok(ManagementWriteResult::VersionConflict);
        }
        let action = if change.active {
            format!("{kind}.activated")
        } else {
            format!("{kind}.deactivated")
        };
        append_audit(
            &mut transaction,
            self.database.dialect(),
            AuditEvent {
                tenant_id,
                actor_id: change.management.user_id,
                action: &action,
                resource_type: kind,
                resource_id: release_id,
                details: serde_json::json!({
                    "rollout_percentage": change.rollout_percentage,
                    "previous_revision": change.expected_revision,
                    "revision": response.revision,
                }),
                occurred_at: change.occurred_at,
            },
        )
        .await?;
        database(transaction.commit().await)?;
        Ok(ManagementWriteResult::Applied(response))
    }

    pub async fn monitoring_snapshot(&self) -> Result<MonitoringSnapshot> {
        let pending_findings: i64 = database(
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM guard_decisions AS decision LEFT JOIN guard_reviews AS review ON review.tenant_id = decision.tenant_id AND review.finding_id = decision.finding_id WHERE decision.finding_id IS NOT NULL AND review.review_id IS NULL",
            )
            .fetch_one(self.database.pool())
            .await,
        )?;
        Ok(MonitoringSnapshot {
            decisions: self.count("guard_decisions").await?,
            pending_findings: u64::try_from(pending_findings)?,
            reviews: self.count("guard_reviews").await?,
            feedback: self.count("guard_feedback").await?,
        })
    }

    async fn count(&self, table: &str) -> Result<u64> {
        let table = count_table(table)?;
        let count: i64 = database(
            sqlx::query_scalar(AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
                .fetch_one(self.database.pool())
                .await,
        )?;
        Ok(u64::try_from(count)?)
    }

    fn sql(&self, sql: &str) -> String {
        self.database.dialect().render(sql)
    }
}

fn decode_decision(row: AnyRow) -> Result<StoredDecision> {
    let response_json: String = column(&row, 4)?;
    let evidence_json: String = column(&row, 5)?;
    Ok(StoredDecision {
        tenant_id: column(&row, 0)?,
        idempotency_key: column(&row, 1)?,
        request_fingerprint: column(&row, 2)?,
        message_fingerprint: column(&row, 3)?,
        response_json: response_json.into_bytes(),
        evidence: json_decode(&evidence_json)?,
        active_nonce: column(&row, 6)?,
        expires_at: column(&row, 7)?,
    })
}

fn decode_stored_review(row: Option<AnyRow>) -> Result<Option<StoredReview>> {
    row.map(|row| {
        let response: String = column(&row, 1)?;
        Ok(StoredReview {
            fingerprint: column(&row, 0)?,
            response: json_decode(&response)?,
        })
    })
    .transpose()
}

fn decode_release<T: DeserializeOwned>(row: AnyRow) -> Result<StoredRelease<T>> {
    let payload: String = column(&row, 0)?;
    let active: i64 = column(&row, 2)?;
    let rollout_percentage: i64 = column(&row, 3)?;
    Ok(StoredRelease {
        payload: json_decode(&payload)?,
        revision: column(&row, 1)?,
        active: active == 1,
        rollout_percentage: i32::try_from(rollout_percentage)?,
        activated_at: column(&row, 4)?,
    })
}

struct StoredManagementReceipt<T> {
    receipt_id: String,
    request_fingerprint: String,
    response: T,
}

enum ReceiptReservation<T> {
    Reserved,
    Replayed(T),
    Conflict,
}

struct ManagementReceiptPayload<'a> {
    resource_type: &'a str,
    resource_id: &'a str,
    response_json: &'a str,
    created_at: i64,
}

async fn reserve_management_receipt<T: DeserializeOwned>(
    transaction: &mut Transaction<'_, Any>,
    dialect: DatabaseDialect,
    tenant_id: &str,
    management: &ManagementWriteContext<'_>,
    payload: ManagementReceiptPayload<'_>,
) -> Result<ReceiptReservation<T>> {
    let receipt_id = new_id("management_receipt")?;
    let insert = match dialect {
        DatabaseDialect::MySql => "INSERT INTO guard_management_operation_receipts (receipt_id, tenant_id, user_id, endpoint_policy, idempotency_key_digest, request_fingerprint, resource_type, resource_id, response_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE receipt_id = receipt_id".to_owned(),
        DatabaseDialect::Sqlite | DatabaseDialect::Postgres => dialect.render(
            "INSERT INTO guard_management_operation_receipts (receipt_id, tenant_id, user_id, endpoint_policy, idempotency_key_digest, request_fingerprint, resource_type, resource_id, response_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (tenant_id, user_id, endpoint_policy, idempotency_key_digest) DO NOTHING",
        ),
    };
    database(
        sqlx::query(AssertSqlSafe(insert))
            .bind(&receipt_id)
            .bind(tenant_id)
            .bind(management.user_id)
            .bind(management.endpoint_policy)
            .bind(management.idempotency_key_digest)
            .bind(management.request_fingerprint)
            .bind(payload.resource_type)
            .bind(payload.resource_id)
            .bind(payload.response_json)
            .bind(payload.created_at)
            .execute(&mut **transaction)
            .await,
    )?;
    let stored = load_management_receipt::<T>(transaction, dialect, tenant_id, management)
        .await?
        .ok_or_else(|| anyhow!("Guard management operation receipt is unavailable"))?;
    if stored.receipt_id == receipt_id {
        return Ok(ReceiptReservation::Reserved);
    }
    if stored.request_fingerprint == management.request_fingerprint {
        Ok(ReceiptReservation::Replayed(stored.response))
    } else {
        Ok(ReceiptReservation::Conflict)
    }
}

async fn load_management_receipt<T: DeserializeOwned>(
    transaction: &mut Transaction<'_, Any>,
    dialect: DatabaseDialect,
    tenant_id: &str,
    management: &ManagementWriteContext<'_>,
) -> Result<Option<StoredManagementReceipt<T>>> {
    let select = dialect.render(
        "SELECT receipt_id, request_fingerprint, response_json FROM guard_management_operation_receipts WHERE tenant_id = ? AND user_id = ? AND endpoint_policy = ? AND idempotency_key_digest = ?",
    );
    let row = database(
        sqlx::query(AssertSqlSafe(select))
            .bind(tenant_id)
            .bind(management.user_id)
            .bind(management.endpoint_policy)
            .bind(management.idempotency_key_digest)
            .fetch_optional(&mut **transaction)
            .await,
    )?;
    row.map(|row| {
        let response_json: String = column(&row, 2)?;
        Ok(StoredManagementReceipt {
            receipt_id: column(&row, 0)?,
            request_fingerprint: column(&row, 1)?,
            response: json_decode(&response_json)?,
        })
    })
    .transpose()
}

fn finding_from_decision(decision: ConversationMessageDecision) -> SecurityFinding {
    SecurityFinding {
        finding_id: decision.finding_id,
        decision_id: decision.decision_id,
        tenant_id: decision.tenant_id,
        organization_id: decision.organization_id,
        user_id: decision.user_id,
        role_key: decision.role_key,
        device_id: decision.device_id,
        source: decision.source,
        workspace_id: decision.workspace_id,
        session_id: decision.session_id,
        conversation_revision: decision.conversation_revision,
        message_id: decision.message_id,
        message_use: decision.message_use,
        run_id: decision.run_id,
        verdict: decision.verdict,
        risk_level: decision.risk_level,
        reason_codes: decision.reason_codes,
        allowed_actions: decision.allowed_actions,
        message_digest: decision.message_digest,
        canonical_message_digest: decision.canonical_message_digest,
        attachment_digest: decision.attachment_digest,
        context_digest: decision.context_digest,
        policy_revision: decision.policy_revision,
        detector_release: decision.detector_release,
        created_at: decision.decided_at,
    }
}

fn release_table(kind: &str) -> Result<&'static str> {
    match kind {
        "policy_release" => Ok("guard_policy_releases"),
        "detector_release" => Ok("guard_detector_releases"),
        _ => bail!("unknown Guard release kind"),
    }
}

fn count_table(table: &str) -> Result<&'static str> {
    match table {
        "guard_decisions" => Ok("guard_decisions"),
        "guard_reviews" => Ok("guard_reviews"),
        "guard_feedback" => Ok("guard_feedback"),
        _ => bail!("unknown Guard count table"),
    }
}

struct AuditEvent<'a> {
    tenant_id: &'a str,
    actor_id: &'a str,
    action: &'a str,
    resource_type: &'a str,
    resource_id: &'a str,
    details: serde_json::Value,
    occurred_at: i64,
}

async fn append_audit(
    transaction: &mut Transaction<'_, Any>,
    dialect: DatabaseDialect,
    event: AuditEvent<'_>,
) -> Result<()> {
    let sql = dialect.render(
        "INSERT INTO guard_audit_events (event_id, tenant_id, actor_id, action, resource_type, resource_id, details_json, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    database(
        sqlx::query(AssertSqlSafe(sql))
            .bind(new_id("audit")?)
            .bind(event.tenant_id)
            .bind(event.actor_id)
            .bind(event.action)
            .bind(event.resource_type)
            .bind(event.resource_id)
            .bind(json_text(&event.details)?)
            .bind(event.occurred_at)
            .execute(&mut **transaction)
            .await,
    )?;
    Ok(())
}

fn new_id(prefix: &str) -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).context("generate Guard identifier")?;
    Ok(format!("{prefix}_{}", hex::encode(bytes)))
}

fn optional_text(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

fn json_text<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(Into::into)
}

fn json_bytes_text(value: &[u8]) -> Result<String> {
    let value: serde_json::Value = serde_json::from_slice(value)?;
    json_text(&value)
}

fn json_decode<T: DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(Into::into)
}

fn enum_text<T: Serialize>(value: T) -> Result<String> {
    let value = serde_json::to_value(value)?;
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("Guard enum serialization is invalid"))
}

fn column<T>(row: &AnyRow, index: usize) -> Result<T>
where
    T: for<'decode> sqlx::Decode<'decode, Any> + sqlx::Type<Any>,
{
    database(row.try_get(index))
}

fn database<T, E>(result: std::result::Result<T, E>) -> Result<T>
where
    E: std::error::Error + Send + Sync + 'static,
{
    result.map_err(|_| anyhow!("Guard database operation failed"))
}

const fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::{DatabaseConfig, HostDatabase};
    use serde::Deserialize;
    use std::{
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestRelease {
        name: String,
    }

    async fn test_store(name: &str) -> (PathBuf, Store, sqlx::AnyPool) {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "praxis-llm-guard-store-{name}-{}-{suffix}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let database =
            HostDatabase::open(DatabaseConfig::sqlite_for_test(directory.join("guard.db")))
                .await
                .unwrap();
        let pool = database.pool().clone();
        (directory, Store::new(database), pool)
    }

    #[tokio::test]
    async fn release_read_and_activation_are_tenant_scoped() {
        let (directory, store, pool) = test_store("release-tenant").await;
        let idempotency_key_digest = "a".repeat(64);
        let request_fingerprint = "b".repeat(64);
        store
            .insert_release_idempotent(
                "policy_release",
                "release-1",
                "tenant-a",
                &TestRelease {
                    name: "policy-a".to_owned(),
                },
                ManagementWriteContext {
                    user_id: "user-admin",
                    endpoint_policy: "guard.policy_release.create",
                    idempotency_key_digest: &idempotency_key_digest,
                    request_fingerprint: &request_fingerprint,
                },
                1_765_000_000_000,
            )
            .await
            .unwrap();

        assert!(
            store
                .release::<TestRelease>("policy_release", "tenant-b", "release-1")
                .await
                .unwrap()
                .is_none()
        );
        let other_idempotency_key_digest = "c".repeat(64);
        let other_request_fingerprint = "d".repeat(64);
        assert!(matches!(
            store
                .set_release_active_idempotent::<TestRelease>(
                    "policy_release",
                    "tenant-b",
                    "release-1",
                    ReleaseStateChange {
                        active: true,
                        rollout_percentage: 100,
                        expected_revision: 1,
                        management: ManagementWriteContext {
                            user_id: "user-attacker",
                            endpoint_policy: "guard.policy_release.activate",
                            idempotency_key_digest: &other_idempotency_key_digest,
                            request_fingerprint: &other_request_fingerprint,
                        },
                        occurred_at: 1_765_000_000_100,
                    },
                )
                .await
                .unwrap(),
            ManagementWriteResult::NotFound
        ));

        let release = store
            .release::<TestRelease>("policy_release", "tenant-a", "release-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(release.payload.name, "policy-a");
        assert!(!release.active);
        drop(store);
        pool.close().await;
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn management_release_writes_are_idempotent_and_version_fenced() {
        let (directory, store, pool) = test_store("management-release").await;
        let create_key = "1".repeat(64);
        let create_fingerprint = "2".repeat(64);
        let create = || ManagementWriteContext {
            user_id: "user-admin",
            endpoint_policy: "guard.policy_release.create",
            idempotency_key_digest: &create_key,
            request_fingerprint: &create_fingerprint,
        };
        assert!(matches!(
            store
                .insert_release_idempotent(
                    "policy_release",
                    "release-original",
                    "tenant-a",
                    &TestRelease {
                        name: "original".to_owned(),
                    },
                    create(),
                    1_765_000_000_000,
                )
                .await
                .unwrap(),
            ManagementWriteResult::Applied(TestRelease { name }) if name == "original"
        ));
        assert!(matches!(
            store
                .insert_release_idempotent(
                    "policy_release",
                    "release-retry-generated-another-id",
                    "tenant-a",
                    &TestRelease {
                        name: "retry-generated-another-response".to_owned(),
                    },
                    create(),
                    1_765_000_000_100,
                )
                .await
                .unwrap(),
            ManagementWriteResult::Replayed(TestRelease { name }) if name == "original"
        ));
        let changed_fingerprint = "3".repeat(64);
        assert!(matches!(
            store
                .insert_release_idempotent(
                    "policy_release",
                    "release-conflict",
                    "tenant-a",
                    &TestRelease {
                        name: "changed".to_owned(),
                    },
                    ManagementWriteContext {
                        user_id: "user-admin",
                        endpoint_policy: "guard.policy_release.create",
                        idempotency_key_digest: &create_key,
                        request_fingerprint: &changed_fingerprint,
                    },
                    1_765_000_000_200,
                )
                .await
                .unwrap(),
            ManagementWriteResult::IdempotencyConflict
        ));

        let activate_key = "4".repeat(64);
        let activate_fingerprint = "5".repeat(64);
        let activate = || ReleaseStateChange {
            active: true,
            rollout_percentage: 100,
            expected_revision: 1,
            management: ManagementWriteContext {
                user_id: "user-admin",
                endpoint_policy: "guard.policy_release.activate",
                idempotency_key_digest: &activate_key,
                request_fingerprint: &activate_fingerprint,
            },
            occurred_at: 1_765_000_000_300,
        };
        assert!(matches!(
            store
                .set_release_active_idempotent::<TestRelease>(
                    "policy_release",
                    "tenant-a",
                    "release-original",
                    activate(),
                )
                .await
                .unwrap(),
            ManagementWriteResult::Applied(StoredRelease {
                revision: 2,
                active: true,
                ..
            })
        ));
        assert!(matches!(
            store
                .set_release_active_idempotent::<TestRelease>(
                    "policy_release",
                    "tenant-a",
                    "release-original",
                    activate(),
                )
                .await
                .unwrap(),
            ManagementWriteResult::Replayed(StoredRelease {
                revision: 2,
                active: true,
                ..
            })
        ));
        let stale_key = "6".repeat(64);
        let stale_fingerprint = "7".repeat(64);
        assert!(matches!(
            store
                .set_release_active_idempotent::<TestRelease>(
                    "policy_release",
                    "tenant-a",
                    "release-original",
                    ReleaseStateChange {
                        active: false,
                        rollout_percentage: 0,
                        expected_revision: 1,
                        management: ManagementWriteContext {
                            user_id: "user-admin",
                            endpoint_policy: "guard.policy_release.deactivate",
                            idempotency_key_digest: &stale_key,
                            request_fingerprint: &stale_fingerprint,
                        },
                        occurred_at: 1_765_000_000_400,
                    },
                )
                .await
                .unwrap(),
            ManagementWriteResult::VersionConflict
        ));
        assert!(
            store
                .release::<TestRelease>(
                    "policy_release",
                    "tenant-a",
                    "release-retry-generated-another-id",
                )
                .await
                .unwrap()
                .is_none()
        );

        drop(store);
        pool.close().await;
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn concurrent_admission_consumption_has_one_winner() {
        let (directory, store, pool) = test_store("consume-race").await;
        sqlx::query(
            "INSERT INTO guard_admission_nonces (nonce, decision_id, expires_at) VALUES (?, ?, ?)",
        )
        .bind("nonce-1")
        .bind("decision-1")
        .bind(2_000_000_000_000_i64)
        .execute(&pool)
        .await
        .unwrap();

        let (left, right) = tokio::join!(
            store.consume_admission(
                "nonce-1",
                "decision-1",
                "consumption-left",
                2_000_000_000_000,
                1_900_000_000_000,
            ),
            store.consume_admission(
                "nonce-1",
                "decision-1",
                "consumption-right",
                2_000_000_000_000,
                1_900_000_000_001,
            )
        );
        let statuses = [left.unwrap().0, right.unwrap().0];
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == ConsumptionStatus::Consumed)
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == ConsumptionStatus::AlreadyUsed)
                .count(),
            1
        );
        drop(store);
        pool.close().await;
        std::fs::remove_dir_all(directory).unwrap();
    }
}
