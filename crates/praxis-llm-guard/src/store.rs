use crate::contract::{
    ConversationMessageDecision, HumanReview, SecurityFeedback, SecurityFinding,
};
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{path::Path, sync::Mutex};

pub struct Store {
    connection: Mutex<Connection>,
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
    pub active: bool,
    pub rollout_percentage: i32,
    pub activated_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct MonitoringSnapshot {
    pub decisions: u64,
    pub pending_findings: u64,
    pub reviews: u64,
    pub feedback: u64,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            bail!("Guard database path must be absolute");
        }
        let connection = Connection::open(path)
            .with_context(|| format!("open Guard database {}", path.display()))?;
        connection
            .execute_batch(SCHEMA)
            .context("initialize Guard database")?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn ready(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        connection.query_row("SELECT 1", [], |_| Ok(()))?;
        Ok(())
    }

    pub fn find_decision(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredDecision>> {
        self.query_decision(
            "SELECT tenant_id, idempotency_key, request_fingerprint, message_fingerprint, response_json, evidence_json, COALESCE(active_nonce, ''), expires_at FROM guard_decisions WHERE tenant_id = ?1 AND idempotency_key = ?2",
            params![tenant_id, idempotency_key],
        )
    }

    pub fn find_message_decision(
        &self,
        tenant_id: &str,
        session_id: &str,
        message_id: &str,
    ) -> Result<Option<StoredDecision>> {
        self.query_decision(
            "SELECT tenant_id, idempotency_key, request_fingerprint, message_fingerprint, response_json, evidence_json, COALESCE(active_nonce, ''), expires_at FROM guard_decisions WHERE tenant_id = ?1 AND session_id = ?2 AND message_id = ?3",
            params![tenant_id, session_id, message_id],
        )
    }

    fn query_decision<P: rusqlite::Params>(
        &self,
        sql: &str,
        values: P,
    ) -> Result<Option<StoredDecision>> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let stored = connection
            .query_row(sql, values, |row| {
                let evidence: Vec<u8> = row.get(5)?;
                let evidence = decode_column(&evidence, 5)?;
                Ok(StoredDecision {
                    tenant_id: row.get(0)?,
                    idempotency_key: row.get(1)?,
                    request_fingerprint: row.get(2)?,
                    message_fingerprint: row.get(3)?,
                    response_json: row.get(4)?,
                    evidence,
                    active_nonce: row.get(6)?,
                    expires_at: row.get(7)?,
                })
            })
            .optional()?;
        Ok(stored)
    }

    pub fn save_decision(&self, value: &StoredDecision) -> Result<()> {
        let evidence = serde_json::to_vec(&value.evidence)?;
        let mut connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO guard_decisions (tenant_id, idempotency_key, session_id, message_id, finding_id, request_fingerprint, message_fingerprint, response_json, evidence_json, active_nonce, expires_at, decided_at) VALUES (?1, ?2, ?3, ?4, NULLIF(?5, ''), ?6, ?7, ?8, ?9, NULLIF(?10, ''), ?11, ?12)",
            params![
                value.tenant_id,
                value.idempotency_key,
                value.evidence.session_id,
                value.evidence.message_id,
                value.evidence.finding_id,
                value.request_fingerprint,
                value.message_fingerprint,
                value.response_json,
                evidence,
                value.active_nonce,
                value.expires_at,
                value.evidence.decided_at,
            ],
        )?;
        if !value.active_nonce.is_empty() {
            transaction.execute(
                "INSERT INTO guard_admission_nonces (nonce, decision_id, expires_at) VALUES (?1, ?2, ?3)",
                params![value.active_nonce, value.evidence.decision_id, value.expires_at],
            )?;
        }
        append_audit(
            &transaction,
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
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn replace_decision_response(
        &self,
        stored: &StoredDecision,
        response_json: &[u8],
        evidence: &ConversationMessageDecision,
        nonce: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<bool> {
        let evidence_json = serde_json::to_vec(evidence)?;
        let mut connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let transaction = connection.transaction()?;
        if !stored.active_nonce.is_empty() {
            let consumed_at: Option<i64> = transaction
                .query_row(
                    "SELECT consumed_at FROM guard_admission_nonces WHERE nonce = ?1",
                    params![stored.active_nonce],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            if consumed_at.is_some() {
                return Ok(false);
            }
        }
        let updated = transaction.execute(
            "UPDATE guard_decisions SET response_json = ?1, evidence_json = ?2, active_nonce = ?3, expires_at = ?4 WHERE tenant_id = ?5 AND idempotency_key = ?6 AND request_fingerprint = ?7 AND response_json = ?8",
            params![
                response_json,
                evidence_json,
                nonce,
                expires_at,
                stored.tenant_id,
                stored.idempotency_key,
                stored.request_fingerprint,
                stored.response_json,
            ],
        )?;
        if updated != 1 {
            return Ok(false);
        }
        if !stored.active_nonce.is_empty() {
            transaction.execute(
                "UPDATE guard_admission_nonces SET revoked_at = ?1 WHERE nonce = ?2 AND consumed_at IS NULL AND revoked_at IS NULL",
                params![issued_at, stored.active_nonce],
            )?;
        }
        transaction.execute(
            "INSERT INTO guard_admission_nonces (nonce, decision_id, expires_at) VALUES (?1, ?2, ?3)",
            params![nonce, evidence.decision_id, expires_at],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn consume_admission(
        &self,
        nonce: &str,
        decision_id: &str,
        consumption_id: &str,
        expires_at: i64,
        consumed_at: i64,
    ) -> Result<(ConsumptionStatus, i64)> {
        let mut connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let transaction = connection.transaction()?;
        let stored = transaction
            .query_row(
                "SELECT decision_id, expires_at, consumption_id, consumed_at, revoked_at FROM guard_admission_nonces WHERE nonce = ?1",
                params![nonce],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<String>>(2)?, row.get::<_, Option<i64>>(3)?, row.get::<_, Option<i64>>(4)?)),
            )
            .optional()?;
        let Some((
            stored_decision,
            stored_expiry,
            stored_consumption,
            stored_consumed_at,
            revoked_at,
        )) = stored
        else {
            return Ok((ConsumptionStatus::NotFound, 0));
        };
        if stored_decision != decision_id || stored_expiry != expires_at {
            return Ok((ConsumptionStatus::NotFound, 0));
        }
        if revoked_at.is_some() {
            return Ok((ConsumptionStatus::Revoked, 0));
        }
        if let Some(stored_consumed_at) = stored_consumed_at {
            if stored_consumption.as_deref() == Some(consumption_id) {
                return Ok((ConsumptionStatus::Consumed, stored_consumed_at));
            }
            return Ok((ConsumptionStatus::AlreadyUsed, 0));
        }
        if stored_expiry <= consumed_at {
            return Ok((ConsumptionStatus::Expired, 0));
        }
        let updated = transaction.execute(
            "UPDATE guard_admission_nonces SET consumption_id = ?1, consumed_at = ?2 WHERE nonce = ?3 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?2",
            params![consumption_id, consumed_at, nonce],
        )?;
        if updated != 1 {
            return Ok((ConsumptionStatus::AlreadyUsed, 0));
        }
        transaction.commit()?;
        Ok((ConsumptionStatus::Consumed, consumed_at))
    }

    pub fn decision(&self, decision_id: &str) -> Result<Option<ConversationMessageDecision>> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let payload: Option<Vec<u8>> = connection
            .query_row(
                "SELECT evidence_json FROM guard_decisions WHERE json_extract(evidence_json, '$.decision_id') = ?1",
                params![decision_id],
                |row| row.get(0),
            )
            .optional()?;
        payload
            .map(|value| serde_json::from_slice(&value).map_err(Into::into))
            .transpose()
    }

    pub fn finding(&self, finding_id: &str) -> Result<Option<SecurityFinding>> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let payload: Option<Vec<u8>> = connection
            .query_row(
                "SELECT evidence_json FROM guard_decisions WHERE finding_id = ?1",
                params![finding_id],
                |row| row.get(0),
            )
            .optional()?;
        payload
            .map(|value| {
                serde_json::from_slice::<ConversationMessageDecision>(&value)
                    .map(finding_from_decision)
                    .map_err(Into::into)
            })
            .transpose()
    }

    pub fn list_findings(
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
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let total: i64 = connection.query_row(
            &format!("SELECT COUNT(*) FROM guard_decisions AS decision LEFT JOIN guard_reviews AS review ON review.finding_id = decision.finding_id WHERE decision.tenant_id = ?1 AND decision.finding_id IS NOT NULL AND {status_sql}"),
            params![tenant_id],
            |row| row.get(0),
        )?;
        let total = usize::try_from(total)?;
        let limit = i64::try_from(limit)?;
        let mut statement = connection.prepare(&format!(
            "SELECT decision.evidence_json, COALESCE(review.review_id, ''), COALESCE(review.outcome, ''), COALESCE(review.reason, ''), COALESCE(review.reviewed_at, 0) FROM guard_decisions AS decision LEFT JOIN guard_reviews AS review ON review.finding_id = decision.finding_id WHERE decision.tenant_id = ?1 AND decision.finding_id IS NOT NULL AND {status_sql} ORDER BY decision.decided_at DESC LIMIT ?2"
        ))?;
        let rows = statement.query_map(params![tenant_id, limit], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;
        let mut items = Vec::new();
        for row in rows {
            let (evidence, review_id, review_outcome, review_reason, reviewed_at) = row?;
            let evidence: ConversationMessageDecision = serde_json::from_slice(&evidence)?;
            items.push(FindingListItem {
                finding: finding_from_decision(evidence),
                review_status: if review_id.is_empty() {
                    "pending"
                } else {
                    "reviewed"
                },
                review_id,
                review_outcome,
                review_reason,
                reviewed_at,
            });
        }
        Ok(FindingList { total, items })
    }

    pub fn review_by_finding(&self, finding_id: &str) -> Result<Option<StoredReview>> {
        self.query_review("finding_id", finding_id)
    }

    pub fn review_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredReview>> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let row = connection
            .query_row(
                "SELECT request_fingerprint, response_json FROM guard_reviews WHERE tenant_id = ?1 AND idempotency_key = ?2",
                params![tenant_id, idempotency_key],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        decode_stored_review(row)
    }

    fn query_review(&self, field: &str, value: &str) -> Result<Option<StoredReview>> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let row = connection
            .query_row(
                &format!("SELECT request_fingerprint, response_json FROM guard_reviews WHERE {field} = ?1"),
                params![value],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        decode_stored_review(row)
    }

    pub fn save_review(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        fingerprint: &str,
        review: &HumanReview,
    ) -> Result<()> {
        let response = serde_json::to_vec(review)?;
        let outcome = serde_json::to_value(review.outcome)?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let reason = serde_json::to_value(review.reason)?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let mut connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO guard_reviews (review_id, tenant_id, idempotency_key, request_fingerprint, finding_id, decision_id, outcome, reason, actor_id, response_json, reviewed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![review.review_id, tenant_id, idempotency_key, fingerprint, review.finding_id, review.decision_id, outcome, reason, review.actor_id, response, review.reviewed_at],
        )?;
        append_audit(
            &transaction,
            AuditEvent {
                tenant_id,
                actor_id: &review.actor_id,
                action: "finding.reviewed",
                resource_type: "security_finding",
                resource_id: &review.finding_id,
                details: serde_json::json!({"outcome": outcome, "reason": reason}),
                occurred_at: review.reviewed_at,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn feedback_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredFeedback>> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let row = connection
            .query_row(
                "SELECT request_fingerprint, response_json FROM guard_feedback WHERE tenant_id = ?1 AND idempotency_key = ?2",
                params![tenant_id, idempotency_key],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        row.map(|(fingerprint, response)| {
            Ok(StoredFeedback {
                fingerprint,
                response: serde_json::from_slice(&response)?,
            })
        })
        .transpose()
    }

    pub fn save_feedback(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        fingerprint: &str,
        feedback: &SecurityFeedback,
    ) -> Result<()> {
        let response = serde_json::to_vec(feedback)?;
        let kind = serde_json::to_value(feedback.kind)?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let mut connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO guard_feedback (feedback_id, tenant_id, idempotency_key, request_fingerprint, decision_id, kind, actor_id, response_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![feedback.feedback_id, tenant_id, idempotency_key, fingerprint, feedback.decision_id, kind, feedback.actor_id, response, feedback.created_at],
        )?;
        append_audit(
            &transaction,
            AuditEvent {
                tenant_id,
                actor_id: &feedback.actor_id,
                action: "security_feedback.created",
                resource_type: "conversation_message_decision",
                resource_id: &feedback.decision_id,
                details: serde_json::json!({"kind": kind}),
                occurred_at: feedback.created_at,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn insert_release<T: Serialize>(
        &self,
        kind: &str,
        release_id: &str,
        tenant_id: &str,
        payload: &T,
        actor_id: &str,
        created_at: i64,
    ) -> Result<()> {
        let table = release_table(kind)?;
        let payload = serde_json::to_vec(payload)?;
        let mut connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let transaction = connection.transaction()?;
        transaction.execute(
            &format!("INSERT INTO {table} (release_id, tenant_id, payload_json, created_at) VALUES (?1, ?2, ?3, ?4)"),
            params![release_id, tenant_id, payload, created_at],
        )?;
        let action = format!("{kind}.created");
        append_audit(
            &transaction,
            AuditEvent {
                tenant_id,
                actor_id,
                action: &action,
                resource_type: kind,
                resource_id: release_id,
                details: serde_json::json!({}),
                occurred_at: created_at,
            },
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn release<T: DeserializeOwned>(
        &self,
        kind: &str,
        tenant_id: &str,
        release_id: &str,
    ) -> Result<Option<StoredRelease<T>>> {
        let table = release_table(kind)?;
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let row = connection
            .query_row(
                &format!("SELECT payload_json, active, rollout_percentage, COALESCE(activated_at, 0) FROM {table} WHERE tenant_id = ?1 AND release_id = ?2"),
                params![tenant_id, release_id],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, bool>(1)?, row.get::<_, i32>(2)?, row.get::<_, i64>(3)?)),
            )
            .optional()?;
        row.map(decode_release).transpose()
    }

    pub fn list_releases<T: DeserializeOwned>(
        &self,
        kind: &str,
        tenant_id: &str,
        active_only: bool,
    ) -> Result<Vec<StoredRelease<T>>> {
        let table = release_table(kind)?;
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let mut statement = connection.prepare(&format!("SELECT payload_json, active, rollout_percentage, COALESCE(activated_at, 0) FROM {table} WHERE tenant_id = ?1 AND (?2 = 0 OR active = 1) ORDER BY created_at DESC"))?;
        let rows = statement.query_map(params![tenant_id, active_only], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, i32>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut releases = Vec::new();
        for row in rows {
            releases.push(decode_release(row?)?);
        }
        Ok(releases)
    }

    pub fn set_release_active<T: DeserializeOwned>(
        &self,
        kind: &str,
        tenant_id: &str,
        release_id: &str,
        active: bool,
        rollout_percentage: i32,
        actor_id: &str,
        occurred_at: i64,
    ) -> Result<Option<StoredRelease<T>>> {
        let table = release_table(kind)?;
        let mut connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let transaction = connection.transaction()?;
        let updated = transaction.execute(
            &format!("UPDATE {table} SET active = ?1, rollout_percentage = ?2, activated_at = CASE WHEN ?1 = 1 THEN ?3 ELSE NULL END WHERE tenant_id = ?4 AND release_id = ?5"),
            params![active, rollout_percentage, occurred_at, tenant_id, release_id],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let payload: Vec<u8> = transaction.query_row(
            &format!("SELECT payload_json FROM {table} WHERE tenant_id = ?1 AND release_id = ?2"),
            params![tenant_id, release_id],
            |row| row.get(0),
        )?;
        let action = if active {
            format!("{kind}.activated")
        } else {
            format!("{kind}.deactivated")
        };
        append_audit(
            &transaction,
            AuditEvent {
                tenant_id,
                actor_id,
                action: &action,
                resource_type: kind,
                resource_id: release_id,
                details: serde_json::json!({"rollout_percentage": rollout_percentage}),
                occurred_at,
            },
        )?;
        transaction.commit()?;
        Ok(Some(StoredRelease {
            payload: serde_json::from_slice(&payload)?,
            active,
            rollout_percentage,
            activated_at: if active { occurred_at } else { 0 },
        }))
    }

    pub fn monitoring_snapshot(&self) -> Result<MonitoringSnapshot> {
        let connection = self
            .connection
            .lock()
            .expect("Guard database mutex poisoned");
        let pending_findings: i64 = connection.query_row("SELECT COUNT(*) FROM guard_decisions AS decision LEFT JOIN guard_reviews AS review ON review.finding_id = decision.finding_id WHERE decision.finding_id IS NOT NULL AND review.review_id IS NULL", [], |row| row.get(0))?;
        Ok(MonitoringSnapshot {
            decisions: count(&connection, "guard_decisions")?,
            pending_findings: u64::try_from(pending_findings)?,
            reviews: count(&connection, "guard_reviews")?,
            feedback: count(&connection, "guard_feedback")?,
        })
    }
}

fn decode_stored_review(row: Option<(String, Vec<u8>)>) -> Result<Option<StoredReview>> {
    row.map(|(fingerprint, response)| {
        Ok(StoredReview {
            fingerprint,
            response: serde_json::from_slice(&response)?,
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

fn decode_release<T: DeserializeOwned>(
    (payload, active, rollout_percentage, activated_at): (Vec<u8>, bool, i32, i64),
) -> Result<StoredRelease<T>> {
    Ok(StoredRelease {
        payload: serde_json::from_slice(&payload)?,
        active,
        rollout_percentage,
        activated_at,
    })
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

fn append_audit(transaction: &rusqlite::Transaction<'_>, event: AuditEvent<'_>) -> Result<()> {
    transaction.execute(
        "INSERT INTO guard_audit_events (event_id, tenant_id, actor_id, action, resource_type, resource_id, details_json, occurred_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![new_id("audit")?, event.tenant_id, event.actor_id, event.action, event.resource_type, event.resource_id, serde_json::to_vec(&event.details)?, event.occurred_at],
    )?;
    Ok(())
}

fn new_id(prefix: &str) -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).context("generate Guard identifier")?;
    Ok(format!("{prefix}_{}", hex::encode(bytes)))
}

fn count(connection: &Connection, table: &str) -> Result<u64> {
    let count: i64 = connection.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })?;
    Ok(u64::try_from(count)?)
}

fn decode_column<T: DeserializeOwned>(payload: &[u8], index: usize) -> rusqlite::Result<T> {
    serde_json::from_slice(payload).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Blob,
            Box::new(error),
        )
    })
}

const fn is_zero(value: &i64) -> bool {
    *value == 0
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS guard_decisions (
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  session_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  finding_id TEXT UNIQUE,
  request_fingerprint TEXT NOT NULL,
  message_fingerprint TEXT NOT NULL,
  response_json BLOB NOT NULL,
  evidence_json BLOB NOT NULL,
  active_nonce TEXT,
  expires_at INTEGER NOT NULL DEFAULT 0,
  decided_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, idempotency_key),
  UNIQUE (tenant_id, session_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_guard_decisions_findings ON guard_decisions (tenant_id, decided_at DESC) WHERE finding_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS guard_admission_nonces (
  nonce TEXT PRIMARY KEY,
  decision_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumption_id TEXT,
  consumed_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_guard_admission_expiry ON guard_admission_nonces (expires_at);
CREATE TABLE IF NOT EXISTS guard_reviews (
  review_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  finding_id TEXT NOT NULL UNIQUE,
  decision_id TEXT NOT NULL,
  outcome TEXT NOT NULL,
  reason TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  response_json BLOB NOT NULL,
  reviewed_at INTEGER NOT NULL,
  UNIQUE (tenant_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS guard_feedback (
  feedback_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  decision_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  response_json BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (tenant_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS guard_policy_releases (
  release_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  payload_json BLOB NOT NULL,
  active INTEGER NOT NULL DEFAULT 0,
  rollout_percentage INTEGER NOT NULL DEFAULT 0,
  activated_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_guard_policy_tenant ON guard_policy_releases (tenant_id, active, created_at DESC);
CREATE TABLE IF NOT EXISTS guard_detector_releases (
  release_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  payload_json BLOB NOT NULL,
  active INTEGER NOT NULL DEFAULT 0,
  rollout_percentage INTEGER NOT NULL DEFAULT 0,
  activated_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_guard_detector_tenant ON guard_detector_releases (tenant_id, active, created_at DESC);
CREATE TABLE IF NOT EXISTS guard_audit_events (
  event_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  details_json BLOB NOT NULL,
  occurred_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_guard_audit_tenant_time ON guard_audit_events (tenant_id, occurred_at DESC);
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestRelease {
        name: String,
    }

    fn test_store(name: &str) -> (std::path::PathBuf, Store) {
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
        let store = Store::open(&directory.join("guard.db")).unwrap();
        (directory, store)
    }

    #[test]
    fn release_read_and_activation_are_tenant_scoped() {
        let (directory, store) = test_store("release-tenant");
        store
            .insert_release(
                "policy_release",
                "release-1",
                "tenant-a",
                &TestRelease {
                    name: "policy-a".to_owned(),
                },
                "user-admin",
                1_765_000_000_000,
            )
            .unwrap();

        assert!(
            store
                .release::<TestRelease>("policy_release", "tenant-b", "release-1")
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .set_release_active::<TestRelease>(
                    "policy_release",
                    "tenant-b",
                    "release-1",
                    true,
                    100,
                    "user-attacker",
                    1_765_000_000_100,
                )
                .unwrap()
                .is_none()
        );

        let release = store
            .release::<TestRelease>("policy_release", "tenant-a", "release-1")
            .unwrap()
            .unwrap();
        assert_eq!(release.payload.name, "policy-a");
        assert!(!release.active);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
