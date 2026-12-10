use crate::{
    auth::HumanPrincipal,
    database::{DatabaseDialect, HostDatabase},
};
use anyhow::{Result, anyhow, bail};
use praxis_protocol::management_axum::{
    ManagementPrincipalFacts, ManagementRejectionEvent, ManagementRejectionObserver,
};
use praxis_protocol::{ManagementEndpointSecurityPolicy, ManagementHttpMethod};
use sqlx::{Any, AssertSqlSafe, Row, Transaction};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAXIMUM_CAS_ATTEMPTS: usize = 8;
const MAXIMUM_SECURITY_EVENTS_PER_MINUTE: usize = 512;

#[derive(Clone)]
pub struct ManagementSecurity {
    database: HostDatabase,
    sampler: Arc<Mutex<SecurityEventSampler>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after: Duration,
}

impl ManagementSecurity {
    pub fn new(database: HostDatabase) -> Self {
        Self {
            database,
            sampler: Arc::new(Mutex::new(SecurityEventSampler::new())),
        }
    }

    pub async fn allow(
        &self,
        principal: &HumanPrincipal,
        policy: &ManagementEndpointSecurityPolicy,
    ) -> Result<RateLimitDecision> {
        if principal.tenant_id.is_empty()
            || principal.user_id.is_empty()
            || policy.id.is_empty()
            || policy.rate_limit.maximum_requests == 0
            || policy.rate_limit.window_seconds == 0
        {
            bail!("Guard management rate limit request is invalid");
        }
        for _ in 0..MAXIMUM_CAS_ATTEMPTS {
            match self.allow_once(principal, policy).await? {
                Some(decision) => return Ok(decision),
                None => continue,
            }
        }
        bail!("Guard management rate limit concurrency exceeded")
    }

    pub async fn record_handler_rejection(
        &self,
        principal: &HumanPrincipal,
        policy: &ManagementEndpointSecurityPolicy,
        reason: &str,
        origin_digest: &str,
    ) -> Result<()> {
        self.record_event(ManagementRejectionEvent {
            policy_id: policy.id.clone(),
            audit_event: policy.audit.rejection_event.clone(),
            method: method_name(policy.method).to_owned(),
            reason: reason.to_owned(),
            origin_digest: origin_digest.to_owned(),
            principal: ManagementPrincipalFacts {
                tenant_id: principal.tenant_id.clone(),
                user_id: principal.user_id.clone(),
                authorization_revision: principal.authorization_revision.clone(),
            },
        })
        .await
    }

    pub async fn record_unattributed_handler_rejection(
        &self,
        policy: &ManagementEndpointSecurityPolicy,
        reason: &str,
        origin_digest: &str,
    ) -> Result<()> {
        self.record_event(ManagementRejectionEvent {
            policy_id: policy.id.clone(),
            audit_event: policy.audit.rejection_event.clone(),
            method: method_name(policy.method).to_owned(),
            reason: reason.to_owned(),
            origin_digest: origin_digest.to_owned(),
            principal: ManagementPrincipalFacts::default(),
        })
        .await
    }

    async fn allow_once(
        &self,
        principal: &HumanPrincipal,
        policy: &ManagementEndpointSecurityPolicy,
    ) -> Result<Option<RateLimitDecision>> {
        let mut transaction = self
            .database
            .pool()
            .begin()
            .await
            .map_err(|_| anyhow!("Guard management rate limit transaction failed"))?;
        let now = database_now_millis(self.database.dialect(), &mut transaction).await?;
        let window_millis = i64::try_from(policy.rate_limit.window_seconds)
            .map_err(|_| anyhow!("Guard management rate limit window is invalid"))?
            .checked_mul(1_000)
            .ok_or_else(|| anyhow!("Guard management rate limit window is invalid"))?;
        let maximum_requests = i64::try_from(policy.rate_limit.maximum_requests)
            .map_err(|_| anyhow!("Guard management rate limit request count is invalid"))?;
        let window_started_at = now / window_millis * window_millis;
        self.ensure_bucket(
            &mut transaction,
            principal,
            &policy.id,
            window_started_at,
            now,
        )
        .await?;
        let select = self.database.dialect().render(
            "SELECT window_started_at_ms, request_count, revision FROM guard_management_rate_limit_buckets WHERE tenant_id = ? AND user_id = ? AND endpoint_policy = ?",
        );
        let row = sqlx::query(AssertSqlSafe(select))
            .bind(&principal.tenant_id)
            .bind(&principal.user_id)
            .bind(&policy.id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| anyhow!("Guard management rate limit state read failed"))?;
        let Some(row) = row else {
            transaction.rollback().await.ok();
            return Ok(None);
        };
        let stored_window: i64 = row
            .try_get(0)
            .map_err(|_| anyhow!("Guard management rate limit state is invalid"))?;
        let mut count: i64 = row
            .try_get(1)
            .map_err(|_| anyhow!("Guard management rate limit state is invalid"))?;
        let revision: i64 = row
            .try_get(2)
            .map_err(|_| anyhow!("Guard management rate limit state is invalid"))?;
        if stored_window > window_started_at || count < 0 || revision < 1 {
            bail!("Guard management rate limit state is invalid");
        }
        if stored_window < window_started_at {
            count = 0;
        }
        if count >= maximum_requests {
            transaction
                .commit()
                .await
                .map_err(|_| anyhow!("Guard management rate limit transaction failed"))?;
            let retry_millis = window_started_at
                .saturating_add(window_millis)
                .saturating_sub(now)
                .max(1);
            return Ok(Some(RateLimitDecision {
                allowed: false,
                retry_after: Duration::from_millis(retry_millis as u64),
            }));
        }
        let update = self.database.dialect().render(
            "UPDATE guard_management_rate_limit_buckets SET window_started_at_ms = ?, request_count = ?, revision = ?, updated_at_ms = ? WHERE tenant_id = ? AND user_id = ? AND endpoint_policy = ? AND revision = ?",
        );
        let changed = sqlx::query(AssertSqlSafe(update))
            .bind(window_started_at)
            .bind(count + 1)
            .bind(revision + 1)
            .bind(now)
            .bind(&principal.tenant_id)
            .bind(&principal.user_id)
            .bind(&policy.id)
            .bind(revision)
            .execute(&mut *transaction)
            .await
            .map_err(|_| anyhow!("Guard management rate limit state update failed"))?
            .rows_affected();
        if changed != 1 {
            transaction.rollback().await.ok();
            return Ok(None);
        }
        transaction
            .commit()
            .await
            .map_err(|_| anyhow!("Guard management rate limit transaction failed"))?;
        Ok(Some(RateLimitDecision {
            allowed: true,
            retry_after: Duration::ZERO,
        }))
    }

    async fn ensure_bucket(
        &self,
        transaction: &mut Transaction<'_, Any>,
        principal: &HumanPrincipal,
        policy_id: &str,
        window_started_at: i64,
        now: i64,
    ) -> Result<()> {
        let sql = match self.database.dialect() {
            DatabaseDialect::MySql => {
                "INSERT IGNORE INTO guard_management_rate_limit_buckets (tenant_id, user_id, endpoint_policy, window_started_at_ms, request_count, revision, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)".to_owned()
            }
            DatabaseDialect::Sqlite | DatabaseDialect::Postgres => self.database.dialect().render(
                "INSERT INTO guard_management_rate_limit_buckets (tenant_id, user_id, endpoint_policy, window_started_at_ms, request_count, revision, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (tenant_id, user_id, endpoint_policy) DO NOTHING",
            ),
        };
        sqlx::query(AssertSqlSafe(sql))
            .bind(&principal.tenant_id)
            .bind(&principal.user_id)
            .bind(policy_id)
            .bind(window_started_at)
            .bind(0_i64)
            .bind(1_i64)
            .bind(now)
            .execute(&mut **transaction)
            .await
            .map_err(|_| anyhow!("Guard management rate limit state initialization failed"))?;
        Ok(())
    }

    async fn record_event(&self, event: ManagementRejectionEvent) -> Result<()> {
        if !self.should_record(&event) {
            return Ok(());
        }
        let now = database_now_millis_pool(&self.database).await?;
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| anyhow!("Guard management security event identifier failed"))?;
        let event_id = format!("gmse_{}", hex::encode(random));
        let insert = self.database.dialect().render(
            "INSERT INTO guard_management_security_events (event_id, event, tenant_id, user_id, authorization_revision, endpoint_policy, method, reason, origin_digest, occurred_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        sqlx::query(AssertSqlSafe(insert))
            .bind(event_id)
            .bind(event.audit_event)
            .bind(event.principal.tenant_id)
            .bind(event.principal.user_id)
            .bind(event.principal.authorization_revision)
            .bind(event.policy_id)
            .bind(event.method)
            .bind(event.reason)
            .bind(event.origin_digest)
            .bind(now)
            .execute(self.database.pool())
            .await
            .map_err(|_| anyhow!("Guard management security event persistence failed"))?;
        Ok(())
    }

    fn should_record(&self, event: &ManagementRejectionEvent) -> bool {
        let Ok(mut sampler) = self.sampler.lock() else {
            return false;
        };
        sampler.admit(event)
    }
}

struct SecurityEventSampler {
    window_started_at: Instant,
    keys: HashSet<String>,
}

impl SecurityEventSampler {
    fn new() -> Self {
        Self {
            window_started_at: Instant::now(),
            keys: HashSet::new(),
        }
    }

    fn admit(&mut self, event: &ManagementRejectionEvent) -> bool {
        if self.window_started_at.elapsed() >= Duration::from_secs(60) {
            self.window_started_at = Instant::now();
            self.keys.clear();
        }
        if self.keys.len() >= MAXIMUM_SECURITY_EVENTS_PER_MINUTE {
            return false;
        }
        self.keys.insert(format!(
            "{}\0{}\0{}\0{}\0{}",
            event.policy_id,
            event.reason,
            event.origin_digest,
            event.principal.tenant_id,
            event.principal.user_id,
        ))
    }
}

pub struct TransportRejectionObserver {
    security: Arc<ManagementSecurity>,
}

impl TransportRejectionObserver {
    pub fn new(security: Arc<ManagementSecurity>) -> Self {
        Self { security }
    }
}

impl ManagementRejectionObserver for TransportRejectionObserver {
    fn observe(&self, event: ManagementRejectionEvent) {
        let security = Arc::clone(&self.security);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = security.record_event(event).await;
            });
        }
    }
}

async fn database_now_millis(
    dialect: DatabaseDialect,
    transaction: &mut Transaction<'_, Any>,
) -> Result<i64> {
    let statement = database_time_statement(dialect);
    let value: i64 = sqlx::query_scalar(statement)
        .fetch_one(&mut **transaction)
        .await
        .map_err(|_| anyhow!("Guard management database time is unavailable"))?;
    if value <= 0 {
        bail!("Guard management database time is unavailable");
    }
    Ok(value)
}

async fn database_now_millis_pool(database: &HostDatabase) -> Result<i64> {
    let value: i64 = sqlx::query_scalar(database_time_statement(database.dialect()))
        .fetch_one(database.pool())
        .await
        .map_err(|_| anyhow!("Guard management database time is unavailable"))?;
    if value <= 0 {
        bail!("Guard management database time is unavailable");
    }
    Ok(value)
}

const fn database_time_statement(dialect: DatabaseDialect) -> &'static str {
    match dialect {
        DatabaseDialect::Sqlite => {
            "SELECT CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)"
        }
        DatabaseDialect::Postgres => {
            "SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT)"
        }
        DatabaseDialect::MySql => {
            "SELECT CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS SIGNED)"
        }
    }
}

const fn method_name(method: ManagementHttpMethod) -> &'static str {
    match method {
        ManagementHttpMethod::Get => "GET",
        ManagementHttpMethod::Post => "POST",
        ManagementHttpMethod::Put => "PUT",
        ManagementHttpMethod::Patch => "PATCH",
        ManagementHttpMethod::Delete => "DELETE",
    }
}
