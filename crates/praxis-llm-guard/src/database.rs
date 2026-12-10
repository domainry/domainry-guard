use anyhow::{Result, anyhow, bail};
use sha2::{Digest, Sha256};
use sqlx::{Any, AnyPool, AssertSqlSafe, Executor, any::AnyPoolOptions, pool::PoolConnection};
use std::{env, fmt, path::PathBuf, str::FromStr, time::Duration};
use url::Url;

const MIGRATION_VERSION: i64 = 1;
const MIGRATION_LOCK_NAME: &str = "praxis_llm_guard_schema_v1";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DatabaseDriver {
    Sqlite,
    Postgres,
    MySql,
    TiDb,
}

impl DatabaseDriver {
    fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sqlite" => Ok(Self::Sqlite),
            "postgres" => Ok(Self::Postgres),
            "mysql" => Ok(Self::MySql),
            "tidb" => Ok(Self::TiDb),
            _ => bail!("DATABASE_DRIVER must be sqlite, postgres, mysql, or tidb"),
        }
    }

    pub const fn dialect(self) -> DatabaseDialect {
        match self {
            Self::Sqlite => DatabaseDialect::Sqlite,
            Self::Postgres => DatabaseDialect::Postgres,
            Self::MySql | Self::TiDb => DatabaseDialect::MySql,
        }
    }
}

impl fmt::Debug for DatabaseDriver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Sqlite => "Sqlite",
            Self::Postgres => "Postgres",
            Self::MySql => "MySql",
            Self::TiDb => "TiDb",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseDialect {
    Sqlite,
    Postgres,
    MySql,
}

impl DatabaseDialect {
    pub fn render(self, sql: &str) -> String {
        if self != Self::Postgres {
            return sql.to_owned();
        }
        let mut rendered = String::with_capacity(sql.len() + 16);
        let mut parameter = 1_u32;
        for character in sql.chars() {
            if character == '?' {
                rendered.push('$');
                rendered.push_str(&parameter.to_string());
                parameter += 1;
            } else {
                rendered.push(character);
            }
        }
        rendered
    }
}

#[derive(Clone)]
pub struct DatabaseConfig {
    driver: DatabaseDriver,
    sqlite_path: Option<PathBuf>,
    dsn: Option<String>,
    schema: Option<String>,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatabaseConfig")
            .field("driver", &self.driver)
            .field("sqlite_path", &self.sqlite_path)
            .field("dsn", &self.dsn.as_ref().map(|_| "[redacted]"))
            .field("schema", &self.schema)
            .finish()
    }
}

impl DatabaseConfig {
    pub fn from_environment(default_sqlite_path: PathBuf) -> Result<Self> {
        let driver = DatabaseDriver::parse(
            &env::var("DATABASE_DRIVER").unwrap_or_else(|_| "sqlite".to_owned()),
        )?;
        let configured_path = env::var_os("APP_DB_PATH").map(PathBuf::from);
        let dsn = non_empty_environment("DATABASE_DSN");
        let schema = non_empty_environment("DATABASE_SCHEMA");
        let sqlite_path = match driver {
            DatabaseDriver::Sqlite => {
                if dsn.is_some() || schema.is_some() {
                    bail!("SQLite rejects DATABASE_DSN and DATABASE_SCHEMA");
                }
                let path = configured_path.unwrap_or(default_sqlite_path);
                if !path.is_absolute() {
                    bail!("APP_DB_PATH must be absolute");
                }
                Some(path)
            }
            DatabaseDriver::Postgres => {
                if configured_path.is_some() || dsn.is_none() {
                    bail!("PostgreSQL requires DATABASE_DSN and rejects APP_DB_PATH");
                }
                if let Some(value) = schema.as_deref()
                    && !valid_schema(value)
                {
                    bail!("DATABASE_SCHEMA is invalid");
                }
                None
            }
            DatabaseDriver::MySql | DatabaseDriver::TiDb => {
                if configured_path.is_some() || dsn.is_none() || schema.is_some() {
                    bail!(
                        "MySQL and TiDB require DATABASE_DSN and reject APP_DB_PATH/DATABASE_SCHEMA"
                    );
                }
                None
            }
        };
        validate_dsn(driver, dsn.as_deref())?;
        Ok(Self {
            driver,
            sqlite_path,
            dsn,
            schema,
        })
    }

    fn connection_url(&self) -> Result<String> {
        match self.driver {
            DatabaseDriver::Sqlite => {
                let path = self
                    .sqlite_path
                    .as_ref()
                    .ok_or_else(|| anyhow!("SQLite path is unavailable"))?;
                let path = path
                    .to_str()
                    .ok_or_else(|| anyhow!("APP_DB_PATH is invalid"))?;
                let mut url =
                    Url::parse("sqlite:///").map_err(|_| anyhow!("APP_DB_PATH is invalid"))?;
                url.set_path(path);
                url.set_query(Some("mode=rwc"));
                Ok(url.to_string())
            }
            _ => self
                .dsn
                .clone()
                .ok_or_else(|| anyhow!("DATABASE_DSN is unavailable")),
        }
    }

    #[cfg(test)]
    pub(crate) fn sqlite_for_test(path: PathBuf) -> Self {
        Self {
            driver: DatabaseDriver::Sqlite,
            sqlite_path: Some(path),
            dsn: None,
            schema: None,
        }
    }
}

#[derive(Clone)]
pub struct HostDatabase {
    pool: AnyPool,
    driver: DatabaseDriver,
    dialect: DatabaseDialect,
}

impl fmt::Debug for HostDatabase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostDatabase")
            .field("driver", &self.driver)
            .field("pool", &"[database-pool]")
            .finish()
    }
}

impl HostDatabase {
    pub async fn open(config: DatabaseConfig) -> Result<Self> {
        sqlx::any::install_default_drivers();
        let driver = config.driver;
        if let Some(path) = config.sqlite_path.as_deref() {
            crate::secure_file::prepare_private_database(path, "Guard database")?;
        }
        let dialect = driver.dialect();
        let schema = config.schema.clone();
        let url = config.connection_url()?;
        let pool = AnyPoolOptions::new()
            .min_connections(1)
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(10))
            .after_connect(move |connection, _metadata| {
                let schema = schema.clone();
                Box::pin(async move {
                    match driver {
                        DatabaseDriver::Sqlite => {
                            connection.execute("PRAGMA foreign_keys = ON").await?;
                            connection.execute("PRAGMA busy_timeout = 5000").await?;
                            connection.execute("PRAGMA journal_mode = WAL").await?;
                        }
                        DatabaseDriver::Postgres => {
                            if let Some(schema) = schema.as_deref() {
                                let statement = format!("SET search_path TO \"{schema}\"");
                                sqlx::query(AssertSqlSafe(statement))
                                    .execute(&mut *connection)
                                    .await?;
                            }
                        }
                        DatabaseDriver::TiDb => {
                            connection
                                .execute("SET SESSION tidb_txn_mode = 'pessimistic'")
                                .await?;
                        }
                        DatabaseDriver::MySql => {}
                    }
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .map_err(|_| anyhow!("Guard database connection failed"))?;
        drop(url);
        let database = Self {
            pool,
            driver,
            dialect,
        };
        database.verify_server_kind().await?;
        database.migrate().await?;
        Ok(database)
    }

    pub const fn dialect(&self) -> DatabaseDialect {
        self.dialect
    }

    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    pub async fn ready(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|_| anyhow!("Guard database is unavailable"))?;
        Ok(())
    }

    async fn verify_server_kind(&self) -> Result<()> {
        if !matches!(self.driver, DatabaseDriver::MySql | DatabaseDriver::TiDb) {
            return Ok(());
        }
        let version: String = sqlx::query_scalar("SELECT VERSION()")
            .fetch_one(&self.pool)
            .await
            .map_err(|_| anyhow!("Guard database identity check failed"))?;
        let is_tidb = version.to_ascii_lowercase().contains("tidb");
        if self.driver == DatabaseDriver::TiDb && !is_tidb {
            bail!("DATABASE_DRIVER=tidb requires a TiDB server");
        }
        if self.driver == DatabaseDriver::MySql && is_tidb {
            bail!("TiDB must use DATABASE_DRIVER=tidb");
        }
        Ok(())
    }

    async fn migrate(&self) -> Result<()> {
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| anyhow!("Guard migration connection failed"))?;
        self.acquire_migration_lock(&mut connection).await?;
        let result = self.migrate_locked(&mut connection).await;
        let release = self.release_migration_lock(&mut connection).await;
        match (result, release) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
        }
    }

    async fn acquire_migration_lock(&self, connection: &mut PoolConnection<Any>) -> Result<()> {
        match self.driver {
            DatabaseDriver::Postgres => {
                sqlx::query("SELECT pg_advisory_lock(741319300)")
                    .execute(&mut **connection)
                    .await
                    .map_err(|_| anyhow!("Guard migration lock failed"))?;
            }
            DatabaseDriver::MySql | DatabaseDriver::TiDb => {
                let acquired: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, 30)")
                    .bind(MIGRATION_LOCK_NAME)
                    .fetch_one(&mut **connection)
                    .await
                    .map_err(|_| anyhow!("Guard migration lock failed"))?;
                if acquired != Some(1) {
                    bail!("Guard migration lock timed out");
                }
            }
            DatabaseDriver::Sqlite => {}
        }
        Ok(())
    }

    async fn release_migration_lock(&self, connection: &mut PoolConnection<Any>) -> Result<()> {
        match self.driver {
            DatabaseDriver::Postgres => {
                sqlx::query("SELECT pg_advisory_unlock(741319300)")
                    .execute(&mut **connection)
                    .await
                    .map_err(|_| anyhow!("Guard migration unlock failed"))?;
            }
            DatabaseDriver::MySql | DatabaseDriver::TiDb => {
                let released: Option<i64> = sqlx::query_scalar("SELECT RELEASE_LOCK(?)")
                    .bind(MIGRATION_LOCK_NAME)
                    .fetch_one(&mut **connection)
                    .await
                    .map_err(|_| anyhow!("Guard migration unlock failed"))?;
                if released != Some(1) {
                    bail!("Guard migration lock was lost");
                }
            }
            DatabaseDriver::Sqlite => {}
        }
        Ok(())
    }

    async fn migrate_locked(&self, connection: &mut PoolConnection<Any>) -> Result<()> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS guard_schema_migrations (version BIGINT PRIMARY KEY, checksum VARCHAR(64) NOT NULL, applied_at BIGINT NOT NULL)",
        )
        .execute(&mut **connection)
        .await
        .map_err(|_| anyhow!("initialize Guard migration ledger failed"))?;
        let statement = self
            .dialect
            .render("SELECT checksum FROM guard_schema_migrations WHERE version = ?");
        let existing: Option<String> = sqlx::query_scalar(AssertSqlSafe(statement))
            .bind(MIGRATION_VERSION)
            .fetch_optional(&mut **connection)
            .await
            .map_err(|_| anyhow!("read Guard migration ledger failed"))?;
        let statements = schema_statements(self.dialect);
        let checksum = schema_checksum(self.driver, statements);
        if let Some(existing) = existing {
            if existing != checksum {
                bail!("Guard database schema checksum mismatch");
            }
            return Ok(());
        }
        for statement in statements {
            sqlx::query(*statement)
                .execute(&mut **connection)
                .await
                .map_err(|_| anyhow!("apply Guard database schema failed"))?;
        }
        let statement = self.dialect.render(
            "INSERT INTO guard_schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)",
        );
        sqlx::query(AssertSqlSafe(statement))
            .bind(MIGRATION_VERSION)
            .bind(checksum)
            .bind(now_millis())
            .execute(&mut **connection)
            .await
            .map_err(|_| anyhow!("record Guard database schema failed"))?;
        Ok(())
    }
}

fn non_empty_environment(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn valid_schema(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn validate_dsn(driver: DatabaseDriver, value: Option<&str>) -> Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    let parsed = Url::from_str(value).map_err(|_| anyhow!("DATABASE_DSN is invalid"))?;
    let valid = match driver {
        DatabaseDriver::Postgres => matches!(parsed.scheme(), "postgres" | "postgresql"),
        DatabaseDriver::MySql | DatabaseDriver::TiDb => parsed.scheme() == "mysql",
        DatabaseDriver::Sqlite => false,
    };
    if !valid || parsed.host_str().is_none() || parsed.path().trim_matches('/').is_empty() {
        bail!("DATABASE_DSN is invalid for DATABASE_DRIVER");
    }
    if driver == DatabaseDriver::TiDb
        && parsed.query_pairs().any(|(key, value)| {
            key.eq_ignore_ascii_case("tidb_skip_isolation_level_check")
                || key.eq_ignore_ascii_case("tidb_txn_mode")
                    && !value.eq_ignore_ascii_case("pessimistic")
        })
    {
        bail!("TiDB isolation checks and pessimistic mode cannot be disabled");
    }
    Ok(())
}

fn schema_checksum(driver: DatabaseDriver, statements: &[&str]) -> String {
    let mut digest = Sha256::new();
    digest.update(format!("{driver:?}\n"));
    for statement in statements {
        digest.update(statement.as_bytes());
        digest.update(b"\n");
    }
    hex::encode(digest.finalize())
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

fn schema_statements(dialect: DatabaseDialect) -> &'static [&'static str] {
    match dialect {
        DatabaseDialect::Sqlite | DatabaseDialect::Postgres => PORTABLE_SCHEMA,
        DatabaseDialect::MySql => MYSQL_SCHEMA,
    }
}

const PORTABLE_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS guard_decisions (tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, decision_id VARCHAR(200) NOT NULL UNIQUE, session_id VARCHAR(200) NOT NULL, message_id VARCHAR(200) NOT NULL, finding_id VARCHAR(200) UNIQUE, request_fingerprint VARCHAR(64) NOT NULL, message_fingerprint VARCHAR(64) NOT NULL, response_json TEXT NOT NULL, evidence_json TEXT NOT NULL, active_nonce VARCHAR(200), expires_at BIGINT NOT NULL DEFAULT 0, decided_at BIGINT NOT NULL, PRIMARY KEY (tenant_id, idempotency_key), UNIQUE (tenant_id, session_id, message_id))",
    "CREATE INDEX IF NOT EXISTS idx_guard_decisions_findings ON guard_decisions (tenant_id, decided_at DESC)",
    "CREATE TABLE IF NOT EXISTS guard_context_decisions (decision_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, context_id VARCHAR(200) NOT NULL, source VARCHAR(64) NOT NULL, context_digest VARCHAR(64) NOT NULL, verdict VARCHAR(64) NOT NULL, risk_level VARCHAR(64) NOT NULL, response_json TEXT NOT NULL, decided_at BIGINT NOT NULL, UNIQUE (tenant_id, idempotency_key), UNIQUE (tenant_id, context_id))",
    "CREATE INDEX IF NOT EXISTS idx_guard_context_decisions_tenant_time ON guard_context_decisions (tenant_id, decided_at DESC)",
    "CREATE TABLE IF NOT EXISTS guard_admission_nonces (nonce VARCHAR(200) PRIMARY KEY, decision_id VARCHAR(200) NOT NULL, expires_at BIGINT NOT NULL, consumption_id VARCHAR(200), consumed_at BIGINT, revoked_at BIGINT)",
    "CREATE INDEX IF NOT EXISTS idx_guard_admission_expiry ON guard_admission_nonces (expires_at)",
    "CREATE TABLE IF NOT EXISTS guard_reviews (review_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, finding_id VARCHAR(200) NOT NULL UNIQUE, decision_id VARCHAR(200) NOT NULL, outcome VARCHAR(64) NOT NULL, reason TEXT NOT NULL, actor_id VARCHAR(200) NOT NULL, response_json TEXT NOT NULL, reviewed_at BIGINT NOT NULL, UNIQUE (tenant_id, idempotency_key))",
    "CREATE TABLE IF NOT EXISTS guard_feedback (feedback_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, decision_id VARCHAR(200) NOT NULL, kind VARCHAR(64) NOT NULL, actor_id VARCHAR(200) NOT NULL, response_json TEXT NOT NULL, created_at BIGINT NOT NULL, UNIQUE (tenant_id, idempotency_key))",
    "CREATE TABLE IF NOT EXISTS guard_policy_releases (release_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, payload_json TEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 1, active BIGINT NOT NULL DEFAULT 0, rollout_percentage BIGINT NOT NULL DEFAULT 0, activated_at BIGINT, created_at BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_guard_policy_tenant ON guard_policy_releases (tenant_id, active, created_at DESC)",
    "CREATE TABLE IF NOT EXISTS guard_detector_releases (release_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, payload_json TEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 1, active BIGINT NOT NULL DEFAULT 0, rollout_percentage BIGINT NOT NULL DEFAULT 0, activated_at BIGINT, created_at BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_guard_detector_tenant ON guard_detector_releases (tenant_id, active, created_at DESC)",
    "CREATE TABLE IF NOT EXISTS guard_audit_events (event_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, actor_id VARCHAR(200) NOT NULL, action VARCHAR(200) NOT NULL, resource_type VARCHAR(200) NOT NULL, resource_id VARCHAR(200) NOT NULL, details_json TEXT NOT NULL, occurred_at BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_guard_audit_tenant_time ON guard_audit_events (tenant_id, occurred_at DESC)",
    "CREATE TABLE IF NOT EXISTS guard_management_rate_limit_buckets (tenant_id VARCHAR(200) NOT NULL, user_id VARCHAR(200) NOT NULL, endpoint_policy VARCHAR(200) NOT NULL, window_started_at_ms BIGINT NOT NULL, request_count BIGINT NOT NULL, revision BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL, PRIMARY KEY (tenant_id, user_id, endpoint_policy))",
    "CREATE INDEX IF NOT EXISTS idx_guard_management_rate_limit_updated ON guard_management_rate_limit_buckets (updated_at_ms)",
    "CREATE TABLE IF NOT EXISTS guard_management_security_events (event_id VARCHAR(200) PRIMARY KEY, event VARCHAR(200) NOT NULL, tenant_id VARCHAR(200) NOT NULL, user_id VARCHAR(200) NOT NULL, authorization_revision VARCHAR(256) NOT NULL, endpoint_policy VARCHAR(200) NOT NULL, method VARCHAR(16) NOT NULL, reason VARCHAR(200) NOT NULL, origin_digest VARCHAR(64) NOT NULL, occurred_at_ms BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_guard_management_security_tenant_time ON guard_management_security_events (tenant_id, occurred_at_ms DESC)",
    "CREATE TABLE IF NOT EXISTS guard_management_operation_receipts (receipt_id VARCHAR(200) NOT NULL UNIQUE, tenant_id VARCHAR(200) NOT NULL, user_id VARCHAR(200) NOT NULL, endpoint_policy VARCHAR(200) NOT NULL, idempotency_key_digest VARCHAR(64) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, resource_type VARCHAR(200) NOT NULL, resource_id VARCHAR(200) NOT NULL, response_json TEXT NOT NULL, created_at_ms BIGINT NOT NULL, PRIMARY KEY (tenant_id, user_id, endpoint_policy, idempotency_key_digest))",
    "CREATE INDEX IF NOT EXISTS idx_guard_management_receipts_created ON guard_management_operation_receipts (created_at_ms)",
];

const MYSQL_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS guard_decisions (tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, decision_id VARCHAR(200) NOT NULL UNIQUE, session_id VARCHAR(200) NOT NULL, message_id VARCHAR(200) NOT NULL, finding_id VARCHAR(200) UNIQUE, request_fingerprint VARCHAR(64) NOT NULL, message_fingerprint VARCHAR(64) NOT NULL, response_json LONGTEXT NOT NULL, evidence_json LONGTEXT NOT NULL, active_nonce VARCHAR(200), expires_at BIGINT NOT NULL DEFAULT 0, decided_at BIGINT NOT NULL, PRIMARY KEY (tenant_id, idempotency_key), UNIQUE KEY uq_guard_decision_message (tenant_id, session_id, message_id), INDEX idx_guard_decisions_findings (tenant_id, decided_at DESC))",
    "CREATE TABLE IF NOT EXISTS guard_context_decisions (decision_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, context_id VARCHAR(200) NOT NULL, source VARCHAR(64) NOT NULL, context_digest VARCHAR(64) NOT NULL, verdict VARCHAR(64) NOT NULL, risk_level VARCHAR(64) NOT NULL, response_json LONGTEXT NOT NULL, decided_at BIGINT NOT NULL, UNIQUE KEY uq_guard_context_idempotency (tenant_id, idempotency_key), UNIQUE KEY uq_guard_context_id (tenant_id, context_id), INDEX idx_guard_context_decisions_tenant_time (tenant_id, decided_at DESC))",
    "CREATE TABLE IF NOT EXISTS guard_admission_nonces (nonce VARCHAR(200) PRIMARY KEY, decision_id VARCHAR(200) NOT NULL, expires_at BIGINT NOT NULL, consumption_id VARCHAR(200), consumed_at BIGINT, revoked_at BIGINT, INDEX idx_guard_admission_expiry (expires_at))",
    "CREATE TABLE IF NOT EXISTS guard_reviews (review_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, finding_id VARCHAR(200) NOT NULL UNIQUE, decision_id VARCHAR(200) NOT NULL, outcome VARCHAR(64) NOT NULL, reason TEXT NOT NULL, actor_id VARCHAR(200) NOT NULL, response_json LONGTEXT NOT NULL, reviewed_at BIGINT NOT NULL, UNIQUE KEY uq_guard_review_idempotency (tenant_id, idempotency_key))",
    "CREATE TABLE IF NOT EXISTS guard_feedback (feedback_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, idempotency_key VARCHAR(200) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, decision_id VARCHAR(200) NOT NULL, kind VARCHAR(64) NOT NULL, actor_id VARCHAR(200) NOT NULL, response_json LONGTEXT NOT NULL, created_at BIGINT NOT NULL, UNIQUE KEY uq_guard_feedback_idempotency (tenant_id, idempotency_key))",
    "CREATE TABLE IF NOT EXISTS guard_policy_releases (release_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, payload_json LONGTEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 1, active BIGINT NOT NULL DEFAULT 0, rollout_percentage BIGINT NOT NULL DEFAULT 0, activated_at BIGINT, created_at BIGINT NOT NULL, INDEX idx_guard_policy_tenant (tenant_id, active, created_at DESC))",
    "CREATE TABLE IF NOT EXISTS guard_detector_releases (release_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, payload_json LONGTEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 1, active BIGINT NOT NULL DEFAULT 0, rollout_percentage BIGINT NOT NULL DEFAULT 0, activated_at BIGINT, created_at BIGINT NOT NULL, INDEX idx_guard_detector_tenant (tenant_id, active, created_at DESC))",
    "CREATE TABLE IF NOT EXISTS guard_audit_events (event_id VARCHAR(200) PRIMARY KEY, tenant_id VARCHAR(200) NOT NULL, actor_id VARCHAR(200) NOT NULL, action VARCHAR(200) NOT NULL, resource_type VARCHAR(200) NOT NULL, resource_id VARCHAR(200) NOT NULL, details_json LONGTEXT NOT NULL, occurred_at BIGINT NOT NULL, INDEX idx_guard_audit_tenant_time (tenant_id, occurred_at DESC))",
    "CREATE TABLE IF NOT EXISTS guard_management_rate_limit_buckets (tenant_id VARCHAR(200) NOT NULL, user_id VARCHAR(200) NOT NULL, endpoint_policy VARCHAR(200) NOT NULL, window_started_at_ms BIGINT NOT NULL, request_count BIGINT NOT NULL, revision BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL, PRIMARY KEY (tenant_id, user_id, endpoint_policy), INDEX idx_guard_management_rate_limit_updated (updated_at_ms))",
    "CREATE TABLE IF NOT EXISTS guard_management_security_events (event_id VARCHAR(200) PRIMARY KEY, event VARCHAR(200) NOT NULL, tenant_id VARCHAR(200) NOT NULL, user_id VARCHAR(200) NOT NULL, authorization_revision VARCHAR(256) NOT NULL, endpoint_policy VARCHAR(200) NOT NULL, method VARCHAR(16) NOT NULL, reason VARCHAR(200) NOT NULL, origin_digest VARCHAR(64) NOT NULL, occurred_at_ms BIGINT NOT NULL, INDEX idx_guard_management_security_tenant_time (tenant_id, occurred_at_ms DESC))",
    "CREATE TABLE IF NOT EXISTS guard_management_operation_receipts (receipt_id VARCHAR(200) NOT NULL UNIQUE, tenant_id VARCHAR(200) NOT NULL, user_id VARCHAR(200) NOT NULL, endpoint_policy VARCHAR(200) NOT NULL, idempotency_key_digest VARCHAR(64) NOT NULL, request_fingerprint VARCHAR(64) NOT NULL, resource_type VARCHAR(200) NOT NULL, resource_id VARCHAR(200) NOT NULL, response_json LONGTEXT NOT NULL, created_at_ms BIGINT NOT NULL, PRIMARY KEY (tenant_id, user_id, endpoint_policy, idempotency_key_digest), INDEX idx_guard_management_receipts_created (created_at_ms))",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use serde::{Deserialize, Serialize};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Debug, Serialize, Deserialize)]
    struct ContractRelease {
        marker: String,
    }

    #[test]
    fn postgres_placeholders_are_rendered_without_changing_other_dialects() {
        let sql = "SELECT * FROM guard_decisions WHERE tenant_id = ? AND idempotency_key = ?";
        assert_eq!(
            DatabaseDialect::Postgres.render(sql),
            "SELECT * FROM guard_decisions WHERE tenant_id = $1 AND idempotency_key = $2"
        );
        assert_eq!(DatabaseDialect::Sqlite.render(sql), sql);
        assert_eq!(DatabaseDialect::MySql.render(sql), sql);
    }

    #[test]
    fn database_config_debug_never_contains_dsn() {
        let config = DatabaseConfig {
            driver: DatabaseDriver::Postgres,
            sqlite_path: None,
            dsn: Some("postgres://user:do-not-leak@database/guard".to_owned()),
            schema: Some("guard".to_owned()),
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("do-not-leak"));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn tidb_dsn_rejects_isolation_bypass() {
        assert!(
            validate_dsn(
                DatabaseDriver::TiDb,
                Some("mysql://user:do-not-leak@database/guard?tidb_skip_isolation_level_check=1")
            )
            .is_err()
        );
    }

    async fn external_database_contract(driver: DatabaseDriver, environment: &str) {
        let Some(dsn) = non_empty_environment(environment) else {
            return;
        };
        validate_dsn(driver, Some(&dsn)).unwrap();
        let schema = if driver == DatabaseDriver::Postgres {
            non_empty_environment("PRAXIS_GUARD_TEST_POSTGRES_SCHEMA")
        } else {
            None
        };
        if let Some(value) = schema.as_deref() {
            assert!(valid_schema(value));
        }
        let database = HostDatabase::open(DatabaseConfig {
            driver,
            sqlite_path: None,
            dsn: Some(dsn),
            schema,
        })
        .await
        .unwrap();
        database.ready().await.unwrap();
        let store = Store::new(database);
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let release_id = format!("database-contract-{suffix}");
        let tenant_id = format!("database-contract-tenant-{suffix}");
        let idempotency_key_digest = hex::encode(sha2::Sha256::digest(release_id.as_bytes()));
        let request_fingerprint = hex::encode(sha2::Sha256::digest(tenant_id.as_bytes()));
        store
            .insert_release_idempotent(
                "policy_release",
                &release_id,
                &tenant_id,
                &ContractRelease {
                    marker: release_id.clone(),
                },
                crate::store::ManagementWriteContext {
                    user_id: "database-contract",
                    endpoint_policy: "guard.policy_release.create",
                    idempotency_key_digest: &idempotency_key_digest,
                    request_fingerprint: &request_fingerprint,
                },
                i64::try_from(suffix).unwrap_or(i64::MAX),
            )
            .await
            .unwrap();
        assert!(
            store
                .release::<ContractRelease>(
                    "policy_release",
                    "database-contract-other-tenant",
                    &release_id,
                )
                .await
                .unwrap()
                .is_none()
        );
        let release = store
            .release::<ContractRelease>("policy_release", &tenant_id, &release_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(release.payload.marker, release_id);
    }

    #[tokio::test]
    async fn postgres_contract_when_configured() {
        external_database_contract(DatabaseDriver::Postgres, "PRAXIS_GUARD_TEST_POSTGRES_DSN")
            .await;
    }

    #[tokio::test]
    async fn mysql_contract_when_configured() {
        external_database_contract(DatabaseDriver::MySql, "PRAXIS_GUARD_TEST_MYSQL_DSN").await;
    }

    #[tokio::test]
    async fn tidb_contract_when_configured() {
        external_database_contract(DatabaseDriver::TiDb, "PRAXIS_GUARD_TEST_TIDB_DSN").await;
    }
}
