use crate::secure_file;
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use ed25519_dalek::{Signer as _, SigningKey};
use reqwest::{Client, Method, StatusCode, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;
use zeroize::Zeroizing;

const APPLICATION_KEY: &str = "praxis-llm-guard";
const CATALOG_AUDIENCE: &str = "praxis-identity";
const SOURCE_OWNER: &str = "service:praxis-llm-guard";
const EXCHANGE_CONTRACT_VERSION: &str = "praxis-service-principal-exchange-v1";
const WORKLOAD_KEY_ASSURANCE: &str = "urn:praxis:assurance:workload-key-possession";
const MAX_RESPONSE_BYTES: usize = 512 << 10;

pub struct PermissionCatalogPublisher {
    endpoint: Url,
    tenant_id: String,
    key_id: String,
    private_key_file: PathBuf,
    client: Client,
}

impl PermissionCatalogPublisher {
    pub fn open(
        endpoint: Url,
        tenant_id: String,
        key_id: String,
        private_key_file: PathBuf,
        development_http_hosts: &HashSet<String>,
    ) -> Result<Self> {
        validate_endpoint(&endpoint, development_http_hosts)?;
        ensure!(
            valid_identifier(&tenant_id) && valid_identifier(&key_id),
            "Guard permission catalog identity is invalid"
        );
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(8))
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .context("build permission catalog HTTP client")?;
        validate_private_key(&private_key_file)?;
        Ok(Self {
            endpoint,
            tenant_id,
            key_id,
            private_key_file,
            client,
        })
    }

    pub async fn reconcile(&self) -> Result<()> {
        let snapshot_token = self
            .exchange(Grant::new("permission_catalog", "read"))
            .await?;
        let snapshot: PermissionSourceSnapshot = self
            .send_json(
                Method::POST,
                "praxis/service/permission-catalog/v1/source-snapshot",
                &snapshot_token,
                &PermissionSourceSnapshotRequest {
                    source_owner: SOURCE_OWNER,
                },
            )
            .await?;
        validate_source_snapshot(&snapshot)?;
        let definitions = permission_definitions();
        let snapshot_hash = permission_snapshot_hash(&definitions)?;
        let request = PermissionReconcileRequest {
            source_owner: SOURCE_OWNER,
            previous_snapshot_hash: snapshot.snapshot_hash,
            snapshot_hash,
            definitions,
        };
        let reconcile_token = self
            .exchange(Grant::new("permission_catalog", "reconcile"))
            .await?;
        let receipt: PermissionReconcileReceipt = self
            .send_json(
                Method::PUT,
                "praxis/service/permission-catalog/v1/reconcile",
                &reconcile_token,
                &request,
            )
            .await?;
        ensure!(
            receipt.source_owner == request.source_owner
                && receipt.snapshot_hash == request.snapshot_hash
                && receipt.definition_count == request.definitions.len()
                && (receipt.previous_snapshot_hash == request.previous_snapshot_hash
                    || receipt.previous_snapshot_hash == request.snapshot_hash)
                && receipt
                    .inserted
                    .checked_add(receipt.updated)
                    .and_then(|count| count.checked_add(receipt.unchanged))
                    == Some(receipt.definition_count)
                && receipt.retired <= snapshot.definitions.len(),
            "Identity permission catalog receipt is invalid"
        );
        Ok(())
    }

    async fn exchange(&self, grant: Grant) -> Result<Zeroizing<String>> {
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).context("generate workload exchange nonce")?;
        let issued_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("read workload exchange clock")?
            .as_millis() as i64;
        let signature = sign_exchange(
            &self.private_key_file,
            &self.tenant_id,
            &self.key_id,
            &grant,
            issued_at_ms,
            &nonce,
        )?;
        let request = ExchangeRequest {
            tenant_id: &self.tenant_id,
            application_key: APPLICATION_KEY,
            key_id: &self.key_id,
            audience: CATALOG_AUDIENCE,
            grants: vec![grant.clone()],
            nonce: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce),
            issued_at_ms,
            signature,
        };
        let response: ExchangeResponse = self
            .send_json(
                Method::POST,
                "praxis/public/service-principals/exchange",
                "",
                &request,
            )
            .await?;
        ensure!(
            response.token_type == "Bearer"
                && response.tenant_id == self.tenant_id
                && response.application_key == APPLICATION_KEY
                && response.audience == CATALOG_AUDIENCE
                && response.grants == [grant]
                && response.assurance == WORKLOAD_KEY_ASSURANCE
                && valid_identifier(&response.authorization_revision)
                && !response.access_token.is_empty()
                && response.access_token.len() <= 16 << 10
                && !response
                    .access_token
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace())
                && response.expires_at_ms > issued_at_ms
                && response.expires_at_ms - issued_at_ms <= 5 * 60 * 1000,
            "Identity workload exchange response is invalid"
        );
        Ok(Zeroizing::new(response.access_token))
    }

    async fn send_json<I: Serialize, O: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        token: &str,
        input: &I,
    ) -> Result<O> {
        let body = serde_json::to_vec(input).context("encode Identity request")?;
        ensure!(
            body.len() <= MAX_RESPONSE_BYTES,
            "Identity request is too large"
        );
        let url = self.endpoint.join(path).context("build Identity URL")?;
        let mut request = self
            .client
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        if !token.is_empty() {
            request = request.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let mut response = request.send().await.context("call Identity")?;
        ensure!(
            response.status() == StatusCode::OK,
            "Identity rejected permission catalog request"
        );
        ensure!(
            response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                == Some("application/json"),
            "Identity response content type is invalid"
        );
        ensure!(
            response
                .content_length()
                .is_none_or(|length| length <= MAX_RESPONSE_BYTES as u64),
            "Identity response is too large"
        );
        let mut payload = Vec::new();
        while let Some(chunk) = response.chunk().await.context("read Identity response")? {
            ensure!(
                payload.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BYTES,
                "Identity response is too large"
            );
            payload.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&payload).context("decode Identity response")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Grant {
    resource: String,
    action: String,
}

impl Grant {
    fn new(resource: &str, action: &str) -> Self {
        Self {
            resource: resource.to_owned(),
            action: action.to_owned(),
        }
    }
}

#[derive(Serialize)]
struct ExchangeRequest<'a> {
    tenant_id: &'a str,
    application_key: &'a str,
    key_id: &'a str,
    audience: &'a str,
    grants: Vec<Grant>,
    nonce: String,
    issued_at_ms: i64,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeResponse {
    access_token: String,
    token_type: String,
    expires_at_ms: i64,
    tenant_id: String,
    application_key: String,
    audience: String,
    authorization_revision: String,
    grants: Vec<Grant>,
    assurance: String,
}

#[derive(Serialize)]
struct PermissionSourceSnapshotRequest<'a> {
    source_owner: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionSourceSnapshot {
    source_owner: String,
    #[serde(default)]
    snapshot_hash: String,
    #[serde(default)]
    definitions: Vec<PermissionDefinition>,
}

fn validate_source_snapshot(snapshot: &PermissionSourceSnapshot) -> Result<()> {
    ensure!(
        snapshot.source_owner == SOURCE_OWNER,
        "Identity returned a mismatched permission source owner"
    );
    if snapshot.snapshot_hash.is_empty() {
        ensure!(
            snapshot.definitions.is_empty(),
            "Identity returned definitions without a snapshot hash"
        );
    } else {
        ensure!(
            snapshot.snapshot_hash == permission_snapshot_hash(&snapshot.definitions)?,
            "Identity returned an invalid permission snapshot"
        );
    }
    Ok(())
}

#[derive(Serialize)]
struct PermissionReconcileRequest<'a> {
    source_owner: &'a str,
    #[serde(skip_serializing_if = "String::is_empty")]
    previous_snapshot_hash: String,
    snapshot_hash: String,
    definitions: Vec<PermissionDefinition>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionReconcileReceipt {
    source_owner: String,
    #[serde(default)]
    previous_snapshot_hash: String,
    snapshot_hash: String,
    definition_count: usize,
    inserted: usize,
    updated: usize,
    retired: usize,
    unchanged: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionDefinition {
    permission_key: String,
    module_key: String,
    group_key: String,
    resource_key: String,
    operation_key: String,
    label: String,
    #[serde(default)]
    description: String,
    category: String,
    source_kind: String,
    grant_mode: String,
    scope_kind: String,
    #[serde(default)]
    object_key: String,
    default_locale: String,
    i18n: BTreeMap<String, PermissionText>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionText {
    module_label: String,
    group_label: String,
    resource_label: String,
    operation_label: String,
    label: String,
    #[serde(default)]
    description: String,
}

fn sign_exchange(
    private_key_file: &Path,
    tenant_id: &str,
    key_id: &str,
    grant: &Grant,
    issued_at_ms: i64,
    nonce: &[u8; 32],
) -> Result<String> {
    let private_key =
        secure_file::read_private_bytes(private_key_file, "Guard workload private key", 512)?;
    let decoded = Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(trim_ascii(&private_key))
            .context("decode Guard workload private key")?,
    );
    ensure!(
        decoded.len() == 64,
        "Guard workload private key size is invalid"
    );
    let seed: [u8; 32] = decoded[..32]
        .try_into()
        .map_err(|_| anyhow::anyhow!("Guard workload private key size is invalid"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    ensure!(
        signing_key.verifying_key().as_bytes() == &decoded[32..],
        "Guard workload private key is invalid"
    );
    let payload = exchange_signing_payload(tenant_id, key_id, grant, issued_at_ms, nonce);
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signing_key.sign(payload.as_bytes()).to_bytes()))
}

fn exchange_signing_payload(
    tenant_id: &str,
    key_id: &str,
    grant: &Grant,
    issued_at_ms: i64,
    nonce: &[u8; 32],
) -> String {
    let encoded_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
    let resource =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(grant.resource.as_bytes());
    let action = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(grant.action.as_bytes());
    [
        EXCHANGE_CONTRACT_VERSION.to_owned(),
        tenant_id.to_owned(),
        APPLICATION_KEY.to_owned(),
        key_id.to_owned(),
        CATALOG_AUDIENCE.to_owned(),
        issued_at_ms.to_string(),
        encoded_nonce,
        format!("grant:{resource}:{action}"),
    ]
    .join("\n")
}

fn validate_private_key(path: &Path) -> Result<()> {
    let value = secure_file::read_private_bytes(path, "Guard workload private key", 512)?;
    let decoded = Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(trim_ascii(&value))
            .context("decode Guard workload private key")?,
    );
    ensure!(
        decoded.len() == 64,
        "Guard workload private key size is invalid"
    );
    let seed: [u8; 32] = decoded[..32]
        .try_into()
        .map_err(|_| anyhow::anyhow!("Guard workload private key size is invalid"))?;
    ensure!(
        SigningKey::from_bytes(&seed).verifying_key().as_bytes() == &decoded[32..],
        "Guard workload private key is invalid"
    );
    Ok(())
}

fn trim_ascii(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map(|index| index + 1)
        .unwrap_or(start);
    &value[start..end]
}

fn permission_definitions() -> Vec<PermissionDefinition> {
    let permissions = [
        (
            "guard_conversation_decision",
            "read",
            "Read conversation decisions",
            "查看会话判定",
            "会話判定を表示",
        ),
        (
            "guard_context",
            "evaluate",
            "Evaluate untrusted model context",
            "评估不可信模型上下文",
            "信頼されていないモデルコンテキストを評価",
        ),
        (
            "guard_detector_release",
            "activate",
            "Activate detector releases",
            "激活检测器版本",
            "検出器リリースを有効化",
        ),
        (
            "guard_detector_release",
            "create",
            "Create detector releases",
            "创建检测器版本",
            "検出器リリースを作成",
        ),
        (
            "guard_detector_release",
            "deactivate",
            "Deactivate detector releases",
            "停用检测器版本",
            "検出器リリースを無効化",
        ),
        (
            "guard_detector_release",
            "read",
            "Read detector releases",
            "查看检测器版本",
            "検出器リリースを表示",
        ),
        (
            "guard_message",
            "submit",
            "Submit guarded messages",
            "提交受保护消息",
            "保護対象メッセージを送信",
        ),
        (
            "guard_policy_release",
            "activate",
            "Activate policy releases",
            "激活策略版本",
            "ポリシーリリースを有効化",
        ),
        (
            "guard_policy_release",
            "create",
            "Create policy releases",
            "创建策略版本",
            "ポリシーリリースを作成",
        ),
        (
            "guard_policy_release",
            "deactivate",
            "Deactivate policy releases",
            "停用策略版本",
            "ポリシーリリースを無効化",
        ),
        (
            "guard_policy_release",
            "read",
            "Read policy releases",
            "查看策略版本",
            "ポリシーリリースを表示",
        ),
        (
            "guard_security_feedback",
            "create",
            "Create security feedback",
            "创建安全反馈",
            "セキュリティフィードバックを作成",
        ),
        (
            "guard_security_finding",
            "read",
            "Read security findings",
            "查看安全发现",
            "セキュリティ検出を表示",
        ),
        (
            "guard_security_finding",
            "review",
            "Review security findings",
            "复核安全发现",
            "セキュリティ検出をレビュー",
        ),
        (
            "guard_simulation",
            "execute",
            "Run Guard simulations",
            "运行守卫模拟",
            "Guard シミュレーションを実行",
        ),
    ];
    permissions
        .into_iter()
        .map(|(resource, operation, en, zh, ja)| {
            permission_definition(resource, operation, en, zh, ja)
        })
        .collect()
}

fn permission_definition(
    resource: &str,
    operation: &str,
    english: &str,
    chinese: &str,
    japanese: &str,
) -> PermissionDefinition {
    let i18n = [
        ("en", permission_text("Guard", english, operation, english)),
        (
            "ja",
            permission_text("Guard", japanese, operation, japanese),
        ),
        (
            "zh-CN",
            permission_text("守卫", chinese, operation, chinese),
        ),
    ]
    .into_iter()
    .map(|(locale, text)| (locale.to_owned(), text))
    .collect();
    PermissionDefinition {
        permission_key: format!("{resource}.{operation}"),
        module_key: "guard".to_owned(),
        group_key: resource.to_owned(),
        resource_key: resource.to_owned(),
        operation_key: operation.to_owned(),
        label: english.to_owned(),
        description: english.to_owned(),
        category: "LLM Guard".to_owned(),
        source_kind: "module_http".to_owned(),
        grant_mode: "direct".to_owned(),
        scope_kind: "none".to_owned(),
        object_key: String::new(),
        default_locale: "en".to_owned(),
        i18n,
    }
}

fn permission_text(module: &str, resource: &str, operation: &str, label: &str) -> PermissionText {
    PermissionText {
        module_label: module.to_owned(),
        group_label: "Guard management".to_owned(),
        resource_label: resource.to_owned(),
        operation_label: operation.to_owned(),
        label: label.to_owned(),
        description: label.to_owned(),
    }
}

fn permission_snapshot_hash(definitions: &[PermissionDefinition]) -> Result<String> {
    #[derive(Serialize)]
    struct DefinitionWithOwner<'a> {
        permission_key: &'a str,
        module_key: &'a str,
        group_key: &'a str,
        resource_key: &'a str,
        operation_key: &'a str,
        label: &'a str,
        description: &'a str,
        category: &'a str,
        source_kind: &'a str,
        grant_mode: &'a str,
        scope_kind: &'a str,
        object_key: &'a str,
        default_locale: &'a str,
        i18n: &'a BTreeMap<String, PermissionText>,
        source_owner: &'a str,
    }
    #[derive(Serialize)]
    struct SnapshotEntry {
        permission_key: String,
        definition_hash: String,
    }
    let mut entries = Vec::with_capacity(definitions.len());
    for definition in definitions {
        let payload = serde_json::to_vec(&DefinitionWithOwner {
            permission_key: &definition.permission_key,
            module_key: &definition.module_key,
            group_key: &definition.group_key,
            resource_key: &definition.resource_key,
            operation_key: &definition.operation_key,
            label: &definition.label,
            description: &definition.description,
            category: &definition.category,
            source_kind: &definition.source_kind,
            grant_mode: &definition.grant_mode,
            scope_kind: &definition.scope_kind,
            object_key: &definition.object_key,
            default_locale: &definition.default_locale,
            i18n: &definition.i18n,
            source_owner: SOURCE_OWNER,
        })?;
        entries.push(SnapshotEntry {
            permission_key: definition.permission_key.clone(),
            definition_hash: hex::encode(Sha256::digest(payload)),
        });
    }
    entries.sort_by(|left, right| left.permission_key.cmp(&right.permission_key));
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&entries)?)))
}

fn validate_endpoint(endpoint: &Url, development_http_hosts: &HashSet<String>) -> Result<()> {
    ensure!(
        endpoint.username().is_empty()
            && endpoint.password().is_none()
            && endpoint.query().is_none()
            && endpoint.fragment().is_none(),
        "Identity endpoint is invalid"
    );
    let host = endpoint
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Identity endpoint host is required"))?;
    match endpoint.scheme() {
        "https" => Ok(()),
        "http" if development_http_hosts.contains(host) => Ok(()),
        _ => bail!("Identity endpoint must use HTTPS outside explicit development hosts"),
    }
}

fn valid_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_catalog_has_unique_sorted_keys() {
        let definitions = permission_definitions();
        let keys = definitions
            .iter()
            .map(|definition| definition.permission_key.as_str())
            .collect::<Vec<_>>();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(keys, sorted);
        assert_eq!(permission_snapshot_hash(&definitions).unwrap().len(), 64);
    }

    #[test]
    fn permission_snapshot_hash_matches_the_go_sdk_wire_contract() {
        let definition = permission_definition(
            "guard_message",
            "submit",
            "Submit guarded messages",
            "提交受保护消息",
            "保護対象メッセージを送信",
        );
        assert_eq!(
            permission_snapshot_hash(&[definition]).unwrap(),
            "601b99a0d71411f27e79519716f8ea36ef88334f6e46b3d3318b66f81213d546"
        );
    }

    #[test]
    fn workload_exchange_signature_payload_is_exact_and_unambiguous() {
        let payload = exchange_signing_payload(
            "tenant-a",
            "guard-key-a",
            &Grant::new("permission_catalog", "read"),
            1_765_000_000_123,
            &[7_u8; 32],
        );
        assert_eq!(
            payload,
            [
                EXCHANGE_CONTRACT_VERSION,
                "tenant-a",
                APPLICATION_KEY,
                "guard-key-a",
                CATALOG_AUDIENCE,
                "1765000000123",
                "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
                "grant:cGVybWlzc2lvbl9jYXRhbG9n:cmVhZA",
            ]
            .join("\n")
        );
    }

    #[test]
    fn permission_source_snapshot_is_bound_to_owner_and_definition_hash() {
        let definitions = vec![permission_definition(
            "guard_message",
            "submit",
            "Submit guarded messages",
            "提交受保护消息",
            "保護対象メッセージを送信",
        )];
        let snapshot_hash = permission_snapshot_hash(&definitions).unwrap();
        let valid = PermissionSourceSnapshot {
            source_owner: SOURCE_OWNER.to_owned(),
            snapshot_hash: snapshot_hash.clone(),
            definitions: definitions.clone(),
        };
        validate_source_snapshot(&valid).unwrap();

        let mut wrong_owner = valid;
        wrong_owner.source_owner = "service:praxis-secret".to_owned();
        assert!(validate_source_snapshot(&wrong_owner).is_err());

        let wrong_hash = PermissionSourceSnapshot {
            source_owner: SOURCE_OWNER.to_owned(),
            snapshot_hash: "0".repeat(64),
            definitions,
        };
        assert!(validate_source_snapshot(&wrong_hash).is_err());
    }
}
