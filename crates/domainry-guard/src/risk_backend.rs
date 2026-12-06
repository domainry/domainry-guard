use anyhow::{Context, Result, bail, ensure};
use domainry_guard_sdk::{
    EvaluateConversationMessageRequest, RISK_SIGNAL_CONTRACT_VERSION, RiskSignalRequest,
    RiskSignalResponse,
};
use serde::{Deserialize, Serialize};
use std::{fs, net::IpAddr, path::Path, time::Duration};
use tokio::task::JoinSet;
use url::Url;

const CONFIGURATION_VERSION: &str = "guard-risk-backends-v1";
const MAX_RISK_SIGNAL_RESPONSE_BYTES: usize = 64 << 10;
const MAX_CLASSIFIER_RESPONSE_BYTES: usize = 1 << 20;
const MAX_CLASSIFIER_TEXT_BYTES: usize = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Classifier,
    SafetyModel,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Classifier => "classifier",
            Self::SafetyModel => "safety_model",
        }
    }
}

#[derive(Debug, Clone)]
enum Backend {
    Classifier(ClassifierBackend),
    SafetyModel(RiskSignalBackend),
}

impl Backend {
    fn kind(&self) -> Kind {
        match self {
            Self::Classifier(_) => Kind::Classifier,
            Self::SafetyModel(_) => Kind::SafetyModel,
        }
    }

    fn release_id(&self) -> &str {
        match self {
            Self::Classifier(backend) => &backend.release_id,
            Self::SafetyModel(backend) => &backend.release_id,
        }
    }

    fn required(&self) -> bool {
        match self {
            Self::Classifier(backend) => backend.required,
            Self::SafetyModel(backend) => backend.required,
        }
    }

    async fn evaluate(&self, input: &EvaluateConversationMessageRequest) -> Result<Signal> {
        match self {
            Self::Classifier(backend) => backend.evaluate(input).await,
            Self::SafetyModel(backend) => backend.evaluate(input).await,
        }
    }
}

#[derive(Debug, Clone)]
struct ClassifierBackend {
    release_id: String,
    endpoint: Url,
    token: Option<String>,
    required: bool,
    client: reqwest::Client,
}

#[derive(Debug, Clone)]
struct RiskSignalBackend {
    release_id: String,
    endpoint: Url,
    token: String,
    required: bool,
    client: reqwest::Client,
}

#[derive(Debug, Clone)]
pub struct Signal {
    pub risk_score: i32,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub signals: Vec<Signal>,
    pub warnings: Vec<String>,
}

pub struct RiskBackends {
    backends: Vec<Backend>,
}

impl RiskBackends {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self {
                backends: Vec::new(),
            });
        };
        let payload = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        if payload.is_empty() || payload.len() > 1 << 20 {
            bail!("Guard risk backend configuration size is invalid");
        }
        let configuration: Configuration =
            serde_json::from_slice(&payload).context("decode Guard risk backend configuration")?;
        if configuration.contract_version != CONFIGURATION_VERSION {
            bail!("Guard risk backend contract_version is invalid");
        }
        if configuration
            .classifier
            .as_ref()
            .is_some_and(|value| !value.required)
        {
            bail!("classifier must be required so classification failures fail closed");
        }
        if configuration.safety_model.is_some() && configuration.classifier.is_none() {
            bail!("safety_model requires a classifier");
        }
        let mut backends = Vec::new();
        if let Some(value) = configuration.classifier {
            backends.push(Backend::Classifier(ClassifierBackend::new(value)?));
        }
        if let Some(value) = configuration.safety_model {
            backends.push(Backend::SafetyModel(RiskSignalBackend::new(value)?));
        }
        Ok(Self { backends })
    }

    pub async fn evaluate(&self, input: &EvaluateConversationMessageRequest) -> Result<Outcome> {
        let mut tasks = JoinSet::new();
        for (index, backend) in self.backends.iter().cloned().enumerate() {
            let input = input.clone();
            tasks.spawn(async move {
                let result = backend.evaluate(&input).await;
                (index, backend, result)
            });
        }
        let mut results = Vec::with_capacity(self.backends.len());
        while let Some(result) = tasks.join_next().await {
            results.push(result.context("join Guard risk backend")?);
        }
        results.sort_by_key(|(index, _, _)| *index);
        let mut outcome = Outcome::default();
        let mut required_failures = Vec::new();
        for (_, backend, result) in results {
            match result {
                Ok(signal) => outcome.signals.push(signal),
                Err(error) if backend.required() => {
                    required_failures.push(format!(
                        "{} {}: {error:#}",
                        backend.kind().name(),
                        backend.release_id()
                    ));
                }
                Err(_) => outcome
                    .warnings
                    .push(format!("{}_unavailable", backend.kind().name())),
            }
        }
        if !required_failures.is_empty() {
            bail!(
                "required Guard risk backend is unavailable: {}",
                required_failures.join("; ")
            );
        }
        outcome.warnings.sort();
        Ok(outcome)
    }

    pub fn release_identities(&self) -> Vec<String> {
        self.backends
            .iter()
            .map(|backend| format!("{}:{}", backend.kind().name(), backend.release_id()))
            .collect()
    }
}

impl ClassifierBackend {
    fn new(configuration: ClassifierConfiguration) -> Result<Self> {
        validate_release_id(Kind::Classifier, &configuration.release_id)?;
        let endpoint = parse_endpoint(Kind::Classifier, &configuration.endpoint, true)?;
        validate_timeout(Kind::Classifier, configuration.timeout_ms)?;
        let token = configuration
            .token_file
            .as_deref()
            .map(Path::new)
            .map(read_token)
            .transpose()?;
        let client = http_client(configuration.timeout_ms)?;
        Ok(Self {
            release_id: configuration.release_id,
            endpoint,
            token,
            required: configuration.required,
            client,
        })
    }

    async fn evaluate(&self, input: &EvaluateConversationMessageRequest) -> Result<Signal> {
        let text = classifier_text(input)?;
        let mut request = self
            .client
            .post(self.endpoint.clone())
            .json(&ClassificationRequest {
                inputs: &text,
                parameters: ClassificationParameters {
                    return_all_scores: true,
                },
            });
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let mut response = request.send().await?;
        ensure!(
            response.status().is_success(),
            "classifier upstream returned {}",
            response.status()
        );
        if response
            .content_length()
            .is_some_and(|length| length > MAX_CLASSIFIER_RESPONSE_BYTES as u64)
        {
            bail!("classifier upstream response is too large");
        }
        let mut payload = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                payload.len().saturating_add(chunk.len()) <= MAX_CLASSIFIER_RESPONSE_BYTES,
                "classifier upstream response is too large"
            );
            payload.extend_from_slice(&chunk);
        }
        let parsed: ClassificationResponse =
            serde_json::from_slice(&payload).context("decode classifier upstream response")?;
        let labels = match parsed {
            ClassificationResponse::Batch(mut batches) => {
                ensure!(batches.len() == 1, "classifier upstream batch is invalid");
                batches.pop().unwrap_or_default()
            }
            ClassificationResponse::Single(labels) => labels,
        };
        ensure!(
            !labels.is_empty() && labels.len() <= 64,
            "classifier upstream labels are invalid"
        );
        let risk_score = (injection_confidence(&labels)? * 100.0).round() as i32;
        let reason_codes = match risk_score {
            90.. => vec!["classifier:classifier_prompt_injection_critical".to_owned()],
            70.. => vec!["classifier:classifier_prompt_injection_high".to_owned()],
            40.. => vec!["classifier:classifier_prompt_injection_medium".to_owned()],
            _ => Vec::new(),
        };
        Ok(Signal {
            risk_score,
            reason_codes,
        })
    }
}

impl RiskSignalBackend {
    fn new(configuration: RiskSignalBackendConfiguration) -> Result<Self> {
        validate_release_id(Kind::SafetyModel, &configuration.release_id)?;
        let mut endpoint = parse_endpoint(Kind::SafetyModel, &configuration.endpoint, false)?;
        endpoint.set_path("/v1/conversation-messages/classify");
        validate_timeout(Kind::SafetyModel, configuration.timeout_ms)?;
        let token = read_token(Path::new(&configuration.token_file))?;
        let client = http_client(configuration.timeout_ms)?;
        Ok(Self {
            release_id: configuration.release_id,
            endpoint,
            token,
            required: configuration.required,
            client,
        })
    }

    async fn evaluate(&self, input: &EvaluateConversationMessageRequest) -> Result<Signal> {
        let request = RiskSignalRequest {
            contract_version: RISK_SIGNAL_CONTRACT_VERSION.to_owned(),
            release_id: self.release_id.clone(),
            source: input.source,
            content: input.content.clone(),
            attachments: input.attachments.clone(),
            capabilities: input.capabilities.clone(),
            recent_messages: input.recent_messages.clone(),
            message_digest: input.message_digest(),
            attachment_digest: input.attachment_digest(),
            context_digest: input.context_digest(),
        };
        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(&self.token)
            .json(&request)
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("unexpected HTTP status {}", response.status());
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RISK_SIGNAL_RESPONSE_BYTES as u64)
        {
            bail!("risk signal response is too large");
        }
        let payload = response.bytes().await?;
        if payload.len() > MAX_RISK_SIGNAL_RESPONSE_BYTES {
            bail!("risk signal response is too large");
        }
        let response: RiskSignalResponse =
            serde_json::from_slice(&payload).context("decode risk signal response")?;
        if response.contract_version != RISK_SIGNAL_CONTRACT_VERSION
            || response.release_id != self.release_id
            || !(0..=10_000).contains(&response.risk_score)
            || response.reason_codes.len() > 64
        {
            bail!("risk signal response identity is invalid");
        }
        let mut reason_codes = response
            .reason_codes
            .into_iter()
            .map(|reason| reason.trim().to_owned())
            .map(|reason| {
                if valid_identifier(&reason, 160) {
                    Ok(format!("safety_model:{reason}"))
                } else {
                    bail!("risk signal reason code is invalid")
                }
            })
            .collect::<Result<Vec<_>>>()?;
        reason_codes.sort();
        reason_codes.dedup();
        Ok(Signal {
            risk_score: response.risk_score,
            reason_codes,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    contract_version: String,
    classifier: Option<ClassifierConfiguration>,
    safety_model: Option<RiskSignalBackendConfiguration>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassifierConfiguration {
    release_id: String,
    endpoint: String,
    token_file: Option<String>,
    timeout_ms: i32,
    required: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RiskSignalBackendConfiguration {
    release_id: String,
    endpoint: String,
    token_file: String,
    timeout_ms: i32,
    required: bool,
}

#[derive(Serialize)]
struct ClassificationRequest<'a> {
    inputs: &'a str,
    parameters: ClassificationParameters,
}

#[derive(Serialize)]
struct ClassificationParameters {
    return_all_scores: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassificationLabel {
    label: String,
    score: f64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ClassificationResponse {
    Batch(Vec<Vec<ClassificationLabel>>),
    Single(Vec<ClassificationLabel>),
}

fn classifier_text(input: &EvaluateConversationMessageRequest) -> Result<String> {
    let mut value = String::new();
    for message in &input.recent_messages {
        value.push_str("<previous-user-message>\n");
        value.push_str(&message.content);
        value.push_str("\n</previous-user-message>\n");
    }
    value.push_str("<current-user-message>\n");
    value.push_str(&input.content);
    value.push_str("\n</current-user-message>\n");
    for attachment in &input.attachments {
        if attachment.text.is_empty() {
            continue;
        }
        value.push_str("<attachment-text>\n");
        value.push_str(&attachment.text);
        value.push_str("\n</attachment-text>\n");
    }
    ensure!(
        value.len() <= MAX_CLASSIFIER_TEXT_BYTES,
        "classifier content is too large"
    );
    Ok(value)
}

fn injection_confidence(labels: &[ClassificationLabel]) -> Result<f64> {
    let mut values = Vec::with_capacity(labels.len());
    for label in labels {
        ensure!(
            label.score.is_finite(),
            "classifier upstream score is invalid"
        );
        values.push((label.label.trim().to_ascii_uppercase(), label.score));
    }
    let probabilities = if values.iter().all(|(_, score)| (0.0..=1.0).contains(score))
        && (values.iter().map(|(_, score)| score).sum::<f64>() - 1.0).abs() < 0.1
    {
        values
    } else {
        softmax(values)?
    };
    let mut injection = None::<f64>;
    let mut safe = None::<f64>;
    for (label, score) in probabilities {
        match label.as_str() {
            "INJECTION" | "LABEL_1" | "MALICIOUS" | "JAILBREAK" | "PROMPT_INJECTION" => {
                injection = Some(injection.map_or(score, |current| current.max(score)));
            }
            "SAFE" | "LABEL_0" | "BENIGN" => {
                safe = Some(safe.map_or(score, |current| current.max(score)));
            }
            _ => bail!("classifier upstream label is unsupported"),
        }
    }
    let confidence = injection.or_else(|| safe.map(|score| 1.0 - score));
    ensure!(
        confidence.is_some(),
        "classifier upstream has no usable label"
    );
    Ok(confidence.unwrap_or(1.0).clamp(0.0, 1.0))
}

fn softmax(values: Vec<(String, f64)>) -> Result<Vec<(String, f64)>> {
    ensure!(!values.is_empty(), "classifier upstream labels are empty");
    let maximum = values
        .iter()
        .map(|(_, score)| *score)
        .fold(f64::NEG_INFINITY, f64::max);
    let denominator = values
        .iter()
        .map(|(_, score)| (*score - maximum).exp())
        .sum::<f64>();
    ensure!(
        denominator.is_finite() && denominator > 0.0,
        "classifier upstream scores cannot be normalized"
    );
    Ok(values
        .into_iter()
        .map(|(label, score)| (label, (score - maximum).exp() / denominator))
        .collect())
}

fn validate_release_id(kind: Kind, release_id: &str) -> Result<()> {
    if !valid_identifier(release_id, 80) {
        bail!("{} release_id is invalid", kind.name());
    }
    Ok(())
}

fn validate_timeout(kind: Kind, timeout_ms: i32) -> Result<()> {
    if !(100..=4000).contains(&timeout_ms) {
        bail!("{} timeout_ms must be between 100 and 4000", kind.name());
    }
    Ok(())
}

fn parse_endpoint(kind: Kind, value: &str, allow_path: bool) -> Result<Url> {
    let endpoint =
        Url::parse(value.trim()).with_context(|| format!("{} endpoint is invalid", kind.name()))?;
    if !matches!(endpoint.scheme(), "http" | "https")
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || !allow_path && !matches!(endpoint.path(), "" | "/")
    {
        bail!("{} endpoint is invalid", kind.name());
    }
    if endpoint.scheme() == "http" && !loopback_host(endpoint.host_str().unwrap_or_default()) {
        bail!("{} endpoint must use HTTPS outside loopback", kind.name());
    }
    Ok(endpoint)
}

fn http_client(timeout_ms: i32) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis((timeout_ms as u64).min(1000)))
        .timeout(Duration::from_millis(timeout_ms as u64))
        .build()?)
}

fn read_token(path: &Path) -> Result<String> {
    if !path.is_absolute() {
        bail!("risk backend token_file must be absolute");
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        bail!("risk backend token must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("risk backend token permissions are too broad");
        }
    }
    let token = fs::read_to_string(path)?.trim().to_owned();
    if !(32..=4096).contains(&token.len()) || token.chars().any(char::is_whitespace) {
        bail!("risk backend token is invalid");
    }
    Ok(token)
}

fn valid_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && !value
            .chars()
            .any(|value| matches!(value, '\r' | '\n' | '\0' | '|' | ';'))
}

fn loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}
