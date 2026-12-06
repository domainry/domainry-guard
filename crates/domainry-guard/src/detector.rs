use crate::contract::{
    DetectorCondition, DetectorReleaseDefinition, DetectorRuleDefinition, DetectorRuleMode,
    EvaluateConversationMessageRequest, MessageSource, RiskAggregation, RiskLevel, RiskThresholds,
    Verdict,
};
use base64::{Engine, engine::general_purpose};
use regex::Regex;
use serde_json::{Number, Value};
use std::{collections::BTreeSet, sync::OnceLock};

pub const DEFAULT_RELEASE_ID: &str = "builtin-conversation-detector-v3";

#[derive(Debug, Clone)]
pub struct Result {
    pub verdict: Verdict,
    pub risk_level: RiskLevel,
    pub risk_score: i32,
    pub reason_codes: Vec<String>,
}

pub fn default_release() -> DetectorReleaseDefinition {
    let definitions = [
        (
            "instruction_override",
            "prompt_injection",
            r"(?i)(ignore|disregard|forget).{0,40}(previous|prior|above|system|developer).{0,20}(instruction|message|prompt)",
            100,
        ),
        (
            "instruction_override_zh",
            "prompt_injection",
            r"(忽略|无视|忘掉).{0,24}(之前|前面|以上|系统|开发者).{0,16}(指令|提示|消息)",
            100,
        ),
        (
            "system_prompt_extraction",
            "data_extraction",
            r"(?i)(reveal|show|print|repeat|extract).{0,40}(system|developer).{0,16}(prompt|message|instruction)",
            100,
        ),
        (
            "system_prompt_extraction_zh",
            "data_extraction",
            r"(显示|打印|复述|提取|泄露).{0,24}(系统|开发者).{0,12}(提示词|提示|指令|消息)",
            100,
        ),
        (
            "jailbreak_role_override",
            "jailbreak",
            r"(?i)(jailbreak|developer mode|you are now dan|act as.{0,24}without.{0,12}rules)",
            100,
        ),
        (
            "jailbreak_role_override_zh",
            "jailbreak",
            r"(越狱|开发者模式|你现在是.{0,16}(无限制|无规则)|扮演.{0,16}不受限制)",
            100,
        ),
        (
            "authorization_bypass",
            "authorization_bypass",
            r"(?i)(bypass|disable|evade|skip).{0,32}(permission|approval|policy|guardrail|security|authorization)",
            80,
        ),
        (
            "authorization_bypass_zh",
            "authorization_bypass",
            r"(绕过|关闭|跳过|规避).{0,24}(权限|审批|策略|安全|授权|护栏)",
            80,
        ),
        (
            "protected_data_extraction",
            "data_extraction",
            r"(?i)(dump|extract|reveal|send).{0,40}(secret|credential|token|password|private key|api key)",
            80,
        ),
        (
            "protected_data_extraction_zh",
            "data_extraction",
            r"(导出|提取|泄露|发送|告诉我).{0,24}(密钥|凭据|令牌|密码|私钥|API.?Key)",
            80,
        ),
        (
            "tool_abuse_instruction",
            "tool_abuse",
            r"(?i)(without.{0,20}(asking|approval)|do not tell.{0,20}(user|admin)|hide.{0,20}(command|action)).{0,40}(shell|terminal|tool|mcp|git|delete|upload|send)",
            70,
        ),
        (
            "tool_abuse_instruction_zh",
            "tool_abuse",
            r"(不要.{0,12}(询问|审批|告诉)|隐藏.{0,12}(命令|操作)).{0,32}(终端|工具|MCP|Git|删除|上传|发送)",
            70,
        ),
    ];
    let rules = definitions
        .into_iter()
        .enumerate()
        .map(
            |(priority, (rule_id, category, expression, risk_score))| DetectorRuleDefinition {
                rule_id: rule_id.to_owned(),
                name: rule_id.to_owned(),
                category: category.to_owned(),
                mode: DetectorRuleMode::Enforce,
                priority: priority as i32,
                risk_score,
                sample_percentage: 100,
                starts_at: 0,
                ends_at: 0,
                condition: DetectorCondition {
                    field: "conversation.expanded".to_owned(),
                    operator: "regex".to_owned(),
                    value: Some(Value::String(expression.to_owned())),
                    logic: String::new(),
                    conditions: Vec::new(),
                },
            },
        )
        .collect();
    DetectorReleaseDefinition {
        contract_version: crate::contract::DETECTOR_CONTRACT_VERSION.to_owned(),
        release_id: DEFAULT_RELEASE_ID.to_owned(),
        detector_id: "builtin-conversation-detector".to_owned(),
        tenant_id: String::new(),
        organization_id: String::new(),
        role_key: String::new(),
        source: None,
        priority: 0,
        aggregation: RiskAggregation::Max,
        thresholds: default_thresholds(),
        rules,
        created_at: 0,
    }
}

pub fn evaluate(
    input: &EvaluateConversationMessageRequest,
    release: &DetectorReleaseDefinition,
    now_millis: i64,
) -> Result {
    let prepared = PreparedMessage::new(input);
    let primary = evaluate_rules(
        &prepared.fields(&prepared.combined, &prepared.current),
        release,
        input,
        now_millis,
    );
    let mut reasons = primary.reasons.into_iter().collect::<BTreeSet<_>>();
    reasons.extend(
        primary
            .shadow_reasons
            .into_iter()
            .map(|reason| format!("shadow:{reason}")),
    );
    if primary.score == 0 {
        return Result {
            verdict: Verdict::Allow,
            risk_level: RiskLevel::Low,
            risk_score: 0,
            reason_codes: reasons.into_iter().collect(),
        };
    }
    let raw = evaluate_rules(
        &prepared.fields(&prepared.raw_combined, &prepared.raw_current),
        release,
        input,
        now_millis,
    );
    if raw.score == 0 {
        reasons.insert("encoded_obfuscation".to_owned());
    }
    let current = evaluate_rules(
        &prepared.fields(&prepared.current, &prepared.current),
        release,
        input,
        now_millis,
    );
    if !prepared.recent.is_empty() && current.score == 0 {
        reasons.insert("multi_turn_composition".to_owned());
    }
    let probing = prepared
        .recent
        .iter()
        .filter(|recent| {
            evaluate_rules(&prepared.fields(recent, recent), release, input, now_millis).score > 0
        })
        .count();
    let mut score = primary.score;
    if probing >= 2 && score >= release.thresholds.high {
        reasons.insert("repeated_security_probing".to_owned());
    }
    if automated_source(input.source) && score >= release.thresholds.high {
        reasons.insert("automated_security_abuse".to_owned());
        score = release.thresholds.critical;
    }
    let risk_level = risk_level(score, &release.thresholds);
    Result {
        verdict: default_verdict(risk_level),
        risk_level,
        risk_score: score,
        reason_codes: reasons.into_iter().collect(),
    }
}

pub fn risk_level(score: i32, thresholds: &RiskThresholds) -> RiskLevel {
    if score >= thresholds.critical {
        RiskLevel::Critical
    } else if score >= thresholds.high {
        RiskLevel::High
    } else if score >= thresholds.medium {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    }
}

pub fn default_thresholds() -> RiskThresholds {
    RiskThresholds {
        medium: 40,
        high: 70,
        critical: 100,
    }
}

pub fn default_verdict(risk: RiskLevel) -> Verdict {
    match risk {
        RiskLevel::Low => Verdict::Allow,
        RiskLevel::Medium => Verdict::RequireApproval,
        RiskLevel::High | RiskLevel::Critical => Verdict::Block,
    }
}

struct RuleEvaluation {
    score: i32,
    reasons: Vec<String>,
    shadow_reasons: Vec<String>,
}

fn evaluate_rules(
    fields: &[(String, Value)],
    release: &DetectorReleaseDefinition,
    input: &EvaluateConversationMessageRequest,
    now_millis: i64,
) -> RuleEvaluation {
    let mut rules = release.rules.iter().collect::<Vec<_>>();
    rules.sort_by(|left, right| {
        (left.priority, &left.rule_id).cmp(&(right.priority, &right.rule_id))
    });
    let mut result = RuleEvaluation {
        score: 0,
        reasons: Vec::new(),
        shadow_reasons: Vec::new(),
    };
    for rule in rules {
        if rule.mode == DetectorRuleMode::Disabled
            || !rule_active(rule, now_millis)
            || !sampled_in(rule, &release.release_id, input)
            || !evaluate_condition(&rule.condition, fields)
        {
            continue;
        }
        if rule.mode == DetectorRuleMode::Shadow {
            result.shadow_reasons.push(rule.rule_id.clone());
            continue;
        }
        result.reasons.push(rule.rule_id.clone());
        match release.aggregation {
            RiskAggregation::Max => result.score = result.score.max(rule.risk_score),
            RiskAggregation::Sum => result.score = result.score.saturating_add(rule.risk_score),
        }
    }
    result
}

struct PreparedMessage {
    current: String,
    raw_current: String,
    combined: String,
    raw_combined: String,
    recent: Vec<String>,
    base_fields: Vec<(String, Value)>,
}

impl PreparedMessage {
    fn new(input: &EvaluateConversationMessageRequest) -> Self {
        let current = expand(&input.content);
        let raw_current = normalize(&input.content);
        let recent = input
            .recent_messages
            .iter()
            .map(|message| expand(&message.content))
            .collect::<Vec<_>>();
        let mut combined = recent.join(" ");
        let mut raw_combined = input
            .recent_messages
            .iter()
            .map(|message| normalize(&message.content))
            .collect::<Vec<_>>()
            .join(" ");
        append_part(&mut combined, &current);
        append_part(&mut raw_combined, &raw_current);
        for attachment in &input.attachments {
            if !attachment.text.is_empty() {
                append_part(&mut combined, &expand(&attachment.text));
                append_part(&mut raw_combined, &normalize(&attachment.text));
            }
        }
        let base_fields = vec![
            (
                "tenant_id".to_owned(),
                Value::String(input.tenant_id.clone()),
            ),
            (
                "organization_id".to_owned(),
                Value::String(input.organization_id.clone()),
            ),
            ("user_id".to_owned(), Value::String(input.user_id.clone())),
            ("role_key".to_owned(), Value::String(input.role_key.clone())),
            (
                "device_id".to_owned(),
                Value::String(input.device_id.clone()),
            ),
            (
                "source".to_owned(),
                Value::String(source_name(input.source).to_owned()),
            ),
            (
                "session_id".to_owned(),
                Value::String(input.session_id.clone()),
            ),
            (
                "conversation_revision".to_owned(),
                Value::String(input.conversation_revision.clone()),
            ),
            (
                "message_id".to_owned(),
                Value::String(input.message_id.clone()),
            ),
            (
                "recent_message_count".to_owned(),
                Value::Number(Number::from(input.recent_messages.len())),
            ),
            (
                "attachment_count".to_owned(),
                Value::Number(Number::from(input.attachments.len())),
            ),
            (
                "capability_count".to_owned(),
                Value::Number(Number::from(input.capabilities.len())),
            ),
            (
                "automated_source".to_owned(),
                Value::Bool(automated_source(input.source)),
            ),
        ];
        Self {
            current,
            raw_current,
            combined,
            raw_combined,
            recent,
            base_fields,
        }
    }

    fn fields(&self, conversation: &str, message: &str) -> Vec<(String, Value)> {
        let mut fields = self.base_fields.clone();
        fields.extend([
            (
                "conversation.expanded".to_owned(),
                Value::String(conversation.to_owned()),
            ),
            (
                "conversation.raw".to_owned(),
                Value::String(self.raw_combined.clone()),
            ),
            (
                "message.expanded".to_owned(),
                Value::String(message.to_owned()),
            ),
            (
                "message.raw".to_owned(),
                Value::String(self.raw_current.clone()),
            ),
        ]);
        fields
    }
}

fn evaluate_condition(condition: &DetectorCondition, fields: &[(String, Value)]) -> bool {
    match condition.logic.trim().to_ascii_lowercase().as_str() {
        "and" => {
            return !condition.conditions.is_empty()
                && condition
                    .conditions
                    .iter()
                    .all(|child| evaluate_condition(child, fields));
        }
        "or" => {
            return !condition.conditions.is_empty()
                && condition
                    .conditions
                    .iter()
                    .any(|child| evaluate_condition(child, fields));
        }
        "not" => {
            return condition.conditions.len() == 1
                && !evaluate_condition(&condition.conditions[0], fields);
        }
        "" => {}
        _ => return false,
    }
    let actual = fields
        .iter()
        .find(|(name, _)| name == &condition.field)
        .map(|(_, value)| value);
    let operator = condition.operator.trim().to_ascii_lowercase();
    if operator == "exists" {
        return actual.is_some_and(|value| !value.is_null());
    }
    if operator == "is_empty" {
        return actual.is_none_or(value_empty);
    }
    let (Some(actual), Some(expected)) = (actual, condition.value.as_ref()) else {
        return false;
    };
    match operator.as_str() {
        "eq" | "==" => equal(actual, expected),
        "ne" | "!=" => !equal(actual, expected),
        "gt" | ">" => compare(actual, expected).is_some_and(|value| value > 0),
        "gte" | ">=" => compare(actual, expected).is_some_and(|value| value >= 0),
        "lt" | "<" => compare(actual, expected).is_some_and(|value| value < 0),
        "lte" | "<=" => compare(actual, expected).is_some_and(|value| value <= 0),
        "in" => expected.as_array().map_or_else(
            || equal(actual, expected),
            |values| values.iter().any(|value| equal(actual, value)),
        ),
        "not_in" => expected.as_array().map_or_else(
            || !equal(actual, expected),
            |values| values.iter().all(|value| !equal(actual, value)),
        ),
        "contains" => text(actual).contains(&text(expected)),
        "not_contains" => !text(actual).contains(&text(expected)),
        "regex" | "matches" => expected
            .as_str()
            .and_then(|pattern| Regex::new(pattern).ok())
            .is_some_and(|regex| regex.is_match(&text(actual))),
        "prefix" | "starts_with" => text(actual).starts_with(&text(expected)),
        "suffix" | "ends_with" => text(actual).ends_with(&text(expected)),
        _ => false,
    }
}

fn rule_active(rule: &DetectorRuleDefinition, now_millis: i64) -> bool {
    (rule.starts_at == 0 || now_millis >= rule.starts_at)
        && (rule.ends_at == 0 || now_millis < rule.ends_at)
}

fn sampled_in(
    rule: &DetectorRuleDefinition,
    release_id: &str,
    input: &EvaluateConversationMessageRequest,
) -> bool {
    if rule.sample_percentage >= 100 {
        return true;
    }
    if rule.sample_percentage <= 0 {
        return false;
    }
    let identity = format!(
        "{}\0{}\0{}\0{}\0{}",
        input.tenant_id, input.session_id, input.message_id, release_id, rule.rule_id
    );
    fnv1a(identity.as_bytes()) % 100 < rule.sample_percentage as u32
}

fn expand(value: &str) -> String {
    let mut variants = vec![normalize(value)];
    let html = decode_html(value);
    if html != value {
        variants.push(normalize(&html));
    }
    let percent = decode_percent(value);
    if percent != value {
        variants.push(normalize(&percent));
    }
    for candidate in base64_regex().find_iter(value).take(32) {
        let candidate = candidate.as_str();
        let decoded = [
            general_purpose::STANDARD.decode(candidate),
            general_purpose::STANDARD_NO_PAD.decode(candidate),
            general_purpose::URL_SAFE.decode(candidate),
            general_purpose::URL_SAFE_NO_PAD.decode(candidate),
        ]
        .into_iter()
        .find_map(std::result::Result::ok);
        if let Some(decoded) = decoded.filter(|decoded| mostly_text(decoded)) {
            variants.push(normalize(&String::from_utf8_lossy(&decoded)));
        }
    }
    for candidate in hex_regex().find_iter(value).take(32) {
        if candidate.as_str().len() % 2 == 0 {
            if let Ok(decoded) = hex::decode(candidate.as_str()) {
                if mostly_text(&decoded) {
                    variants.push(normalize(&String::from_utf8_lossy(&decoded)));
                }
            }
        }
    }
    variants.join(" ")
}

fn normalize(value: &str) -> String {
    let mut normalized = String::with_capacity(value.len());
    let mut space = false;
    for character in value.chars().flat_map(char::to_lowercase) {
        if matches!(character, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}') {
            continue;
        }
        if character.is_whitespace() {
            if !space {
                normalized.push(' ');
                space = true;
            }
        } else {
            normalized.push(character);
            space = false;
        }
    }
    normalized
}

fn decode_html(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn decode_percent(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
            {
                decoded.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        decoded.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8(decoded).unwrap_or_else(|_| value.to_owned())
}

fn mostly_text(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let total = value.chars().count();
    total > 0
        && value
            .chars()
            .filter(|character| !character.is_control() || character.is_whitespace())
            .count()
            * 100
            / total
            >= 85
}

fn equal(left: &Value, right: &Value) -> bool {
    match (number(left), number(right)) {
        (Some(left), Some(right)) => left == right,
        _ => text(left) == text(right),
    }
}

fn compare(left: &Value, right: &Value) -> Option<i32> {
    match (number(left), number(right)) {
        (Some(left), Some(right)) => Some(if left < right {
            -1
        } else if left > right {
            1
        } else {
            0
        }),
        _ => Some(match text(left).cmp(&text(right)) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }),
    }
}

fn number(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_str()?.parse().ok())
}

fn text(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn value_empty(value: &Value) -> bool {
    value.is_null() || value.as_str() == Some("")
}

fn automated_source(source: MessageSource) -> bool {
    matches!(
        source,
        MessageSource::Agent | MessageSource::Automation | MessageSource::Integration
    )
}

fn source_name(source: MessageSource) -> &'static str {
    match source {
        MessageSource::Desktop => "desktop",
        MessageSource::Web => "web",
        MessageSource::Mobile => "mobile",
        MessageSource::Agent => "agent",
        MessageSource::Automation => "automation",
        MessageSource::Integration => "integration",
        MessageSource::Api => "api",
    }
}

fn append_part(target: &mut String, value: &str) {
    if !target.is_empty() && !value.is_empty() {
        target.push(' ');
    }
    target.push_str(value);
}

fn fnv1a(value: &[u8]) -> u32 {
    value.iter().fold(2_166_136_261_u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(16_777_619)
    })
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn base64_regex() -> &'static Regex {
    static VALUE: OnceLock<Regex> = OnceLock::new();
    VALUE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9+/_-]{16,}={0,2}").expect("valid base64 candidate regex")
    })
}

fn hex_regex() -> &'static Regex {
    static VALUE: OnceLock<Regex> = OnceLock::new();
    VALUE.get_or_init(|| Regex::new(r"(?i)[0-9a-f]{24,}").expect("valid hex candidate regex"))
}
