use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::FeralError;
use crate::ledger::{redact_secrets, AttackSurface, Ledger, LlmTrace};
use crate::orchestrator::{route_template, Hypothesis, Planner};
use crate::scope::Scope;
use crate::skills::SkillSet;
use crate::tool::VulnClass;

pub const DEFAULT_CLAUDE_MODEL: &str = "claude-sonnet-4-6";
pub const ANTHROPIC_VERSION: &str = "2026-10-21";
pub const DEFAULT_OPENAI_MODEL: &str = "gpt-4o-mini";

const TOOL_NAME: &str = "submit_hypotheses";
const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_TOKENS: u32 = 2048;
const MAX_SURFACE_CHARS: usize = 3000;
const MAX_SKILL_CHARS: usize = 2500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Creativity {
    #[default]
    Balanced,
    Creative,
}

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub system: String,
    pub user: String,
    pub tool_name: String,
    pub tool_description: String,
    pub tool_schema: Value,
    pub max_tokens: u32,
    pub temperature: Option<f32>,
}

fn redact_json(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_json).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, redact_json(value)))
                .collect(),
        ),
        other => other,
    }
}

impl LlmRequest {
    pub fn redacted(mut self) -> Self {
        self.system = redact_secrets(&self.system);
        self.user = redact_secrets(&self.user);
        self.tool_description = redact_secrets(&self.tool_description);
        self.tool_schema = redact_json(self.tool_schema);
        self
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LlmUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
}

impl LlmUsage {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cached_input_tokens)
    }
}

#[derive(Debug, Clone, Default)]
pub struct LlmCompletion {
    pub tool_input: Option<Value>,
    pub text: Option<String>,
    pub tokens: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub cost_usd: f64,
}

impl LlmCompletion {
    pub fn usage(&self) -> LlmUsage {
        LlmUsage {
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cached_input_tokens: self.cached_input_tokens,
        }
    }

    pub fn with_usage(mut self, usage: LlmUsage) -> Self {
        self.tokens = usage.total_tokens();
        self.input_tokens = usage.input_tokens;
        self.output_tokens = usage.output_tokens;
        self.cached_input_tokens = usage.cached_input_tokens;
        self
    }
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;

    fn model_name(&self) -> &str {
        self.name()
    }

    async fn complete(&self, request: LlmRequest) -> Result<LlmCompletion, FeralError>;

    fn tokens_used(&self) -> u64 {
        0
    }
}

pub struct AnthropicProvider {
    client: reqwest::Client,
    api_key: String,
    model: String,
    base_url: String,
    tokens_used: AtomicU64,
}

impl AnthropicProvider {
    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            api_key: api_key.into(),
            model: model.into(),
            base_url: DEFAULT_ANTHROPIC_BASE_URL.to_string(),
            tokens_used: AtomicU64::new(0),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn model(&self) -> &str {
        &self.model
    }
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn name(&self) -> &str {
        "anthropic"
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn tokens_used(&self) -> u64 {
        self.tokens_used.load(Ordering::Relaxed)
    }

    async fn complete(&self, request: LlmRequest) -> Result<LlmCompletion, FeralError> {
        let request = request.redacted();
        let body = json!({
            "model": self.model,
            "max_tokens": request.max_tokens,
            "system": request.system,
            "messages": [{ "role": "user", "content": request.user }],
            "temperature": request.temperature.unwrap_or(0.0),
            "tools": [{
                "name": request.tool_name,
                "description": request.tool_description,
                "input_schema": request.tool_schema,
            }],
            "tool_choice": { "type": "auto", "disable_parallel_tool_use": true }
        });
        let url = format!("{}/v1/messages", self.base_url.trim_end_matches('/'));

        let response = self
            .client
            .post(url)
            .timeout(REQUEST_TIMEOUT)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|err| FeralError::Llm(format!("transport error: {err}")))?;

        let status = response.status();
        if !status.is_success() {
            let raw = response.text().await.unwrap_or_default();
            let snippet: String = raw.chars().take(500).collect();
            return Err(FeralError::Llm(format!(
                "HTTP {} from Messages API: {snippet}",
                status.as_u16()
            )));
        }

        let payload: Value = response
            .json()
            .await
            .map_err(|err| FeralError::Llm(format!("invalid JSON response: {err}")))?;

        let usage = LlmUsage {
            input_tokens: payload
                .pointer("/usage/input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(
                    payload
                        .pointer("/usage/cache_creation_input_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                ),
            output_tokens: payload
                .pointer("/usage/output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cached_input_tokens: payload
                .pointer("/usage/cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        let used = usage.total_tokens();
        self.tokens_used.fetch_add(used, Ordering::Relaxed);

        let blocks = payload
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| FeralError::Planner("response has no content blocks".to_string()))?;

        let mut text = String::new();
        for block in blocks {
            match block.get("type").and_then(Value::as_str) {
                Some("tool_use")
                    if block.get("name").and_then(Value::as_str)
                        == Some(request.tool_name.as_str()) =>
                {
                    let input = block.get("input").cloned().ok_or_else(|| {
                        FeralError::Planner("tool_use block has no input".to_string())
                    })?;
                    return Ok(LlmCompletion {
                        tool_input: Some(input),
                        text: None,
                        ..LlmCompletion::default()
                    }
                    .with_usage(usage));
                }
                Some("text") => {
                    if let Some(chunk) = block.get("text").and_then(Value::as_str) {
                        text.push_str(chunk);
                    }
                }
                _ => {}
            }
        }

        let stop = payload
            .get("stop_reason")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        Ok(LlmCompletion {
            tool_input: None,
            text: Some(format!(
                "model did not call {} (stop_reason: {stop}): {}",
                request.tool_name, text
            )),
            ..LlmCompletion::default()
        }
        .with_usage(usage))
    }
}

pub struct OpenAiCompatibleProvider {
    client: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
    model: String,
    tokens_used: AtomicU64,
}

impl OpenAiCompatibleProvider {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            base_url: base_url.into(),
            api_key,
            model: model.into(),
            tokens_used: AtomicU64::new(0),
        }
    }

    pub fn model(&self) -> &str {
        &self.model
    }
}

#[async_trait]
impl LlmProvider for OpenAiCompatibleProvider {
    fn name(&self) -> &str {
        "openai_compatible"
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn tokens_used(&self) -> u64 {
        self.tokens_used.load(Ordering::Relaxed)
    }

    async fn complete(&self, request: LlmRequest) -> Result<LlmCompletion, FeralError> {
        let request = request.redacted();
        let body = json!({
            "model": self.model,
            "max_tokens": request.max_tokens,
            "temperature": request.temperature.unwrap_or(0.0),
            "messages": [
                { "role": "system", "content": request.system },
                { "role": "user", "content": request.user }
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": request.tool_name,
                    "description": request.tool_description,
                    "parameters": request.tool_schema,
                }
            }],
            "tool_choice": "auto"
        });
        let url = format!("{}/chat/completions", self.base_url.trim_end_matches('/'));

        let mut builder = self
            .client
            .post(url)
            .timeout(REQUEST_TIMEOUT)
            .header("content-type", "application/json");
        if let Some(key) = &self.api_key {
            builder = builder.bearer_auth(key);
        }
        let response = builder
            .json(&body)
            .send()
            .await
            .map_err(|err| FeralError::Llm(format!("transport error: {err}")))?;

        let status = response.status();
        if !status.is_success() {
            let raw = response.text().await.unwrap_or_default();
            return Err(FeralError::Llm(format!(
                "HTTP {} from chat/completions: {}",
                status.as_u16(),
                raw.chars().take(500).collect::<String>()
            )));
        }

        let payload: Value = response
            .json()
            .await
            .map_err(|err| FeralError::Llm(format!("invalid JSON response: {err}")))?;

        let prompt_tokens = payload
            .pointer("/usage/prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cached_input_tokens = payload
            .pointer("/usage/prompt_tokens_details/cached_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(prompt_tokens);
        let output_tokens = payload
            .pointer("/usage/completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                payload
                    .pointer("/usage/total_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .saturating_sub(prompt_tokens)
            });
        let usage = LlmUsage {
            input_tokens: prompt_tokens.saturating_sub(cached_input_tokens),
            output_tokens,
            cached_input_tokens,
        };
        let used = usage.total_tokens();
        self.tokens_used.fetch_add(used, Ordering::Relaxed);

        let message = payload
            .pointer("/choices/0/message")
            .ok_or_else(|| FeralError::Planner("response has no choices[0].message".into()))?;

        if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
            for call in calls {
                let function = call.get("function").unwrap_or(&Value::Null);
                if function.get("name").and_then(Value::as_str) != Some(request.tool_name.as_str())
                {
                    continue;
                }
                let arguments = function
                    .get("arguments")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FeralError::Planner("tool call has no arguments".to_string()))?;
                let input: Value = serde_json::from_str(arguments).map_err(|err| {
                    FeralError::Planner(format!("tool arguments are not JSON: {err}"))
                })?;
                return Ok(LlmCompletion {
                    tool_input: Some(input),
                    text: None,
                    ..LlmCompletion::default()
                }
                .with_usage(usage));
            }
        }

        Ok(LlmCompletion {
            tool_input: decode_tool_call(
                message.get("content").and_then(Value::as_str).unwrap_or(""),
                request.tool_name.as_str(),
            ),
            text: message
                .get("content")
                .and_then(Value::as_str)
                .map(str::to_string),
            ..LlmCompletion::default()
        }
        .with_usage(usage))
    }
}

fn decode_tool_call(text: &str, tool_name: &str) -> Option<Value> {
    let body = &text[text.find('{')?..];
    let raw = &body[..balanced_end(body)?];
    let value: Value = serde_json::from_str(raw)
        .or_else(|_| serde_json::from_str(&repair_backslashes(raw)))
        .ok()?;
    let decoded = if let Some(name) = value.get("name").and_then(Value::as_str) {
        if name != tool_name {
            return None;
        }
        let arguments = value
            .get("arguments")
            .or_else(|| value.get("input"))
            .or_else(|| value.get("parameters"))?;
        match arguments {
            Value::String(raw) => serde_json::from_str(raw).ok()?,
            other => other.clone(),
        }
    } else {
        value
    };
    with_hypotheses_array(decoded, raw)
}

fn with_hypotheses_array(value: Value, raw: &str) -> Option<Value> {
    if value.get("hypotheses").map(Value::is_array) == Some(true) {
        return Some(value);
    }
    let key = raw.find("\"hypotheses\"")?;
    let start = raw[key..].find('[')? + key;
    let end = start + balanced_end(&raw[start..])?;
    let parsed: Value = serde_json::from_str(&raw[start..end])
        .or_else(|_| serde_json::from_str(&repair_backslashes(&raw[start..end])))
        .ok()?;
    parsed.as_array().map(|_| json!({ "hypotheses": parsed }))
}

fn balanced_end(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, character) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if in_string => escaped = true,
            '"' => in_string = !in_string,
            '{' | '[' if !in_string => depth += 1,
            '}' | ']' if !in_string => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn repair_backslashes(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        match chars.peek().copied() {
            Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' | 'u') => out.push(character),
            _ => out.push_str("\\\\"),
        }
    }
    out
}

pub struct ReplayProvider {
    responses: Vec<LlmCompletion>,
    next: AtomicUsize,
}

impl ReplayProvider {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, FeralError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|err| {
            FeralError::Config(format!(
                "cannot read replay cassette {}: {err}",
                path.display()
            ))
        })?;
        let parsed: Value = serde_json::from_str(&raw).map_err(|err| {
            FeralError::Config(format!("invalid replay cassette {}: {err}", path.display()))
        })?;
        let entries = parsed
            .get("responses")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                FeralError::Config(format!(
                    "replay cassette {} has no responses array",
                    path.display()
                ))
            })?;

        let mut responses = Vec::with_capacity(entries.len());
        for entry in entries {
            let tool_input = entry
                .get("tool_input")
                .or_else(|| entry.get("input"))
                .cloned();
            if tool_input.is_none() {
                return Err(FeralError::Config(format!(
                    "replay cassette {} has an entry without tool_input",
                    path.display()
                )));
            }
            let tokens = entry.get("tokens").and_then(Value::as_u64).unwrap_or(0);
            let usage = LlmUsage {
                input_tokens: entry
                    .get("input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(tokens),
                output_tokens: entry
                    .get("output_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                cached_input_tokens: entry
                    .get("cached_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            };
            responses.push(
                LlmCompletion {
                    tool_input,
                    text: None,
                    ..LlmCompletion::default()
                }
                .with_usage(usage),
            );
        }
        Ok(Self {
            responses,
            next: AtomicUsize::new(0),
        })
    }

    pub fn from_responses(responses: Vec<Value>) -> Self {
        Self {
            responses: responses
                .into_iter()
                .map(|tool_input| LlmCompletion {
                    tool_input: Some(tool_input),
                    text: None,
                    ..LlmCompletion::default()
                })
                .collect(),
            next: AtomicUsize::new(0),
        }
    }

    pub fn remaining(&self) -> usize {
        self.responses
            .len()
            .saturating_sub(self.next.load(Ordering::Relaxed))
    }
}

#[async_trait]
impl LlmProvider for ReplayProvider {
    fn name(&self) -> &str {
        "replay"
    }

    fn model_name(&self) -> &str {
        "replay"
    }

    async fn complete(&self, request: LlmRequest) -> Result<LlmCompletion, FeralError> {
        let index = self.next.fetch_add(1, Ordering::SeqCst);
        let Some(completion) = self.responses.get(index).cloned() else {
            return Err(FeralError::Llm(format!(
                "replay cassette exhausted: no recorded response for tool '{}'",
                request.tool_name
            )));
        };
        Ok(completion)
    }
}

fn system_prompt(max_hypotheses: usize, skills: &str, creativity: Creativity) -> String {
    let mut prompt = format!(
        "You are the planning stage of FERAL, an authorized security verification harness. \
Decompose the engagement's current attack surface into a small, ranked set of concrete, testable hypotheses.\n\n\
Rules:\n\
- Use only the targets listed by the operator, verbatim. Never invent hosts or URLs.\n\
- One hypothesis per (method, route, parameter, vuln_class, actor_role) tuple; never repeat a tuple.\n\
- Prefer the least intrusive test that can produce machine-checkable evidence first.\n\
- Active verifiable classes: `idor`, `auth_bypass`, `ssrf`, `rce`. Map a hypothesis about missing authentication, an exposed sensitive endpoint or another account's data to `auth_bypass` or `idor`. Use `recon` or `info_disclosure` only when no differential request can prove the issue.\n\
- `priority` is 0.0-1.0, higher meaning test sooner.\n\
- Call the `{TOOL_NAME}` tool exactly once with at most {max_hypotheses} hypotheses, highest priority first. \
Always answer with the tool call, never with prose. "
    );
    prompt.push_str(
        "Scope allowlists, request rate limits and destructive-method blocks are enforced by deterministic policy in FERAL; do not add your own caveats.",
    );
    if creativity == Creativity::Creative {
        prompt.push_str(
            "\n\nCreative mode: explore divergent hypotheses. Propose multi-step setup chains (step 1 extract -> step 2 inject using {{name}}), parameter-pollution and ID-swapping variants, and probes of shadow routes or endpoints that rejected candidates did not cover. Use the recent negative-control feedback to pivot away from dead ends. Setup steps must stay inside the engagement scope and strict JSON schema; Rust differential verifiers remain the truth gate.",
        );
    }
    if !skills.trim().is_empty() {
        prompt.push_str(
            "\n\nMatched methodology playbooks (only the ones relevant to the observed \
technologies and vulnerability classes are included):\n",
        );
        prompt.push_str(skills);
    }
    prompt
}

fn hypothesis_schema(max_hypotheses: usize) -> Value {
    json!({
        "type": "object",
        "properties": {
            "hypotheses": {
                "type": "array",
                "minItems": 1,
                "maxItems": max_hypotheses,
                "items": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "One of the engagement targets, verbatim."
                        },
                        "method": {
                            "type": "string",
                            "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                            "description": "HTTP method to test."
                        },
                        "route": {
                            "type": "string",
                            "description": "Path or route template, e.g. /rest/basket/{id}."
                        },
                        "parameter": {
                            "type": "string",
                            "description": "Name of the parameter under test, if any."
                        },
                        "actor": {
                            "type": "string",
                            "description": "Named role the request runs as (anon, user_a, user_b, admin)."
                        },
                        "vuln_class": {
                            "type": "string",
                            "description": "Prefer idor, auth_bypass, ssrf or rce. Missing authentication or another account's data is auth_bypass or idor, not recon or info_disclosure.",
                            "enum": VulnClass::ALL.iter().map(|class| class.as_str()).collect::<Vec<_>>()
                        },
                        "technique": {
                            "type": "string",
                            "description": "Short human-readable name of the test."
                        },
                        "priority": { "type": "number", "minimum": 0, "maximum": 1 },
                        "rationale": {
                            "type": "string",
                            "description": "Why this test is worth running first."
                        },
                        "setup": {
                            "type": "object",
                            "description": "Optional creative 2-step setup: step 1 extracts values for step 2 inject.",
                            "properties": {
                                "role": { "type": "string" },
                                "method": { "type": "string" },
                                "location": { "type": "string" },
                                "body": { "type": "string" },
                                "extract": {
                                    "type": "object",
                                    "additionalProperties": { "type": "string" }
                                }
                            },
                            "required": ["role", "location"]
                        }
                    },
                    "required": ["target", "vuln_class", "technique", "priority", "rationale"]
                }
            }
        },
        "required": ["hypotheses"]
    })
}

fn build_request(
    max_hypotheses: usize,
    scope: &Scope,
    surface: &AttackSurface,
    skills: &str,
    creativity: Creativity,
) -> LlmRequest {
    let targets = scope.targets.join("\n- ");
    let state = if surface.is_empty() {
        "(recon produced no endpoints yet)".to_string()
    } else {
        surface.compact_state(MAX_SURFACE_CHARS)
    };
    let user = format!(
        "Engagement targets (verbatim):\n- {targets}\n\nCurrent attack surface (compact state):\n{state}\n\n\
Produce at most {max_hypotheses} ranked hypotheses."
    );

    LlmRequest {
        system: system_prompt(max_hypotheses, skills, creativity),
        user,
        tool_name: TOOL_NAME.to_string(),
        tool_description: "Submit the engagement's ranked security hypotheses. Call exactly once."
            .to_string(),
        tool_schema: hypothesis_schema(max_hypotheses),
        max_tokens: MAX_TOKENS,
        temperature: Some(if creativity == Creativity::Creative {
            0.7
        } else {
            0.0
        }),
    }
}

fn parse_hypotheses(input: &Value, max_hypotheses: usize) -> Result<Vec<Hypothesis>, FeralError> {
    let items = input
        .get("hypotheses")
        .and_then(Value::as_array)
        .ok_or_else(|| FeralError::Planner(format!("{TOOL_NAME} input has no hypotheses array")))?;

    let mut hypotheses = Vec::with_capacity(items.len());
    for item in items {
        let target = item
            .get("target")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|target| !target.is_empty())
            .ok_or_else(|| FeralError::Planner("hypothesis is missing a target".to_string()))?;
        let class_raw = item
            .get("vuln_class")
            .and_then(Value::as_str)
            .ok_or_else(|| FeralError::Planner("hypothesis is missing vuln_class".to_string()))?;
        let class = VulnClass::from_str(class_raw).map_err(|_| {
            FeralError::Planner(format!("unknown vuln_class from planner: {class_raw}"))
        })?;

        let method = item
            .get("method")
            .and_then(Value::as_str)
            .map(|value| value.to_ascii_uppercase())
            .filter(|value| matches!(value.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"))
            .unwrap_or_else(|| "GET".to_string());
        let route = item
            .get("route")
            .and_then(Value::as_str)
            .map(route_template)
            .unwrap_or_else(|| route_template(target));

        hypotheses.push(
            Hypothesis::new(
                target,
                class,
                item.get("technique")
                    .and_then(Value::as_str)
                    .unwrap_or("unspecified"),
                item.get("priority")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.5)
                    .clamp(0.0, 1.0) as f32,
                item.get("rationale")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )
            .with_request(
                method,
                route,
                item.get("parameter")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                item.get("actor").and_then(Value::as_str).unwrap_or("anon"),
            )
            .with_location(
                item.get("location")
                    .and_then(Value::as_str)
                    .unwrap_or(target),
            )
            .with_setup(crate::chain::parse_setup(item.get("setup"))),
        );
    }

    hypotheses.sort_by(|a, b| b.priority.total_cmp(&a.priority));
    hypotheses.truncate(max_hypotheses);
    Ok(hypotheses)
}

fn retain_in_scope(hypotheses: Vec<Hypothesis>, scope: &Scope) -> Vec<Hypothesis> {
    hypotheses
        .into_iter()
        .filter(|hypothesis| {
            let in_scope = scope.targets.iter().any(|target| {
                target.trim_end_matches('/') == hypothesis.target.trim_end_matches('/')
            });
            if !in_scope {
                tracing::warn!(
                    target = %hypothesis.target,
                    "dropping planner hypothesis outside engagement scope"
                );
            }
            in_scope
        })
        .collect()
}

pub struct LlmPlanner {
    provider: std::sync::Arc<dyn LlmProvider>,
    max_hypotheses: usize,
    creativity: Creativity,
    ledger: Option<Ledger>,
    trace_path: Option<PathBuf>,
    subagent: String,
    iteration: AtomicU64,
}

impl LlmPlanner {
    pub fn new(provider: std::sync::Arc<dyn LlmProvider>, max_hypotheses: usize) -> Self {
        Self {
            provider,
            max_hypotheses: max_hypotheses.max(1),
            creativity: Creativity::Balanced,
            ledger: None,
            trace_path: None,
            subagent: "CreativeExplorer".to_string(),
            iteration: AtomicU64::new(0),
        }
    }

    pub fn with_creativity(mut self, creativity: Creativity) -> Self {
        self.creativity = creativity;
        self
    }

    pub fn with_trace(mut self, ledger: Ledger) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub fn with_trace_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.trace_path = Some(path.into());
        self
    }

    pub fn with_subagent(mut self, subagent: impl Into<String>) -> Self {
        self.subagent = subagent.into();
        self
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_trace(
        &self,
        iteration: u64,
        prompt: &str,
        response: &str,
        parsed_ok: bool,
        usage: LlmUsage,
        cost_usd: f64,
        latency_ms: u64,
    ) {
        let trace = LlmTrace::new(
            iteration,
            self.subagent.clone(),
            self.provider.name().to_string(),
            prompt,
            response,
            parsed_ok,
            usage.input_tokens,
            usage.output_tokens,
            latency_ms,
        )
        .with_spend(usage.cached_input_tokens, cost_usd);
        let result = if let Some(ledger) = &self.ledger {
            ledger.record_llm_trace(&trace).await
        } else if let Some(path) = &self.trace_path {
            match Ledger::open(path).await {
                Ok(ledger) => ledger.record_llm_trace(&trace).await,
                Err(err) => Err(err),
            }
        } else {
            return;
        };
        if let Err(err) = result {
            tracing::warn!(%err, "failed to persist LLM decision trace");
        }
    }

    pub fn provider_name(&self) -> &str {
        self.provider.name()
    }

    async fn request(
        &self,
        scope: &Scope,
        surface: &AttackSurface,
        skills: &SkillSet,
    ) -> Result<Vec<Hypothesis>, FeralError> {
        let signals = surface.signals();
        let skill_context = skills.prompt_context(&signals, MAX_SKILL_CHARS);
        let request = build_request(
            self.max_hypotheses,
            scope,
            surface,
            &skill_context,
            self.creativity,
        )
        .redacted();

        let prompt = format!("{}\n\n{}", request.system, request.user);
        let started = Instant::now();
        let iteration = self.iteration.fetch_add(1, Ordering::SeqCst) + 1;
        let completion = match self.provider.complete(request).await {
            Ok(completion) => completion,
            Err(err) => {
                self.record_trace(
                    iteration,
                    &prompt,
                    &err.to_string(),
                    false,
                    LlmUsage::default(),
                    0.0,
                    started.elapsed().as_millis() as u64,
                )
                .await;
                return Err(err);
            }
        };
        let latency_ms = started.elapsed().as_millis() as u64;
        let response_raw = completion
            .tool_input
            .as_ref()
            .map(Value::to_string)
            .or_else(|| completion.text.clone())
            .unwrap_or_default();
        let Some(input) = completion.tool_input.clone() else {
            self.record_trace(
                iteration,
                &prompt,
                &response_raw,
                false,
                completion.usage(),
                completion.cost_usd,
                latency_ms,
            )
            .await;
            return Err(FeralError::Planner(format!(
                "{} did not produce a tool call: {}",
                self.provider.name(),
                completion.text.unwrap_or_default()
            )));
        };

        let hypotheses = match parse_hypotheses(&input, self.max_hypotheses) {
            Ok(hypotheses) => hypotheses,
            Err(err) => {
                self.record_trace(
                    iteration,
                    &prompt,
                    &response_raw,
                    false,
                    completion.usage(),
                    completion.cost_usd,
                    latency_ms,
                )
                .await;
                return Err(err);
            }
        };
        let hypotheses = retain_in_scope(hypotheses, scope);
        if hypotheses.is_empty() {
            self.record_trace(
                iteration,
                &prompt,
                &response_raw,
                false,
                completion.usage(),
                completion.cost_usd,
                latency_ms,
            )
            .await;
            return Err(FeralError::Planner(
                "planner produced no in-scope hypotheses".to_string(),
            ));
        }
        self.record_trace(
            iteration,
            &prompt,
            &response_raw,
            true,
            completion.usage(),
            completion.cost_usd,
            latency_ms,
        )
        .await;
        Ok(hypotheses)
    }
}

#[async_trait]
impl Planner for LlmPlanner {
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
        self.request(scope, &AttackSurface::default(), &SkillSet::default())
            .await
    }

    async fn plan(
        &self,
        scope: &Scope,
        surface: &AttackSurface,
        skills: &SkillSet,
    ) -> Result<Vec<Hypothesis>, FeralError> {
        self.request(scope, surface, skills).await
    }

    fn tokens_used(&self) -> u64 {
        self.provider.tokens_used()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn malformed_llm_parsers_never_panic(
            input in "\\PC{0,300}",
            depth in 0usize..80,
        ) {
            let nested = format!("{}{}", "{".repeat(depth % 40), input);
            let candidate = serde_json::from_str::<Value>(&input)
                .unwrap_or_else(|_| json!({ "hypotheses": input }));
            let _ = parse_hypotheses(&candidate, 5);
            let _ = decode_tool_call(&nested, TOOL_NAME);
            let _ = crate::chain::parse_setup(Some(&json!({
                "role": input,
                "method": input,
                "location": input,
                "body": nested,
                "extract": { "x": input }
            })));
            let _ = crate::chain::parse_setup(Some(&json!({
                "role": "user_a",
                "method": "POST",
                "location": "/api/notes",
                "body": { "value": nested },
                "extract": { "id": "json:data.id" }
            })));
        }

        #[test]
        fn parsed_hypotheses_stay_scope_checked(target in "[A-Za-z0-9:/._-]{0,80}") {
            let scope = scope();
            let input = json!({
                "hypotheses": [{
                    "target": target,
                    "vuln_class": "idor",
                    "technique": "property probe",
                    "priority": 1.0,
                    "rationale": "scope guard property"
                }]
            });
            if let Ok(hypotheses) = parse_hypotheses(&input, 3) {
                let kept = retain_in_scope(hypotheses, &scope);
                prop_assert!(kept
                    .iter()
                    .all(|hypothesis| hypothesis.target.trim_end_matches('/') == "http://127.0.0.1:3000"));
            }
        }
    }

    fn scope() -> Scope {
        Scope::new(vec!["http://127.0.0.1:3000".to_string()])
    }

    #[test]
    fn request_carries_last_rejection_deltas_for_creative_explorer() {
        let surface = AttackSurface {
            rejection_deltas: (0..12)
                .map(|index| {
                    format!("target=/api/{index}; status=403; sanitizer=stripped; error=blocked")
                })
                .collect(),
            ..AttackSurface::default()
        };
        let request = build_request(5, &scope(), &surface, "", Creativity::Creative);
        assert!(request.user.contains("rejection deltas"));
        assert!(request.user.contains("target=/api/11"));
        assert!(request.user.contains("sanitizer=stripped"));
    }

    #[test]
    fn request_asks_for_one_tool_call_and_carries_surface_state() {
        let mut surface = AttackSurface::default();
        surface.endpoints.push(crate::ledger::Endpoint {
            target: "http://127.0.0.1:3000".to_string(),
            method: "GET".to_string(),
            route: "/rest/basket/{id}".to_string(),
            parameter: Some("id".to_string()),
            technology: Some("express".to_string()),
            source: "crawler".to_string(),
        });
        let request = build_request(5, &scope(), &surface, "[skill: idor]", Creativity::Balanced);

        assert_eq!(request.tool_name, TOOL_NAME);
        assert_eq!(
            request.tool_schema["properties"]["hypotheses"]["maxItems"],
            5
        );
        assert!(request.user.contains("/rest/basket/{id}"));
        assert!(request.system.contains("[skill: idor]"));
        assert!(!request.system.contains("localhost/Docker labs only"));
        assert!(!request.system.contains("Never include exploit payloads"));
    }

    #[test]
    fn parses_request_level_fields_and_dedupes_routes() {
        let input = json!({
            "hypotheses": [{
                "target": "http://127.0.0.1:3000",
                "method": "delete",
                "route": "/api/orders/42",
                "parameter": "id",
                "actor": "user_a",
                "vuln_class": "idor",
                "technique": "read another order",
                "priority": 0.9,
                "rationale": "sequential ids"
            }]
        });
        let hypotheses = parse_hypotheses(&input, 5).expect("parse");
        assert_eq!(hypotheses[0].method, "DELETE");
        assert_eq!(hypotheses[0].route, "/api/orders/{id}");
        assert_eq!(hypotheses[0].parameter.as_deref(), Some("id"));
        assert_eq!(hypotheses[0].actor, "user_a");
    }

    #[tokio::test]
    async fn replay_provider_is_deterministic_and_fails_when_exhausted() {
        let provider = ReplayProvider::from_responses(vec![json!({
            "hypotheses": [{
                "target": "http://127.0.0.1:3000",
                "vuln_class": "recon",
                "technique": "baseline",
                "priority": 0.5,
                "rationale": "recorded"
            }]
        })]);
        let planner = LlmPlanner::new(std::sync::Arc::new(provider), 5);
        let hypotheses = planner.decompose(&scope()).await.expect("plan");
        assert_eq!(hypotheses.len(), 1);

        let second = planner.decompose(&scope()).await;
        assert!(second.is_err(), "exhausted cassette must fail loudly");
    }

    #[tokio::test]
    async fn planner_persists_redacted_llm_trace_when_tracing_enabled() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let provider = ReplayProvider::from_responses(vec![json!({
            "hypotheses": [{
                "target": "http://127.0.0.1:3000",
                "vuln_class": "recon",
                "technique": "trace probe",
                "priority": 0.5,
                "rationale": "recorded"
            }]
        })]);
        let planner = LlmPlanner::new(std::sync::Arc::new(provider), 5)
            .with_trace(ledger.clone())
            .with_subagent("CreativeExplorer");
        let planned = planner.decompose(&scope()).await.expect("plan");
        assert_eq!(planned.len(), 1);
        let traces = ledger.llm_traces().await.expect("traces");
        assert_eq!(traces.len(), 1);
        assert!(traces[0].parsed_ok);
        assert_eq!(traces[0].subagent, "CreativeExplorer");
        assert!(traces[0].response_raw.contains("trace probe"));
    }

    #[test]
    fn decodes_tool_calls_emitted_as_message_text() {
        let wrapped = "I will call the tool now.\n{\"name\": \"submit_hypotheses\", \"arguments\": {\"hypotheses\": [{\"target\": \"http://127.0.0.1:3000\", \"vuln_class\": \"idor\", \"technique\": \"read another basket\", \"priority\": 0.9, \"rationale\": \"ids are sequential\"}]}}";
        let decoded = decode_tool_call(wrapped, TOOL_NAME).expect("wrapped tool call");
        assert_eq!(decoded["hypotheses"][0]["vuln_class"], "idor");

        let bare = "{\"hypotheses\": [{\"target\": \"http://127.0.0.1:3000\", \"vuln_class\": \"recon\"}]}";
        assert!(decode_tool_call(bare, TOOL_NAME).is_some());

        let escaped =
            "{\"name\": \"submit_hypotheses\", \"arguments\": \"{\\\"hypotheses\\\": []}\"}";
        assert!(decode_tool_call(escaped, TOOL_NAME).is_some());

        let parameters = "{\"name\": \"submit_hypotheses\", \"parameters\": {\"hypotheses\": [{\"target\": \"http://127.0.0.1:3000\", \"vuln_class\": \"recon\"}]}, \"hypotheses\": 1}";
        let decoded = decode_tool_call(parameters, TOOL_NAME).expect("parameters tool call");
        assert_eq!(decoded["hypotheses"].as_array().map(Vec::len), Some(1));

        let regex_route = "{\"name\": \"submit_hypotheses\", \"parameters\": {\"hypotheses\": [{\"target\": \"http://127.0.0.1:3000\", \"route\": \"/\\w+\", \"vuln_class\": \"recon\"}]}}";
        assert!(decode_tool_call(regex_route, TOOL_NAME).is_some());

        assert!(decode_tool_call("{\"name\": \"other\", \"arguments\": {}}", TOOL_NAME).is_none());
        assert!(decode_tool_call("no json here", TOOL_NAME).is_none());
    }
}
