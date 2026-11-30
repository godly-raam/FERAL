//! Claude-backed planner. The model is asked, through the Messages API's tool
//! use, to call `submit_hypotheses` once; the structured arguments of that call
//! become the engagement queue. Model prose never enters the orchestrator.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::error::HarnessError;
use crate::orchestrator::{Hypothesis, Planner};
use crate::scope::Scope;
use crate::tool::VulnClass;

/// Current Claude Sonnet alias. Override per engagement with `planner.model`.
pub const DEFAULT_CLAUDE_MODEL: &str = "claude-sonnet-5-5";
/// Messages API version pinned in the request header.
pub const ANTHROPIC_VERSION: &str = "2026-10-21";

const TOOL_NAME: &str = "submit_hypotheses";
const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
const MAX_TOKENS: u32 = 2048;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

fn system_prompt(max_hypotheses: usize) -> String {
    format!(
        "You are the planning stage of an authorized lab security harness. \
Decompose the engagement targets into a small, ranked set of testable hypotheses.\n\n\
Rules:\n\
- Use only the targets listed by the operator, verbatim. Never invent hosts or URLs.\n\
- One hypothesis per (target, vuln_class) pair; never repeat a pair.\n\
- Prefer passive/recon checks first. This harness refuses intrusive modes against public hosts and is for localhost/Docker labs only.\n\
- Never include exploit payloads, credentials, or destructive steps.\n\
- `priority` is 0.0-1.0, higher meaning test sooner.\n\
- Call the `{TOOL_NAME}` tool exactly once with at most {max_hypotheses} hypotheses, highest priority first. Always answer with the tool call, never with prose."
    )
}

fn build_request(model: &str, scope: &Scope, max_hypotheses: usize) -> Value {
    let targets = scope.targets.join("\n- ");
    let user = format!(
        "Engagement targets (verbatim):\n- {targets}\n\n\
Produce at most {max_hypotheses} ranked hypotheses."
    );

    json!({
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": system_prompt(max_hypotheses),
        "messages": [{ "role": "user", "content": user }],
        "tools": [{
            "name": TOOL_NAME,
            "description": "Submit the engagement's ranked security hypotheses. Call exactly once.",
            "input_schema": {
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
                                "vuln_class": {
                                    "type": "string",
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
                                }
                            },
                            "required": ["target", "vuln_class", "technique", "priority", "rationale"]
                        }
                    }
                },
                "required": ["hypotheses"]
            }
        }],
        // Forced tool choice is rejected alongside extended thinking, so ask for
        // a single call and validate that it happened instead.
        "tool_choice": { "type": "auto", "disable_parallel_tool_use": true }
    })
}

fn extract_tool_input(response: &Value) -> Result<Value, HarnessError> {
    let blocks = response
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::Planner("response has no content blocks".to_string()))?;

    for block in blocks {
        let is_tool_use = block.get("type").and_then(Value::as_str) == Some("tool_use")
            && block.get("name").and_then(Value::as_str) == Some(TOOL_NAME);
        if is_tool_use {
            return block
                .get("input")
                .cloned()
                .ok_or_else(|| HarnessError::Planner("tool_use block has no input".to_string()));
        }
    }

    let stop = response
        .get("stop_reason")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    Err(HarnessError::Planner(format!(
        "model did not call {TOOL_NAME} (stop_reason: {stop})"
    )))
}

fn parse_hypotheses(input: &Value, max_hypotheses: usize) -> Result<Vec<Hypothesis>, HarnessError> {
    let items = input
        .get("hypotheses")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            HarnessError::Planner(format!("{TOOL_NAME} input has no hypotheses array"))
        })?;

    let mut hypotheses = Vec::with_capacity(items.len());
    for item in items {
        let target = item
            .get("target")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|target| !target.is_empty())
            .ok_or_else(|| HarnessError::Planner("hypothesis is missing a target".to_string()))?;
        let class_raw = item
            .get("vuln_class")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::Planner("hypothesis is missing vuln_class".to_string()))?;
        let class = VulnClass::from_str(class_raw).map_err(|_| {
            HarnessError::Planner(format!("unknown vuln_class from planner: {class_raw}"))
        })?;

        hypotheses.push(Hypothesis::new(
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
        ));
    }

    hypotheses.sort_by(|a, b| b.priority.total_cmp(&a.priority));
    hypotheses.truncate(max_hypotheses);
    Ok(hypotheses)
}

/// Drop anything the planner invented outside the operator's scope. Never
/// silently run a target that was not configured.
fn retain_in_scope(hypotheses: Vec<Hypothesis>, scope: &Scope) -> Vec<Hypothesis> {
    hypotheses
        .into_iter()
        .filter(|hypothesis| {
            let in_scope = scope
                .targets
                .iter()
                .any(|target| target == &hypothesis.target);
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

/// Planner backed by Claude Sonnet through the Messages API.
pub struct ClaudePlanner {
    client: reqwest::Client,
    api_key: String,
    model: String,
    max_hypotheses: usize,
    base_url: String,
    tokens_used: AtomicU64,
}

impl ClaudePlanner {
    pub fn new(
        api_key: impl Into<String>,
        model: impl Into<String>,
        max_hypotheses: usize,
    ) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_key: api_key.into(),
            model: model.into(),
            max_hypotheses: max_hypotheses.max(1),
            base_url: DEFAULT_BASE_URL.to_string(),
            tokens_used: AtomicU64::new(0),
        }
    }

    /// Point the planner at a different origin (a local stub in tests).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub async fn request(&self, scope: &Scope) -> Result<Vec<Hypothesis>, HarnessError> {
        let body = build_request(&self.model, scope, self.max_hypotheses);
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
            .map_err(|err| HarnessError::Llm(format!("transport error: {err}")))?;

        let status = response.status();
        if !status.is_success() {
            let raw = response.text().await.unwrap_or_default();
            let snippet: String = raw.chars().take(500).collect();
            return Err(HarnessError::Llm(format!(
                "HTTP {} from Messages API: {snippet}",
                status.as_u16()
            )));
        }

        let payload: Value = response
            .json()
            .await
            .map_err(|err| HarnessError::Llm(format!("invalid JSON response: {err}")))?;

        // Charge the engagement budget from the API's own usage counters.
        let used = payload
            .pointer("/usage/input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + payload
                .pointer("/usage/output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
        self.tokens_used.fetch_add(used, Ordering::Relaxed);

        let input = extract_tool_input(&payload)?;
        let hypotheses = parse_hypotheses(&input, self.max_hypotheses)?;
        let hypotheses = retain_in_scope(hypotheses, scope);

        if hypotheses.is_empty() {
            return Err(HarnessError::Planner(
                "planner produced no in-scope hypotheses".to_string(),
            ));
        }
        Ok(hypotheses)
    }
}

#[async_trait]
impl Planner for ClaudePlanner {
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, HarnessError> {
        self.request(scope).await
    }

    fn tokens_used(&self) -> u64 {
        self.tokens_used.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope::new(vec!["http://127.0.0.1:3000".to_string()])
    }

    #[test]
    fn request_asks_for_one_tool_call_with_the_current_model() {
        let body = build_request("claude-sonnet-5-5", &scope(), 5);

        assert_eq!(body["model"], "claude-sonnet-5-5");
        assert_eq!(body["tool_choice"]["type"], "auto");
        assert_eq!(body["tools"][0]["name"], TOOL_NAME);
        assert!(body["system"]
            .as_str()
            .unwrap()
            .contains("localhost/Docker"));
        assert_eq!(
            body["tools"][0]["input_schema"]["properties"]["hypotheses"]["maxItems"],
            5
        );

        let classes = body["tools"][0]["input_schema"]["properties"]["hypotheses"]["items"]
            ["properties"]["vuln_class"]["enum"]
            .as_array()
            .expect("enum");
        assert_eq!(classes.len(), VulnClass::ALL.len());
        assert!(classes.iter().any(|class| class == "idor"));
    }

    #[test]
    fn parses_and_ranks_tool_use_input() {
        let input = json!({
            "hypotheses": [
                {
                    "target": "http://127.0.0.1:3000",
                    "vuln_class": "xss",
                    "technique": "reflected params",
                    "priority": 0.3,
                    "rationale": "search endpoint reflects input"
                },
                {
                    "target": "http://127.0.0.1:3000",
                    "vuln_class": "idor",
                    "technique": "sequential object ids",
                    "priority": 0.9,
                    "rationale": "basket endpoint exposes numeric ids"
                }
            ]
        });

        let hypotheses = parse_hypotheses(&input, 1).expect("parse");
        assert_eq!(hypotheses.len(), 1);
        assert_eq!(hypotheses[0].class, VulnClass::Idor);
        assert_eq!(hypotheses[0].priority, 0.9);
        assert_eq!(hypotheses[0].technique, "sequential object ids");
    }

    #[test]
    fn unknown_vuln_class_fails_loudly() {
        let input = json!({
            "hypotheses": [{
                "target": "http://127.0.0.1:3000",
                "vuln_class": "made_up",
                "technique": "n/a",
                "priority": 0.5,
                "rationale": "n/a"
            }]
        });

        let err = parse_hypotheses(&input, 5).expect_err("must reject");
        assert!(err.to_string().contains("made_up"));
    }

    #[test]
    fn hypotheses_outside_scope_are_dropped() {
        let hypotheses = vec![
            Hypothesis::new("http://127.0.0.1:3000", VulnClass::Recon, "a", 0.5, ""),
            Hypothesis::new("https://example.com", VulnClass::Recon, "b", 0.9, ""),
        ];

        let kept = retain_in_scope(hypotheses, &scope());
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].target, "http://127.0.0.1:3000");
    }

    #[test]
    fn missing_tool_call_is_an_error() {
        let payload = json!({
            "content": [{ "type": "text", "text": "here are some ideas" }],
            "stop_reason": "end_turn"
        });

        let err = extract_tool_input(&payload).expect_err("must reject");
        assert!(err.to_string().contains(TOOL_NAME));
    }
}
