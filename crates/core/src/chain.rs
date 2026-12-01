//! Second-pass chain reasoning: after individual candidates are confirmed,
//! combine them into a multi-step attack path.
//!
//! A chain is a graph of independently verified steps, never a narrative: every
//! proposed step is written back as a `found_candidate` row with the same
//! `chain_id` and must survive its own verifier before the chain is reported.
//! The deterministic rule reasoner works without an API key; the Claude
//! reasoner is used when the engagement is configured for the LLM planner.

use std::str::FromStr;

use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::HarnessError;
use crate::ledger::LedgerEntry;
use crate::tool::VulnClass;

const TOOL_NAME: &str = "submit_chain_steps";
const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
const ANTHROPIC_VERSION: &str = "2026-10-21";
const REQUEST_TIMEOUT_SECS: u64 = 120;
const MAX_TOKENS: u32 = 1024;

/// One proposed next step in a chain, plus the confirmed rows it builds on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStep {
    pub target: String,
    pub class: VulnClass,
    /// Absolute URL or path the verifier should replay.
    pub location: String,
    pub technique: String,
    pub rationale: String,
    /// Confirmed ledger rows this step depends on.
    pub depends_on: Vec<Uuid>,
}

#[async_trait]
pub trait ChainReasoner: Send + Sync {
    async fn propose(&self, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, HarnessError>;
}

/// Deterministic reasoner: class-to-class escalations that are always worth
/// replaying once the first step is verified. No model, no key, reproducible.
#[derive(Debug, Default)]
pub struct RuleChainReasoner;

#[async_trait]
impl ChainReasoner for RuleChainReasoner {
    async fn propose(&self, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, HarnessError> {
        let mut steps = Vec::new();
        for parent in confirmed {
            match parent.hypothesis {
                // A privileged listing exposes object identifiers; the next
                // question is whether those objects are readable across accounts.
                VulnClass::AuthBypass => {
                    let collection = parent
                        .endpoint_or_target
                        .split('?')
                        .next()
                        .unwrap_or(&parent.endpoint_or_target);
                    let location = format!("{}/1", collection.trim_end_matches('/'));
                    if !collection
                        .rsplit('/')
                        .next()
                        .is_some_and(|tail| tail.parse::<u64>().is_ok())
                    {
                        steps.push(ChainStep {
                            target: parent.endpoint_or_target.clone(),
                            class: VulnClass::Idor,
                            location,
                            technique: "chain: enumerate objects behind the privileged listing".to_string(),
                            rationale: format!(
                                "step 1 ({}) exposed identifiers a lower-privileged session should not reach; step 2 tests the objects themselves",
                                parent.hypothesis.as_str()
                            ),
                            depends_on: vec![parent.id],
                        });
                    }
                }
                // A verified server-side fetch means the target can reach hosts
                // the operator cannot; the next step is what answers there.
                VulnClass::Ssrf => steps.push(ChainStep {
                    target: parent.endpoint_or_target.clone(),
                    class: VulnClass::InfoDisclosure,
                    location: parent.endpoint_or_target.clone(),
                    technique: "chain: enumerate services reachable through the URL sink".to_string(),
                    rationale: format!(
                        "step 1 ({}) proved the target fetches operator-supplied URLs; step 2 asks what internal data is exposed",
                        parent.hypothesis.as_str()
                    ),
                    depends_on: vec![parent.id],
                }),
                _ => {}
            }
        }
        Ok(steps)
    }
}

fn build_request(model: &str, confirmed: &[LedgerEntry]) -> Value {
    let mut listing = String::new();
    for (index, entry) in confirmed.iter().enumerate() {
        listing.push_str(&format!(
            "{index}. {} {} at {} (technique: {})\n",
            entry.hypothesis.as_str(),
            entry.result.as_str(),
            entry.endpoint_or_target,
            entry.technique
        ));
    }

    json!({
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": "You are the chaining stage of an authorized lab security harness. \
    Each listed finding was already confirmed by an independent verifier. Propose next steps that \
    were NOT reachable before those confirmations, and that combine them into an attack path. \
    Use only the listed targets and locations; never invent hosts. Never propose destructive actions. \
    Call submit_chain_steps exactly once.",
        "messages": [{ "role": "user", "content": format!("Confirmed findings:\n{listing}\nPropose at most 3 next steps.") }],
        "tools": [{
            "name": TOOL_NAME,
            "description": "Submit the next chain steps. Call exactly once.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "maxItems": 3,
                        "items": {
                            "type": "object",
                            "properties": {
                                "target": { "type": "string" },
                                "vuln_class": {
                                    "type": "string",
                                    "enum": VulnClass::ALL.iter().map(|class| class.as_str()).collect::<Vec<_>>()
                                },
                                "location": { "type": "string", "description": "URL or path to replay" },
                                "technique": { "type": "string" },
                                "rationale": { "type": "string" },
                                "depends_on": {
                                    "type": "array",
                                    "items": { "type": "integer", "minimum": 0 }
                                }
                            },
                            "required": ["target", "vuln_class", "location", "technique", "rationale", "depends_on"]
                        }
                    }
                },
                "required": ["steps"]
            }
        }],
        "tool_choice": { "type": "auto", "disable_parallel_tool_use": true }
    })
}

fn extract_tool_input(response: &Value) -> Result<Value, HarnessError> {
    let blocks = response
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::Planner("chain response has no content blocks".to_string()))?;

    for block in blocks {
        if block.get("type").and_then(Value::as_str) == Some("tool_use")
            && block.get("name").and_then(Value::as_str) == Some(TOOL_NAME)
        {
            return block
                .get("input")
                .cloned()
                .ok_or_else(|| HarnessError::Planner("chain tool_use has no input".to_string()));
        }
    }
    Err(HarnessError::Planner(format!(
        "model did not call {TOOL_NAME}"
    )))
}

fn parse_steps(input: &Value, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, HarnessError> {
    let items = input
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::Planner("chain input has no steps array".to_string()))?;

    let mut steps = Vec::new();
    for item in items {
        let target = item
            .get("target")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| HarnessError::Planner("chain step is missing a target".to_string()))?;
        let class_raw = item
            .get("vuln_class")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::Planner("chain step is missing vuln_class".to_string()))?;
        let class = VulnClass::from_str(class_raw)
            .map_err(|_| HarnessError::Planner(format!("unknown chain vuln_class: {class_raw}")))?;
        let location = item
            .get("location")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(target);

        let depends_on = item
            .get("depends_on")
            .and_then(Value::as_array)
            .map(|indexes| {
                indexes
                    .iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|index| confirmed.get(index as usize))
                    .map(|entry| entry.id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        steps.push(ChainStep {
            target: target.to_string(),
            class,
            location: location.to_string(),
            technique: item
                .get("technique")
                .and_then(Value::as_str)
                .unwrap_or("chain step")
                .to_string(),
            rationale: item
                .get("rationale")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            depends_on,
        });
    }
    Ok(steps)
}

/// Claude-backed chain reasoning, used when the engagement planner is the LLM.
pub struct ClaudeChainReasoner {
    client: reqwest::Client,
    api_key: String,
    model: String,
    base_url: String,
}

impl ClaudeChainReasoner {
    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_key: api_key.into(),
            model: model.into(),
            base_url: DEFAULT_BASE_URL.to_string(),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub async fn request(&self, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, HarnessError> {
        let body = build_request(&self.model, confirmed);
        let url = format!("{}/v1/messages", self.base_url.trim_end_matches('/'));
        let response = self
            .client
            .post(url)
            .timeout(std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|err| HarnessError::Llm(format!("chain transport error: {err}")))?;

        let status = response.status();
        if !status.is_success() {
            let raw = response.text().await.unwrap_or_default();
            return Err(HarnessError::Llm(format!(
                "HTTP {} from chain request: {}",
                status.as_u16(),
                raw.chars().take(300).collect::<String>()
            )));
        }
        let payload: Value = response
            .json()
            .await
            .map_err(|err| HarnessError::Llm(format!("invalid chain JSON: {err}")))?;
        parse_steps(&extract_tool_input(&payload)?, confirmed)
    }
}

#[async_trait]
impl ChainReasoner for ClaudeChainReasoner {
    async fn propose(&self, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, HarnessError> {
        self.request(confirmed).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::AttemptResult;

    fn confirmed(class: VulnClass, location: &str) -> LedgerEntry {
        LedgerEntry::new(
            location,
            class,
            "verified technique",
            "agent-1",
            AttemptResult::Confirmed,
            0,
        )
    }

    #[tokio::test]
    async fn rules_link_a_privileged_listing_to_object_access() {
        let parent = confirmed(VulnClass::AuthBypass, "http://127.0.0.1:3000/api/Users");
        let steps = RuleChainReasoner
            .propose(std::slice::from_ref(&parent))
            .await
            .expect("propose");

        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].class, VulnClass::Idor);
        assert_eq!(steps[0].location, "http://127.0.0.1:3000/api/Users/1");
        assert_eq!(steps[0].depends_on, vec![parent.id]);
        assert!(steps[0].technique.starts_with("chain:"));
    }

    #[tokio::test]
    async fn rules_do_not_loop_on_an_already_object_level_path() {
        let parent = confirmed(VulnClass::AuthBypass, "http://127.0.0.1:3000/api/Users/7");
        let steps = RuleChainReasoner
            .propose(std::slice::from_ref(&parent))
            .await
            .expect("propose");
        assert!(steps.is_empty());
    }

    #[test]
    fn parses_tool_use_steps_and_resolves_dependencies() {
        let parent = confirmed(VulnClass::Idor, "http://127.0.0.1:3000/rest/basket/7");
        let input = json!({
            "steps": [{
                "target": "http://127.0.0.1:3000",
                "vuln_class": "auth_bypass",
                "location": "/api/Users",
                "technique": "replay the leaked token",
                "rationale": "the basket response leaked an admin identifier",
                "depends_on": [0, 9]
            }]
        });

        let steps = parse_steps(&input, std::slice::from_ref(&parent)).expect("parse");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].class, VulnClass::AuthBypass);
        assert_eq!(steps[0].depends_on, vec![parent.id]);
    }

    #[test]
    fn missing_tool_call_is_an_error() {
        let payload = json!({ "content": [{ "type": "text", "text": "no" }] });
        assert!(extract_tool_input(&payload).is_err());
    }
}
