use std::collections::BTreeMap;
use std::str::FromStr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::FeralError;
use crate::ledger::{split_ledger_location, LedgerEntry};
use crate::planner::{LlmProvider, LlmRequest};
use crate::tool::VulnClass;

const TOOL_NAME: &str = "submit_chain_steps";
const TOOL_DESCRIPTION: &str = "Submit the next chain steps. Call exactly once.";
const MAX_TOKENS: u32 = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainSetup {
    pub role: String,
    pub method: String,
    pub location: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub extract: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStep {
    pub target: String,
    pub class: VulnClass,
    pub location: String,
    pub technique: String,
    pub rationale: String,
    pub depends_on: Vec<Uuid>,
    pub setup: Option<ChainSetup>,
}

#[async_trait]
pub trait ChainReasoner: Send + Sync {
    async fn propose(&self, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, FeralError>;

    async fn propose_with_deltas(
        &self,
        confirmed: &[LedgerEntry],
        _rejection_deltas: &[String],
    ) -> Result<Vec<ChainStep>, FeralError> {
        self.propose(confirmed).await
    }
}

#[derive(Debug, Default)]
pub struct RuleChainReasoner;

#[async_trait]
impl ChainReasoner for RuleChainReasoner {
    async fn propose(&self, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, FeralError> {
        let mut steps = Vec::new();
        for parent in confirmed {
            match parent.hypothesis {
                VulnClass::AuthBypass => {
                    let endpoint = endpoint_url(&parent.endpoint_or_target);
                    let collection = endpoint.split('?').next().unwrap_or(&endpoint);
                    let location = format!("{}/1", collection.trim_end_matches('/'));
                    if !collection
                        .rsplit('/')
                        .next()
                        .is_some_and(|tail| tail.parse::<u64>().is_ok())
                    {
                        steps.push(ChainStep {
                            target: endpoint.clone(),
                            class: VulnClass::Idor,
                            location,
                            technique: "chain: enumerate objects behind the privileged listing".to_string(),
                            rationale: format!(
                                "step 1 ({}) exposed identifiers a lower-privileged session should not reach; step 2 tests the objects themselves",
                                parent.hypothesis.as_str()
                            ),
                            depends_on: vec![parent.id],
                            setup: None,
                        });
                    }
                }
                VulnClass::Ssrf => steps.push(ChainStep {
                    target: endpoint_url(&parent.endpoint_or_target),
                    class: VulnClass::InfoDisclosure,
                    location: endpoint_url(&parent.endpoint_or_target),
                    technique: "chain: enumerate services reachable through the URL sink".to_string(),
                    rationale: format!(
                        "step 1 ({}) proved the target fetches operator-supplied URLs; step 2 asks what internal data is exposed",
                        parent.hypothesis.as_str()
                    ),
                    depends_on: vec![parent.id],
                    setup: None,
                }),
                _ => {}
            }
        }
        Ok(steps)
    }
}

fn endpoint_url(location: &str) -> String {
    split_ledger_location(location).1
}

fn system_prompt() -> String {
    "You are the chaining stage of FERAL, an authorized lab security harness. \
    Each listed finding was already confirmed by an independent verifier. Propose next steps that \
    were NOT reachable before those confirmations, and that combine them into an attack path. \
    Use only the listed targets and locations; never invent hosts. Never propose destructive actions. \
    When a step needs a value that only exists after a create or fetch call, put that call in setup as \
    the owning role, extract the value with a spec such as json:data.id, and write {{name}} where the \
    second request needs it. Call submit_chain_steps exactly once."
        .to_string()
}

fn user_prompt(confirmed: &[LedgerEntry], rejection_deltas: &[String]) -> String {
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
    let mut prompt = format!("Confirmed findings:\n{listing}\nPropose at most 3 next steps.");
    if !rejection_deltas.is_empty() {
        prompt.push_str("\n\nRecent rejection deltas (status, error and sanitizer behavior; pivot away from blocked paths):\n");
        for delta in rejection_deltas
            .iter()
            .rev()
            .take(crate::ledger::MAX_REJECTION_DELTAS)
        {
            prompt.push_str(&format!("- {delta}\n"));
        }
    }
    prompt
}

fn tool_schema() -> Value {
    json!({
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
                        },
                        "setup": {
                            "type": "object",
                            "description": "Optional step 1 that seeds the resource the step 2 request depends on.",
                            "properties": {
                                "role": { "type": "string", "description": "Role that runs the setup request, e.g. user_a." },
                                "method": { "type": "string" },
                                "location": { "type": "string" },
                                "body": { "type": "object" },
                                "extract": {
                                    "type": "object",
                                    "description": "Variable name to extractor spec, e.g. note_id -> json:data.id.",
                                    "additionalProperties": { "type": "string" }
                                }
                            },
                            "required": ["role", "method", "location"]
                        }
                    },
                    "required": ["target", "vuln_class", "location", "technique", "rationale", "depends_on"]
                }
            }
        },
        "required": ["steps"]
    })
}

fn parse_steps(input: &Value, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, FeralError> {
    let items = input
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| FeralError::Planner("chain input has no steps array".to_string()))?;

    let mut steps = Vec::new();
    for item in items {
        let target = item
            .get("target")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| FeralError::Planner("chain step is missing a target".to_string()))?;
        let class_raw = item
            .get("vuln_class")
            .and_then(Value::as_str)
            .ok_or_else(|| FeralError::Planner("chain step is missing vuln_class".to_string()))?;
        let class = VulnClass::from_str(class_raw)
            .map_err(|_| FeralError::Planner(format!("unknown chain vuln_class: {class_raw}")))?;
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
            setup: parse_setup(item.get("setup")),
        });
    }
    Ok(steps)
}

pub(crate) fn parse_setup(value: Option<&Value>) -> Option<ChainSetup> {
    let value = value?;
    let role = value.get("role").and_then(Value::as_str)?.trim();
    let location = value
        .get("location")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|location| !location.is_empty())?;
    if role.is_empty() {
        return None;
    }
    let extract = value
        .get("extract")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(name, spec)| {
                    spec.as_str()
                        .map(|spec| (name.clone(), spec.trim().to_string()))
                })
                .filter(|(name, spec)| !name.is_empty() && !spec.is_empty())
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    Some(ChainSetup {
        role: role.to_string(),
        method: value
            .get("method")
            .and_then(Value::as_str)
            .map(|method| method.trim().to_ascii_uppercase())
            .filter(|method| !method.is_empty())
            .unwrap_or_else(|| "GET".to_string()),
        location: location.to_string(),
        body: value.get("body").map(|body| match body {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        }),
        extract,
    })
}

pub struct LlmChainReasoner {
    provider: std::sync::Arc<dyn LlmProvider>,
}

impl LlmChainReasoner {
    pub fn new(provider: std::sync::Arc<dyn LlmProvider>) -> Self {
        Self { provider }
    }
}

#[async_trait]
impl ChainReasoner for LlmChainReasoner {
    async fn propose(&self, confirmed: &[LedgerEntry]) -> Result<Vec<ChainStep>, FeralError> {
        self.propose_with_deltas(confirmed, &[]).await
    }

    async fn propose_with_deltas(
        &self,
        confirmed: &[LedgerEntry],
        rejection_deltas: &[String],
    ) -> Result<Vec<ChainStep>, FeralError> {
        let request = LlmRequest {
            system: system_prompt(),
            user: user_prompt(confirmed, rejection_deltas),
            tool_name: TOOL_NAME.to_string(),
            tool_description: TOOL_DESCRIPTION.to_string(),
            tool_schema: tool_schema(),
            max_tokens: MAX_TOKENS,
            temperature: None,
        };
        let completion = self.provider.complete(request).await?;
        let input = completion.tool_input.ok_or_else(|| {
            FeralError::Planner(format!("{} did not call {TOOL_NAME}", self.provider.name()))
        })?;
        parse_steps(&input, confirmed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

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
    async fn rules_strip_the_method_prefix_from_a_stored_location() {
        let parent = confirmed(VulnClass::AuthBypass, "GET http://127.0.0.1:3000/api/Users");
        let steps = RuleChainReasoner
            .propose(std::slice::from_ref(&parent))
            .await
            .expect("propose");

        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].target, "http://127.0.0.1:3000/api/Users");
        assert_eq!(steps[0].location, "http://127.0.0.1:3000/api/Users/1");
    }

    #[test]
    fn setup_string_bodies_are_not_double_quoted() {
        let input = json!({
            "steps": [{
                "target": "http://127.0.0.1:3000",
                "vuln_class": "idor",
                "location": "GET /api/notes/{{note_id}}",
                "setup": {
                    "role": "user_a",
                    "method": "POST",
                    "location": "/api/notes",
                    "body": "{\"id\": 1}",
                    "extract": { "note_id": "json:data.id" }
                }
            }]
        });

        let steps = parse_steps(&input, &[]).expect("parse");
        let setup = steps[0].setup.as_ref().expect("setup");
        assert_eq!(setup.body.as_deref(), Some("{\"id\": 1}"));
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
    fn parses_a_setup_step_with_extractors() {
        let parent = confirmed(VulnClass::AuthBypass, "http://127.0.0.1:3000/api/Users");
        let input = json!({
            "steps": [{
                "target": "http://127.0.0.1:3000",
                "vuln_class": "idor",
                "location": "GET /api/notes/{{note_id}}",
                "technique": "read the note created in step 1",
                "rationale": "the note id is dynamic",
                "depends_on": [0],
                "setup": {
                    "role": "user_a",
                    "method": "POST",
                    "location": "/api/notes",
                    "body": { "body": "secret" },
                    "extract": { "note_id": "json:data.id", "trace": "header:X-Trace" }
                }
            }]
        });

        let steps = parse_steps(&input, std::slice::from_ref(&parent)).expect("parse");
        let setup = steps[0].setup.as_ref().expect("setup");
        assert_eq!(setup.role, "user_a");
        assert_eq!(setup.method, "POST");
        assert_eq!(setup.location, "/api/notes");
        assert_eq!(setup.extract["note_id"], "json:data.id");
        assert_eq!(setup.extract["trace"], "header:X-Trace");
        assert!(setup.body.as_deref().unwrap().contains("secret"));
    }

    struct StubProvider {
        completion: crate::planner::LlmCompletion,
        seen: std::sync::Mutex<Option<LlmRequest>>,
    }

    #[async_trait]
    impl LlmProvider for StubProvider {
        fn name(&self) -> &str {
            "stub"
        }

        async fn complete(
            &self,
            request: LlmRequest,
        ) -> Result<crate::planner::LlmCompletion, FeralError> {
            *self.seen.lock().unwrap() = Some(request);
            Ok(self.completion.clone())
        }
    }

    #[tokio::test]
    async fn llm_chain_reasoner_requests_the_tool_and_parses_the_steps() {
        let parent = confirmed(VulnClass::Idor, "http://127.0.0.1:3000/rest/basket/7");
        let provider = Arc::new(StubProvider {
            completion: crate::planner::LlmCompletion {
                tool_input: Some(json!({
                    "steps": [{
                        "target": "http://127.0.0.1:3000",
                        "vuln_class": "auth_bypass",
                        "location": "/api/Users",
                        "technique": "replay the leaked token",
                        "rationale": "the basket response leaked an admin identifier",
                        "depends_on": [0]
                    }]
                })),
                text: None,
                tokens: 7,
                ..Default::default()
            },
            seen: std::sync::Mutex::new(None),
        });

        let steps = LlmChainReasoner::new(provider.clone())
            .propose(std::slice::from_ref(&parent))
            .await
            .expect("propose");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].class, VulnClass::AuthBypass);
        assert_eq!(steps[0].depends_on, vec![parent.id]);

        let seen = provider.seen.lock().unwrap().clone().expect("request");
        assert_eq!(seen.tool_name, TOOL_NAME);
        assert_eq!(seen.tool_description, TOOL_DESCRIPTION);
        assert!(seen.user.contains("Confirmed findings:"));
        assert!(seen.system.contains("chaining stage"));
    }
}
