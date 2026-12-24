use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;

use crate::config::EngagementConfig;
use crate::error::FeralError;
use crate::ledger::{AttemptResult, Ledger};
use crate::receipt::canonical_json;
use crate::scope::PolicyViolation;

pub use crate::receipt::{BenignRegressionStatus, FeralBuildMetadata, SignatureEnvelope};

pub const SCHEMA_VERSION: &str = "feral.attestation.v1";
pub const PROOF_SCHEMA_VERSION: &str = "feral.proof.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    pub kind: String,
    pub evidence: String,
    pub reproducible_steps: Vec<String>,
    pub curl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_proof_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_of: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feral: Option<FeralBuildMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputArtifact {
    pub kind: String,
    pub path_basename: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyAudit {
    pub expired: u64,
    pub outside_testing_window: u64,
    pub disallowed_class: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct VerdictSummary {
    pub confirmed: u64,
    pub likely: u64,
    pub rejected: u64,
    pub inconclusive: u64,
    pub total_tokens: u64,
    pub tokens_per_confirmed_finding: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PhaseBudget {
    pub spent_usd: f64,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BudgetMetadata {
    pub max_cost_usd: Option<f64>,
    pub spent_usd: f64,
    pub remaining_usd: Option<f64>,
    pub warn_at_ratio: f64,
    pub budget_exhausted: bool,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub by_phase: BTreeMap<String, PhaseBudget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofDigest {
    pub proof_id: String,
    pub class: String,
    pub target: String,
    pub verdict: String,
    pub evidence_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngagementAttestation {
    pub schema_version: String,
    pub engagement_manifest_sha256: String,
    pub input_artifacts: Vec<InputArtifact>,
    pub policy_audit: PolicyAudit,
    pub verdict_summary: VerdictSummary,
    pub proof_digests: Vec<ProofDigest>,
    #[serde(default)]
    pub device_action_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<BudgetMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feral: Option<FeralBuildMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benign_regression: Option<BenignRegressionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureEnvelope>,
    pub attestation_sha256: String,
}

pub type AttestationReceipt = EngagementAttestation;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn canonical<T: Serialize>(value: &T) -> Result<String, FeralError> {
    let value = serde_json::to_value(value)
        .map_err(|err| FeralError::Config(format!("attestation canonical json: {err}")))?;
    canonical_json(&value)
}

pub fn engagement_manifest(config: &EngagementConfig) -> Result<Value, FeralError> {
    let authorization = config.scope.authorization().map_err(FeralError::Config)?;
    let targets: Vec<String> = config
        .scope
        .targets
        .iter()
        .map(|target| target.trim().to_string())
        .collect();
    let cidrs: Vec<String> = targets
        .iter()
        .filter(|target| is_cidr(target))
        .cloned()
        .collect();
    let expires_at = authorization.expires_at.and_then(|value| {
        value
            .replace_nanosecond(0)
            .ok()
            .and_then(|value| value.format(&Rfc3339).ok())
    });
    let testing_window = authorization.testing_window.map(|(start, end)| {
        json!({
            "start_utc": format!("{:02}:{:02}", start / 60, start % 60),
            "end_utc": format!("{:02}:{:02}", end / 60, end % 60),
        })
    });
    let allowed_classes: Vec<&str> = authorization
        .allowed_classes
        .iter()
        .map(|class| class.as_str())
        .collect();
    Ok(json!({
        "targets": targets,
        "cidrs": cidrs,
        "expires_at": expires_at,
        "testing_window": testing_window,
        "allowed_classes": allowed_classes,
    }))
}

fn is_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    address.parse::<IpAddr>().is_ok() && prefix.parse::<u8>().is_ok()
}

pub fn manifest_sha256(config: &EngagementConfig) -> Result<String, FeralError> {
    Ok(sha256_hex(
        canonical(&engagement_manifest(config)?)?.as_bytes(),
    ))
}

fn input_artifacts(config: &EngagementConfig) -> Result<Vec<InputArtifact>, FeralError> {
    let groups = [
        ("openapi", &config.ingest.openapi),
        ("har", &config.ingest.har),
        ("graphql", &config.ingest.graphql),
        ("sarif", &config.ingest.sarif),
    ];
    let mut artifacts = Vec::new();
    for (kind, paths) in groups {
        for path in paths {
            artifacts.push(InputArtifact {
                kind: kind.to_string(),
                path_basename: path
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_else(|| "<unknown>".to_string()),
                sha256: sha256_hex(&std::fs::read(path).map_err(|err| {
                    FeralError::Config(format!(
                        "cannot read ingest artifact {}: {err}",
                        path.display()
                    ))
                })?),
            });
        }
    }
    Ok(artifacts)
}

pub async fn generate(
    config: &EngagementConfig,
    ledger: &Ledger,
) -> Result<EngagementAttestation, FeralError> {
    let entries = ledger.entries().await?;
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for entry in &entries {
        if entry.result.is_verdict() {
            *counts.entry(entry.result.as_str()).or_insert(0) += 1;
        }
    }

    let mut policy_audit = PolicyAudit::default();
    for block in ledger.policy_blocks().await? {
        match block.violation.as_str() {
            value if value == PolicyViolation::Expired.as_str() => policy_audit.expired += 1,
            value if value == PolicyViolation::OutsideTestingWindow.as_str() => {
                policy_audit.outside_testing_window += 1
            }
            value if value == PolicyViolation::DisallowedClass.as_str() => {
                policy_audit.disallowed_class += 1
            }
            _ => {}
        }
    }

    let total_tokens = ledger.total_tokens().await?;
    let confirmed = counts
        .get(AttemptResult::Confirmed.as_str())
        .copied()
        .unwrap_or(0);
    let verdict_summary = VerdictSummary {
        confirmed,
        likely: counts
            .get(AttemptResult::Likely.as_str())
            .copied()
            .unwrap_or(0),
        rejected: counts
            .get(AttemptResult::Rejected.as_str())
            .copied()
            .unwrap_or(0),
        inconclusive: counts
            .get(AttemptResult::Inconclusive.as_str())
            .copied()
            .unwrap_or(0),
        total_tokens,
        tokens_per_confirmed_finding: crate::ledger::tokens_per_confirmed(
            total_tokens,
            confirmed as usize,
        ),
    };

    let mut proof_digests = Vec::new();
    for proof in ledger.proofs().await? {
        let Some(finding) = ledger.entry(proof.ledger_id).await? else {
            continue;
        };
        let request_material = proof.curl.clone().unwrap_or_else(|| {
            if proof.steps.is_empty() {
                finding.endpoint_or_target.clone()
            } else {
                format!("{}\n{}", finding.endpoint_or_target, proof.steps.join("\n"))
            }
        });
        let evidence_sha256 = sha256_hex(proof.evidence.as_bytes());
        proof_digests.push(ProofDigest {
            proof_id: proof.id.to_string(),
            class: finding.hypothesis.as_str().to_string(),
            target: finding.endpoint_or_target,
            verdict: proof.outcome.as_str().to_string(),
            evidence_sha256: evidence_sha256.clone(),
            request_sha256: Some(sha256_hex(request_material.as_bytes())),
            response_sha256: Some(evidence_sha256),
        });
    }

    let device_action_count = ledger.device_action_count().await?;
    let spend = ledger.llm_spend_summary().await?;
    let max_cost_usd = config.budget.max_cost_usd;
    let run_status = ledger.run_status().await?;
    let budget_exhausted = run_status
        .as_ref()
        .is_some_and(|status| status.status.eq_ignore_ascii_case("partial"))
        || max_cost_usd.is_some_and(|max| spend.spent_usd >= max - 1e-9);
    let budget = BudgetMetadata {
        max_cost_usd,
        spent_usd: spend.spent_usd,
        remaining_usd: max_cost_usd.map(|max| (max - spend.spent_usd).max(0.0)),
        warn_at_ratio: config.budget.warn_at_ratio,
        budget_exhausted,
        calls: spend.calls,
        input_tokens: spend.input_tokens,
        output_tokens: spend.output_tokens,
        cached_input_tokens: spend.cached_input_tokens,
        by_phase: spend
            .by_phase
            .into_iter()
            .map(|(phase, item)| {
                (
                    phase,
                    PhaseBudget {
                        spent_usd: item.spent_usd,
                        calls: item.calls,
                        input_tokens: item.input_tokens,
                        output_tokens: item.output_tokens,
                        cached_input_tokens: item.cached_input_tokens,
                    },
                )
            })
            .collect(),
    };
    let target_origin = config
        .scope
        .targets
        .iter()
        .find_map(|target| crate::receipt::origin_of(target));
    let benign_regression =
        ledger
            .latest_fix_regression()
            .await?
            .map(|record| BenignRegressionStatus {
                status: record.status,
                checked: record.checked,
                proof_id: Some(record.proof_id.to_string()),
            });
    let mut attestation = EngagementAttestation {
        schema_version: SCHEMA_VERSION.to_string(),
        engagement_manifest_sha256: manifest_sha256(config)?,
        input_artifacts: input_artifacts(config)?,
        policy_audit,
        verdict_summary,
        proof_digests,
        device_action_count,
        budget: Some(budget),
        feral: Some(crate::receipt::build_metadata()),
        target_origin,
        timestamp: Some(crate::ledger::rfc3339(time::OffsetDateTime::now_utc())),
        benign_regression,
        signature: None,
        attestation_sha256: String::new(),
    };
    attestation.attestation_sha256 = attestation.compute_sha256()?;
    Ok(attestation)
}

impl EngagementAttestation {
    pub fn compute_sha256(&self) -> Result<String, FeralError> {
        let mut payload = json!({
            "schema_version": self.schema_version,
            "engagement_manifest_sha256": self.engagement_manifest_sha256,
            "input_artifacts": self.input_artifacts,
            "policy_audit": self.policy_audit,
            "verdict_summary": self.verdict_summary,
            "proof_digests": self.proof_digests,
        });
        if self.device_action_count > 0 {
            payload["device_action_count"] = json!(self.device_action_count);
        }
        if let Some(budget) = &self.budget {
            payload["budget"] = json!(budget);
        }
        if let Some(feral) = &self.feral {
            payload["feral"] = json!(feral);
        }
        if let Some(target_origin) = &self.target_origin {
            payload["target_origin"] = json!(target_origin);
        }
        if let Some(benign_regression) = &self.benign_regression {
            payload["benign_regression"] = json!(benign_regression);
        }
        Ok(sha256_hex(canonical(&payload)?.as_bytes()))
    }

    pub fn verify(&self) -> bool {
        self.compute_sha256()
            .map(|digest| digest == self.attestation_sha256)
            .unwrap_or(false)
    }

    pub fn load(path: &Path) -> Result<Self, FeralError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| FeralError::Config(format!("cannot read {}: {err}", path.display())))?;
        serde_json::from_str(&raw)
            .map_err(|err| FeralError::Config(format!("invalid {}: {err}", path.display())))
    }

    pub fn write(&self, path: impl AsRef<Path>) -> Result<(), FeralError> {
        let rendered = serde_json::to_string_pretty(self)
            .map_err(|err| FeralError::Config(format!("attestation json: {err}")))?;
        std::fs::write(path, format!("{rendered}\n"))?;
        Ok(())
    }
}

pub fn default_output(state: &Path) -> PathBuf {
    state.join("attestation.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{LedgerEntry, LlmSpendRecord, ProofRecord};
    use crate::planner::LlmUsage;
    use crate::tool::VulnClass;
    use uuid::Uuid;

    struct Sandbox {
        root: PathBuf,
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn sandbox() -> Sandbox {
        let root = std::env::temp_dir().join(format!("feral-attest-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("temp dir");
        Sandbox { root }
    }

    fn config(root: &Path) -> EngagementConfig {
        let sarif = root.join("findings.sarif");
        std::fs::write(&sarif, "{\"runs\":[]}").expect("sarif");
        let raw = format!(
            r#"
name = "attest-test"

[scope]
targets = ["http://127.0.0.1:3000", "10.20.0.0/16"]
expires_at = "2030-01-01T00:00:00Z"
allowed_classes = ["idor", "auth_bypass"]

[scope.testing_window]
start_utc = "09:00"
end_utc = "17:00"

[planner]
backend = "mock"

[tools]
enabled = ["mock"]

[ledger]
path = "ledger.sqlite"

[ingest]
sarif = ["{}"]
"#,
            sarif.display()
        );
        let path = root.join("engagement.toml");
        std::fs::write(&path, raw).expect("config");
        EngagementConfig::load(&path).expect("load config")
    }

    #[tokio::test]
    async fn generated_attestation_verifies_and_hides_raw_evidence() {
        let sandbox = sandbox();
        let config = config(&sandbox.root);
        let ledger = Ledger::in_memory().await.expect("ledger");

        let confirmed = LedgerEntry::new(
            "http://127.0.0.1:3000/api/users/2",
            VulnClass::Idor,
            "cross-account read",
            "agent-1",
            AttemptResult::Confirmed,
            120,
        );
        let rejected = LedgerEntry::new(
            "http://127.0.0.1:3000/api/users/2",
            VulnClass::Xss,
            "stored payload",
            "agent-1",
            AttemptResult::Rejected,
            80,
        );
        ledger.record(&confirmed).await.expect("record");
        ledger.record(&rejected).await.expect("record");
        let proof = ProofRecord::new(
            confirmed.id,
            AttemptResult::Confirmed,
            Some("idor".to_string()),
            "session=super-secret-cookie",
            vec!["GET /api/users/2 as user 2".to_string()],
        );
        ledger.record_proof(&proof).await.expect("proof");
        ledger
            .record_policy_block(
                PolicyViolation::DisallowedClass.as_str(),
                "http://127.0.0.1:3000",
            )
            .await
            .expect("policy block");

        ledger
            .record_llm_spend(&LlmSpendRecord::new(
                "planner",
                "mock",
                "priced-model",
                LlmUsage {
                    input_tokens: 1000,
                    output_tokens: 250,
                    cached_input_tokens: 100,
                },
                0.5,
                7,
            ))
            .await
            .expect("spend");
        let attestation = generate(&config, &ledger).await.expect("attest");
        assert_eq!(attestation.schema_version, SCHEMA_VERSION);
        assert_eq!(attestation.attestation_sha256.len(), 64);
        assert!(attestation.verify());
        assert_eq!(attestation.verdict_summary.confirmed, 1);
        assert_eq!(attestation.verdict_summary.rejected, 1);
        assert_eq!(attestation.verdict_summary.total_tokens, 200);
        let budget = attestation.budget.as_ref().expect("budget metadata");
        assert_eq!(budget.spent_usd, 0.5);
        assert_eq!(budget.calls, 1);
        assert_eq!(budget.input_tokens, 1000);
        assert_eq!(budget.output_tokens, 250);
        assert_eq!(budget.cached_input_tokens, 100);
        assert_eq!(budget.by_phase["planner"].spent_usd, 0.5);
        assert!(!budget.budget_exhausted);
        assert_eq!(attestation.policy_audit.disallowed_class, 1);
        assert_eq!(attestation.input_artifacts.len(), 1);
        assert_eq!(
            attestation.input_artifacts[0].path_basename,
            "findings.sarif"
        );
        assert_eq!(attestation.input_artifacts[0].kind, "sarif");
        assert_eq!(attestation.proof_digests.len(), 1);
        assert_ne!(
            attestation.proof_digests[0].evidence_sha256,
            "session=super-secret-cookie"
        );

        let rendered = serde_json::to_string(&attestation).expect("json");
        assert!(!rendered.contains("super-secret-cookie"));
        assert!(!rendered.contains(&sandbox.root.to_string_lossy().to_string()));
    }

    #[tokio::test]
    async fn verify_detects_modified_verdicts_and_scope() {
        let sandbox = sandbox();
        let config = config(&sandbox.root);
        let ledger = Ledger::in_memory().await.expect("ledger");
        let entry = LedgerEntry::new(
            "http://127.0.0.1:3000/api/users/2",
            VulnClass::Idor,
            "cross-account read",
            "agent-1",
            AttemptResult::Confirmed,
            10,
        );
        ledger.record(&entry).await.expect("record");
        let attestation = generate(&config, &ledger).await.expect("attest");

        let mut verdict = attestation.clone();
        verdict.verdict_summary.rejected += 1;
        assert!(!verdict.verify());

        let mut scope = attestation.clone();
        scope.engagement_manifest_sha256 = "0".repeat(64);
        assert!(!scope.verify());

        let mut artifact = attestation.clone();
        artifact.input_artifacts[0].path_basename = "other.sarif".to_string();
        assert!(!artifact.verify());

        assert!(attestation.verify());
    }

    fn validate(instance: &Value, schema: &Value, path: &str) {
        if let Some(expected) = schema.get("const") {
            assert_eq!(instance, expected, "{path}: const mismatch");
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            assert!(values.contains(instance), "{path}: value not in enum");
        }
        if let Some(kinds) = schema.get("type") {
            let kinds: Vec<&str> = match kinds {
                Value::String(kind) => vec![kind.as_str()],
                Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            let matches = kinds.iter().any(|kind| match *kind {
                "object" => instance.is_object(),
                "array" => instance.is_array(),
                "string" => instance.is_string(),
                "integer" => instance.is_i64() || instance.is_u64(),
                "number" => instance.is_number(),
                "boolean" => instance.is_boolean(),
                "null" => instance.is_null(),
                _ => false,
            });
            assert!(matches, "{path}: expected type {kinds:?}");
        }
        if let Some(text) = instance.as_str() {
            if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
                assert!(text.chars().count() as u64 >= min, "{path}: too short");
            }
            if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
                let re = regex::Regex::new(pattern).expect("schema pattern");
                assert!(re.is_match(text), "{path}: pattern mismatch");
            }
        }
        if let Some(number) = instance.as_i64() {
            if let Some(min) = schema.get("minimum").and_then(Value::as_i64) {
                assert!(number >= min, "{path}: below minimum");
            }
        }
        if let Some(array) = instance.as_array() {
            if let Some(min) = schema.get("minItems").and_then(Value::as_u64) {
                assert!(array.len() as u64 >= min, "{path}: too few items");
            }
            if let Some(items) = schema.get("items") {
                for (index, item) in array.iter().enumerate() {
                    validate(item, items, &format!("{path}[{index}]"));
                }
            }
        }
        if let Some(object) = instance.as_object() {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for field in required.iter().filter_map(Value::as_str) {
                    assert!(
                        object.contains_key(field),
                        "{path}: missing required field {field}"
                    );
                }
            }
            if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
                for (key, value) in object {
                    if let Some(property) = properties.get(key) {
                        validate(value, property, &format!("{path}.{key}"));
                    } else if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
                        panic!("{path}: unexpected field {key}");
                    }
                }
            }
        }
    }

    fn dummy_envelope(cosign_bundle: Option<Value>) -> SignatureEnvelope {
        SignatureEnvelope {
            alg: "ed25519".to_string(),
            pubkey_sha256: "e".repeat(64),
            canonical_sha256: "f".repeat(64),
            sig_b64: "A".repeat(88),
            cosign_bundle,
        }
    }

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let first: Value =
            serde_json::from_str(r#"{"b":1,"a":{"d":4,"c":3}}"#).expect("first json");
        let second: Value =
            serde_json::from_str(r#"{"a":{"c":3,"d":4},"b":1}"#).expect("second json");
        assert_eq!(
            canonical_json(&first).expect("canonical first"),
            canonical_json(&second).expect("canonical second")
        );
        assert_eq!(
            crate::receipt::canonical_sha256(&first).expect("digest first"),
            crate::receipt::canonical_sha256(&second).expect("digest second")
        );
    }

    #[test]
    fn serialized_proof_and_attestation_receipt_conform_to_schemas() {
        let proof_schema: Value =
            serde_json::from_str(include_str!("../../../schemas/feral.proof.v1.schema.json"))
                .expect("proof schema");
        let proof = Proof {
            schema_version: Some(PROOF_SCHEMA_VERSION.to_string()),
            kind: "data_leak".to_string(),
            evidence: "cross-account read of basket 7".to_string(),
            reproducible_steps: vec!["GET /rest/basket/7 as user_b".to_string()],
            curl: Some("curl -H 'Authorization: Bearer test' /rest/basket/7".to_string()),
            parent_proof_id: Some("00000000-0000-4000-8000-000000000001".to_string()),
            variant_of: Some("rest_sibling /api/v1/invoices/{id}".to_string()),
            warnings: vec!["suspected_decoy: canary baseline matched".to_string()],
            feral: Some(FeralBuildMetadata {
                version: env!("CARGO_PKG_VERSION").to_string(),
                git_commit: None,
                build_id: Some("feral-test".to_string()),
            }),
            signature: Some(dummy_envelope(None)),
        };
        validate(
            &serde_json::to_value(&proof).expect("proof json"),
            &proof_schema,
            "$",
        );
        for kind in ["browser_xss", "browser_spa_auth"] {
            let browser_proof = Proof {
                schema_version: None,
                kind: kind.to_string(),
                evidence: "deterministic browser CDP oracle proved marker execution".to_string(),
                reproducible_steps: vec!["Replay the browser oracle against the target".to_string()],
                curl: None,
                parent_proof_id: None,
                variant_of: None,
                warnings: vec!["csp_blocked: inline script warning".to_string()],
                feral: None,
                signature: None,
            };
            validate(
                &serde_json::to_value(&browser_proof).expect("browser proof json"),
                &proof_schema,
                "$",
            );
        }

        let receipt_schema: Value = serde_json::from_str(include_str!(
            "../../../schemas/feral.attestation.v1.schema.json"
        ))
        .expect("attestation schema");
        let receipt = AttestationReceipt {
            schema_version: SCHEMA_VERSION.to_string(),
            engagement_manifest_sha256: "a".repeat(64),
            input_artifacts: vec![InputArtifact {
                kind: "openapi".to_string(),
                path_basename: "api.json".to_string(),
                sha256: "c".repeat(64),
            }],
            policy_audit: PolicyAudit::default(),
            verdict_summary: VerdictSummary {
                confirmed: 1,
                total_tokens: 42,
                tokens_per_confirmed_finding: Some(42),
                ..Default::default()
            },
            proof_digests: vec![ProofDigest {
                proof_id: "proof-1".to_string(),
                class: "idor".to_string(),
                target: "http://127.0.0.1:3000/api/users/2".to_string(),
                verdict: "confirmed".to_string(),
                evidence_sha256: "d".repeat(64),
                request_sha256: Some("1".repeat(64)),
                response_sha256: Some("2".repeat(64)),
            }],
            device_action_count: 1,
            budget: Some(BudgetMetadata {
                max_cost_usd: Some(25.0),
                spent_usd: 0.42,
                remaining_usd: Some(24.58),
                warn_at_ratio: 0.8,
                budget_exhausted: false,
                calls: 3,
                input_tokens: 1200,
                output_tokens: 300,
                cached_input_tokens: 200,
                by_phase: BTreeMap::from([(
                    "planner".to_string(),
                    PhaseBudget {
                        spent_usd: 0.42,
                        calls: 3,
                        input_tokens: 1200,
                        output_tokens: 300,
                        cached_input_tokens: 200,
                    },
                )]),
            }),
            feral: Some(FeralBuildMetadata {
                version: env!("CARGO_PKG_VERSION").to_string(),
                git_commit: Some("3".repeat(40)),
                build_id: Some("feral-test".to_string()),
            }),
            target_origin: Some("http://127.0.0.1:3000".to_string()),
            timestamp: Some("2026-01-01T00:00:00Z".to_string()),
            benign_regression: Some(BenignRegressionStatus {
                status: "passed".to_string(),
                checked: 2,
                proof_id: Some("proof-1".to_string()),
            }),
            signature: Some(dummy_envelope(Some(
                json!({"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.3"}),
            ))),
            attestation_sha256: "b".repeat(64),
        };
        validate(
            &serde_json::to_value(&receipt).expect("receipt json"),
            &receipt_schema,
            "$",
        );
        assert_eq!(PROOF_SCHEMA_VERSION, "feral.proof.v1");
    }

    #[tokio::test]
    async fn digest_is_stable_for_the_same_inputs() {
        let sandbox = sandbox();
        let config = config(&sandbox.root);
        let ledger = Ledger::in_memory().await.expect("ledger");
        let first = generate(&config, &ledger).await.expect("first");
        let second = generate(&config, &ledger).await.expect("second");
        assert_eq!(first.attestation_sha256, second.attestation_sha256);
        assert_eq!(
            manifest_sha256(&config).expect("manifest"),
            first.engagement_manifest_sha256
        );
    }
}
