use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use harness_auth::{AuthContext, RequestTemplate};
use harness_core::config::EngagementConfig;
use harness_core::ledger::{AttemptResult, Ledger, LedgerEntry, ProofRecord};
use harness_core::scope::{self, HostRateLimiter, Scope};
use harness_core::tool::VulnClass;
use harness_core::HarnessError;
use harness_verify::{Candidate, Sandbox, Verdict};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{tool, tool_handler, tool_router, ServerHandler};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use time::OffsetDateTime;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct MutationApproval {
    approve: bool,
    note: Option<String>,
}

rmcp::elicit_safe!(MutationApproval);

#[derive(Clone)]
pub struct FeralServer {
    config: Arc<EngagementConfig>,
    ledger: Ledger,
    scope: Arc<Scope>,
    auth: Arc<AuthContext>,
    allow_mutations: bool,
    tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VerifyCandidateArgs {
    pub target: String,
    pub method: String,
    pub class: String,
    pub location: Option<String>,
    pub technique: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RetestProofArgs {
    pub proof_id: Option<String>,
    pub all: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestSarifArgs {
    pub path: String,
}

impl FeralServer {
    pub async fn new(
        config: EngagementConfig,
        state: &Path,
        allow_mutations: bool,
    ) -> Result<Self, HarnessError> {
        let ledger = Ledger::open(state.join("ledger.sqlite")).await?;
        let rate = config
            .scope
            .max_requests_per_sec
            .map(f64::from)
            .or(config.agents.requests_per_second);
        let auth = AuthContext::from_config(&config.verify.auth)
            .map_err(|err| HarnessError::Config(format!("auth roles: {err}")))?
            .with_pacing(&config.pacing, rate)
            .with_side_effects(config.side_effects.policy());
        let scope = Scope::new(config.scope.targets.clone())
            .with_exclude(config.scope.exclude.clone())
            .with_rate_limit(config.scope.max_requests_per_sec)
            .with_authorization(config.scope.authorization().map_err(HarnessError::Config)?)
            .with_destructive(config.scope.allow_destructive)
            .with_side_effects(config.side_effects.policy());
        Ok(Self {
            config: Arc::new(config),
            ledger,
            scope: Arc::new(scope),
            auth: Arc::new(auth),
            allow_mutations,
            tool_router: Self::tool_router(),
        })
    }

    fn is_mutating(template: &RequestTemplate) -> bool {
        match template.method.to_ascii_uppercase().as_str() {
            "DELETE" | "PUT" | "PATCH" => true,
            "POST" => template
                .body
                .as_ref()
                .and_then(|body| body.get("query"))
                .and_then(Value::as_str)
                .map(|query| {
                    let query = query.trim_start();
                    !(query.starts_with("query") || query.starts_with('{'))
                })
                .unwrap_or(true),
            _ => false,
        }
    }

    async fn record_declined_mutation(&self, location: &str, class: VulnClass) {
        let entry = LedgerEntry::new(
            location.to_string(),
            class,
            "mcp: mutation approval gate",
            "mcp-approval",
            AttemptResult::Inconclusive,
            0,
        );
        if self.ledger.record(&entry).await.is_err() {
            return;
        }
        let proof = ProofRecord::new(
            entry.id,
            AttemptResult::Inconclusive,
            None,
            "operator_declined_mutation",
            vec!["State-changing request was not sent".to_string()],
        );
        let _ = self.ledger.record_proof(&proof).await;
    }

    async fn mutation_gate(
        &self,
        ctx: &RequestContext<RoleServer>,
        template: &RequestTemplate,
        class: VulnClass,
    ) -> Option<CallToolResult> {
        if self.allow_mutations || !Self::is_mutating(template) {
            return None;
        }
        let location = template.path.clone();
        let method = template.method.to_ascii_uppercase();
        let supports = ctx
            .peer
            .peer_info()
            .map(|info| info.capabilities.elicitation.is_some())
            .unwrap_or(false);
        if !supports {
            self.record_declined_mutation(&location, class).await;
            return Some(self.denied(
                "mutation_not_approved",
                format!(
                    "{method} {location} is state-changing and this client cannot approve it; pass --allow-mutations to feral mcp"
                ),
            ));
        }
        let message = format!(
            "Approve {method} {location} for vulnerability class {}?",
            class.as_str()
        );
        match ctx.peer.elicit::<MutationApproval>(message).await {
            Ok(Some(approval)) if approval.approve => {
                if let Some(note) = approval.note.as_deref() {
                    tracing::info!(note, "operator approved a mutation");
                }
                return None;
            }
            _ => {}
        }
        self.record_declined_mutation(&location, class).await;
        Some(self.denied(
            "operator_declined_mutation",
            format!("{method} {location} was not approved by the operator"),
        ))
    }

    fn denied(&self, code: &str, message: String) -> CallToolResult {
        CallToolResult::structured_error(json!({ "error": code, "message": message }))
    }
}

fn scoped_location(
    target: &str,
    location: Option<&str>,
    scope: &Scope,
) -> Result<String, (String, String)> {
    if let Err(err) = scope::guard_in(target, scope) {
        return Err(("out_of_scope".to_string(), err.to_string()));
    }
    let resolved = match location {
        Some(location) if location.starts_with('/') => {
            format!("{}{}", target.trim_end_matches('/'), location)
        }
        Some(location) => location.to_string(),
        None => target.to_string(),
    };
    if let Err(err) = scope::guard_in(&resolved, scope) {
        return Err(("out_of_scope".to_string(), err.to_string()));
    }
    Ok(resolved)
}

#[tool_router]
impl FeralServer {
    #[tool(
        name = "feral_verify_candidate",
        description = "Verify one candidate against the engagement scope and persist the verdict with its curl proof"
    )]
    async fn feral_verify_candidate(
        &self,
        params: Parameters<VerifyCandidateArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let params = params.0;
        let Ok(class) = params.class.parse::<VulnClass>() else {
            return self.denied(
                "unknown_class",
                format!("unknown vulnerability class '{}'", params.class),
            );
        };
        if let Some(violation) = self
            .scope
            .policy_violation(class, OffsetDateTime::now_utc())
        {
            let _ = self
                .ledger
                .record_policy_block(violation.as_str(), &params.target)
                .await;
            return self.denied(
                "policy_violation",
                format!("engagement authorization policy: {violation}"),
            );
        }
        let method = params.method.to_ascii_uppercase();
        let location =
            match scoped_location(&params.target, params.location.as_deref(), &self.scope) {
                Ok(location) => location,
                Err((code, message)) => return self.denied(&code, message),
            };
        let mut template = match RequestTemplate::from_location(&location) {
            Ok(template) => template,
            Err(err) => return self.denied("invalid_request", err.to_string()),
        };
        template.method = method;
        let rendered_method = template.method.clone();
        if let Some(denial) = self.mutation_gate(&ctx, &template, class).await {
            return denial;
        }
        if let Err(err) = self.scope.check_method(&rendered_method) {
            return self.denied("method_blocked", err.to_string());
        }
        if let Err(err) =
            self.scope
                .check_side_effects(&rendered_method, &location, template.body.as_ref())
        {
            return self.denied("side_effect_policy_blocked", err.to_string());
        }

        let sandbox = match Sandbox::connect(
            &self.config.verify.image,
            self.config.verify.port,
            Duration::from_secs(self.config.verify.startup_timeout_secs),
        )
        .await
        {
            Ok(sandbox) => sandbox,
            Err(err) => {
                return self.denied("sandbox_unavailable", err.to_string());
            }
        };
        let engine = match crate::build_engine(&self.config, sandbox, Some(self.ledger.clone())) {
            Ok(engine) => engine,
            Err(err) => return self.denied("configuration_error", err.to_string()),
        };
        let technique = params
            .technique
            .unwrap_or_else(|| class.as_str().to_string());
        let candidate = Candidate {
            target: params.target.clone(),
            location: location.clone(),
            class,
            technique: technique.clone(),
            request: Some(template),
            setup: None,
        };
        let verdict = match engine.verify(&candidate).await {
            Ok(Some(verdict)) => verdict,
            Ok(None) => {
                return self.denied(
                    "no_verifier",
                    format!("no verifier supports class '{class}'"),
                )
            }
            Err(err) => return self.denied("verification_error", err.to_string()),
        };

        let (result, kind, evidence, steps, curl) = match verdict {
            Verdict::Confirmed(artifact) => (
                AttemptResult::Confirmed,
                Some(artifact.kind.as_str().to_string()),
                artifact.evidence,
                artifact.reproducible_steps,
                artifact.curl,
            ),
            Verdict::Likely { reason } => (
                AttemptResult::Likely,
                None,
                reason,
                vec!["Passive signal only; exploitability needs manual confirmation".to_string()],
                None,
            ),
            Verdict::Rejected { reason } => (
                AttemptResult::Rejected,
                None,
                reason,
                vec!["Independent replay produced no proof artifact".to_string()],
                None,
            ),
            Verdict::Inconclusive { reason } => (
                AttemptResult::Inconclusive,
                None,
                reason,
                vec!["Verification did not complete reliably".to_string()],
                None,
            ),
        };

        let entry = LedgerEntry::new(location.clone(), class, technique, "mcp", result, 0);
        if let Err(err) = self.ledger.record(&entry).await {
            return self.denied("ledger_error", err.to_string());
        }
        let mut proof = ProofRecord::new(
            entry.id,
            result,
            kind.clone(),
            evidence.clone(),
            steps.clone(),
        );
        if let Some(curl) = &curl {
            proof = proof.with_curl(curl);
        }
        if let Err(err) = self.ledger.record_proof(&proof).await {
            return self.denied("ledger_error", err.to_string());
        }
        CallToolResult::structured(json!({
            "verdict": result.as_str(),
            "finding_id": entry.id.to_string(),
            "proof_id": proof.id.to_string(),
            "target": params.target,
            "location": location,
            "method": rendered_method,
            "class": class.as_str(),
            "kind": kind,
            "evidence": evidence,
            "steps": steps,
            "curl": curl,
        }))
    }

    #[tool(
        name = "feral_retest_proof",
        description = "Replay a confirmed proof, or all confirmed proofs, and report still_vulnerable, remediated or error"
    )]
    async fn feral_retest_proof(
        &self,
        params: Parameters<RetestProofArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let params = params.0;
        let items = match (&params.proof_id, params.all.unwrap_or(false)) {
            (Some(selector), _) => {
                let Ok(id) = uuid::Uuid::parse_str(selector.trim()) else {
                    return self.denied("invalid_proof_id", format!("'{selector}' is not a UUID"));
                };
                match self.ledger.confirmed_proof(id).await {
                    Ok(Some(item)) => vec![item],
                    Ok(None) => match self.ledger.proof_for_finding(id).await {
                        Ok(Some(item)) => vec![item],
                        Ok(None) => {
                            return self.denied(
                                "proof_not_found",
                                format!("no confirmed proof or finding matches '{selector}'"),
                            )
                        }
                        Err(err) => return self.denied("ledger_error", err.to_string()),
                    },
                    Err(err) => return self.denied("ledger_error", err.to_string()),
                }
            }
            (None, true) => match self.ledger.confirmed_proofs().await {
                Ok(items) if items.is_empty() => {
                    return self.denied("no_proofs", "ledger has no confirmed proofs".to_string())
                }
                Ok(items) => items,
                Err(err) => return self.denied("ledger_error", err.to_string()),
            },
            (None, false) => {
                return self.denied(
                    "missing_selector",
                    "pass proof_id or all = true".to_string(),
                )
            }
        };

        let rate = self
            .config
            .scope
            .max_requests_per_sec
            .map(f64::from)
            .or(self.config.agents.requests_per_second);
        let limiter = HostRateLimiter::new(rate);
        let mut records = Vec::new();
        for item in items {
            let template = RequestTemplate::from_location(&item.finding.endpoint_or_target)
                .unwrap_or_else(|_| RequestTemplate::get("/"));
            if let Some(denial) = self
                .mutation_gate(&ctx, &template, item.finding.hypothesis)
                .await
            {
                return denial;
            }
            match crate::retest::retest_proof(&self.ledger, &self.auth, &self.scope, &limiter, item)
                .await
            {
                Ok(record) => records.push(json!({
                    "retest_id": record.retest_id.to_string(),
                    "proof_id": record.proof_id.to_string(),
                    "finding_id": record.finding_id.to_string(),
                    "outcome": record.outcome.as_str(),
                    "summary": record.summary,
                    "error_detail": record.error_detail,
                })),
                Err(err) => return self.denied("retest_error", err.to_string()),
            }
        }
        CallToolResult::structured(json!({ "retested": records.len(), "results": records }))
    }

    #[tool(
        name = "feral_endpoint_coverage",
        description = "Return endpoint coverage from the engagement ledger with per-route rows"
    )]
    async fn feral_endpoint_coverage(&self) -> CallToolResult {
        match self.ledger.endpoint_coverage().await {
            Ok(summary) => CallToolResult::structured(
                serde_json::to_value(&summary).unwrap_or_else(|_| json!({})),
            ),
            Err(err) => self.denied("ledger_error", err.to_string()),
        }
    }

    #[tool(
        name = "feral_ingest_sarif",
        description = "Import a SARIF 2.1.0 file into the engagement ledger as verification candidates"
    )]
    async fn feral_ingest_sarif(&self, params: Parameters<IngestSarifArgs>) -> CallToolResult {
        let path = Path::new(&params.0.path);
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) => {
                return self.denied(
                    "unreadable_sarif",
                    format!("cannot read {}: {err}", path.display()),
                )
            }
        };
        let document: Value = match serde_json::from_str(&raw) {
            Ok(document) => document,
            Err(err) => {
                return self.denied(
                    "invalid_sarif",
                    format!("invalid SARIF {}: {err}", path.display()),
                )
            }
        };
        let findings = harness_adapters_sarif::parse_sarif(&document);
        let total = findings.len();
        let mut imported = 0usize;
        let mut skipped = 0usize;
        for finding in findings {
            let location = finding.location;
            match self
                .ledger
                .already_tried(&location, finding.vuln_class)
                .await
            {
                Ok(true) => {
                    skipped += 1;
                    continue;
                }
                Ok(false) => {}
                Err(err) => return self.denied("ledger_error", err.to_string()),
            }
            let entry = LedgerEntry::new(
                location,
                finding.vuln_class,
                format!("sarif: {}", finding.evidence),
                "mcp-sarif",
                AttemptResult::FoundCandidate,
                0,
            );
            if let Err(err) = self.ledger.record(&entry).await {
                return self.denied("ledger_error", err.to_string());
            }
            imported += 1;
        }
        CallToolResult::structured(json!({
            "path": params.0.path,
            "total": total,
            "imported": imported,
            "skipped_existing": skipped,
        }))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for FeralServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("feral", env!("CARGO_PKG_VERSION"))
                    .with_description("Scope-guarded web/API exploit verification"),
            )
            .with_instructions(
                "Tools enforce the engagement scope, authorization window and allowed classes before probing.",
            )
    }
}

pub async fn serve(server: FeralServer) -> Result<(), HarnessError> {
    use rmcp::ServiceExt;

    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|err| HarnessError::Config(format!("mcp initialize: {err}")))?;
    service
        .waiting()
        .await
        .map_err(|err| HarnessError::Config(format!("mcp server: {err}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_relative_locations_onto_the_validated_target() {
        let scope = Scope::new(vec!["http://127.0.0.1:3000".to_string()]);
        assert_eq!(
            scoped_location("http://127.0.0.1:3000", Some("/orders/1"), &scope),
            Ok("http://127.0.0.1:3000/orders/1".to_string())
        );
        assert_eq!(
            scoped_location("http://127.0.0.1:3000", None, &scope),
            Ok("http://127.0.0.1:3000".to_string())
        );
    }

    #[test]
    fn rejects_out_of_scope_targets_and_locations() {
        let scope = Scope::new(vec!["127.0.0.1".to_string()]);
        let (code, message) = scoped_location("https://evil.com", Some("/orders/1"), &scope)
            .expect_err("a public target outside the scope must be rejected");
        assert_eq!(code, "out_of_scope");
        assert!(message.contains("evil.com"), "got {message}");

        let scope = Scope::new(vec!["http://127.0.0.1:3000".to_string()]);
        let (code, _) = scoped_location(
            "http://127.0.0.1:3000",
            Some("https://evil.com/orders/1"),
            &scope,
        )
        .expect_err("an absolute out-of-scope location must be rejected");
        assert_eq!(code, "out_of_scope");
    }
}
