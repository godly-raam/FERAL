use std::collections::BTreeSet;

use feral_core::config::VariantsConfig;
use feral_core::ledger::{
    redact_secrets, AttemptResult, Endpoint, Ledger, LedgerEntry, ProofRecord,
};
use feral_core::resource_graph::{parse_route_reference, ResourceGraph, SiblingRoute};
use feral_core::scope::Scope;
use feral_core::task_graph::{task_id, TaskGraph, TaskNode, TaskStatus};
use feral_core::tool::VulnClass;
use feral_core::FeralError;
use uuid::Uuid;

use crate::auth::RequestTemplate;
use crate::engine::{Candidate, VerificationEngine};
use crate::proof::Verdict;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantPlan {
    pub target: String,
    pub method: String,
    pub route: String,
    pub location: String,
    pub class: VulnClass,
    pub technique: String,
    pub parent_proof_id: Uuid,
    pub variant_of: String,
    pub relation: String,
    pub task_id: String,
}

impl VariantPlan {
    pub fn task_node(&self) -> TaskNode {
        TaskNode::new(
            self.task_id.clone(),
            format!("variant {} {} {}", self.relation, self.method, self.route),
            self.target.clone(),
            self.method.clone(),
            self.route.clone(),
            self.class.as_str(),
        )
        .with_detail(self.lineage_detail())
    }

    pub fn lineage_detail(&self) -> String {
        format!(
            "parent_proof_id={}; variant_of={}; relation={}",
            self.parent_proof_id,
            redact_secrets(&self.variant_of),
            self.relation
        )
    }
}

#[derive(Debug, Clone)]
pub struct VariantSweep {
    max_per_confirmed: usize,
}

impl VariantSweep {
    pub fn new(config: &VariantsConfig) -> Self {
        Self {
            max_per_confirmed: config.max_per_confirmed,
        }
    }

    pub fn max_per_confirmed(&self) -> usize {
        self.max_per_confirmed
    }

    pub fn plan(
        &self,
        seed_entry: &LedgerEntry,
        seed_proof: &ProofRecord,
        endpoints: &[Endpoint],
        existing: &BTreeSet<(String, String)>,
        scope: Option<&Scope>,
    ) -> Vec<VariantPlan> {
        self.plan_with_limit(
            seed_entry,
            seed_proof,
            endpoints,
            existing,
            scope,
            self.max_per_confirmed,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn enqueue(
        &self,
        ledger: &Ledger,
        task_graph: &mut TaskGraph,
        seed_entry: &LedgerEntry,
        seed_proof: &ProofRecord,
        endpoints: &[Endpoint],
        existing: &BTreeSet<(String, String)>,
        scope: Option<&Scope>,
    ) -> Result<Vec<VariantPlan>, FeralError> {
        let marker = format!("parent_proof_id={};", seed_proof.id);
        let already = ledger
            .task_nodes()
            .await?
            .iter()
            .filter(|task| task.detail.contains(&marker))
            .count();
        let remaining = self.max_per_confirmed.saturating_sub(already);
        let plans = self.plan_with_limit(
            seed_entry, seed_proof, endpoints, existing, scope, remaining,
        );
        for plan in &plans {
            let node = plan.task_node();
            task_graph.ensure_node(node.clone());
            let stored = task_graph.node(&plan.task_id).cloned().unwrap_or(node);
            ledger.record_task_node(&stored).await?;
        }
        Ok(plans)
    }

    fn plan_with_limit(
        &self,
        seed_entry: &LedgerEntry,
        seed_proof: &ProofRecord,
        endpoints: &[Endpoint],
        existing: &BTreeSet<(String, String)>,
        scope: Option<&Scope>,
        limit: usize,
    ) -> Vec<VariantPlan> {
        if limit == 0 {
            return Vec::new();
        }
        if let Some(scope) = scope {
            if scope
                .policy_violation(seed_entry.hypothesis, time::OffsetDateTime::now_utc())
                .is_some()
            {
                return Vec::new();
            }
        }
        let mut seed = parse_route_reference(&seed_entry.endpoint_or_target);
        if seed.target.trim().is_empty() {
            if let Some(endpoint) = endpoints.iter().find(|endpoint| {
                endpoint.route == seed.route && endpoint.method.eq_ignore_ascii_case(&seed.method)
            }) {
                seed.target = endpoint.target.clone();
            } else if let Some(endpoint) = endpoints
                .iter()
                .find(|endpoint| endpoint.route == seed.route)
            {
                seed.target = endpoint.target.clone();
            }
        }
        let graph = ResourceGraph::from_endpoints(endpoints);
        let mut used = existing.clone();
        used.insert((seed.method.clone(), seed.route.clone()));
        let mut plans = Vec::new();
        for sibling in graph.sibling_routes(&seed) {
            if plans.len() >= limit {
                break;
            }
            let method = sibling.method.to_ascii_uppercase();
            let key = (method.clone(), sibling.route.clone());
            if used.contains(&key) {
                continue;
            }
            let target = if sibling.target.trim().is_empty() {
                seed.target.clone()
            } else {
                sibling.target.clone()
            };
            let location = candidate_location(&target, &sibling);
            if let Some(scope) = scope {
                let absolute = if location.starts_with("http://")
                    || location.starts_with("https://")
                    || target.trim().is_empty()
                {
                    location.clone()
                } else {
                    format!("{}{}", target.trim_end_matches('/'), location)
                };
                if scope.check_side_effects(&method, &absolute, None).is_err() {
                    continue;
                }
            }
            let variant_of = format!(
                "{} {} {} ({})",
                seed_proof.id, seed.method, seed.route, sibling.relation
            );
            let technique = format!(
                "variant sweep: {} from proof {} on {}",
                sibling.relation,
                seed_proof.id,
                redact_secrets(&seed_entry.endpoint_or_target)
            );
            let task_id = task_id(&format!(
                "variant:{}:{}:{}:{}",
                seed_proof.id, method, target, sibling.route
            ));
            plans.push(VariantPlan {
                target: target.clone(),
                method: method.clone(),
                route: sibling.route.clone(),
                location,
                class: seed_entry.hypothesis,
                technique,
                parent_proof_id: seed_proof.id,
                variant_of,
                relation: sibling.relation.to_string(),
                task_id,
            });
            used.insert(key);
        }
        plans
    }
}

fn candidate_location(target: &str, sibling: &SiblingRoute) -> String {
    let base = if sibling.target.trim().is_empty() {
        target.trim_end_matches('/')
    } else {
        sibling.target.trim_end_matches('/')
    };
    let path = if sibling.concrete_path.is_empty() {
        "/"
    } else {
        sibling.concrete_path.as_str()
    };
    if let Some(field) = &sibling.graphql_field {
        let query = format!("{{ {field} }}");
        let body = serde_json::json!({ "query": query });
        format!("{base}{path} {body}")
    } else if base.is_empty() {
        path.to_string()
    } else {
        format!("{base}{path}")
    }
}

pub async fn tested_routes(ledger: &Ledger) -> Result<BTreeSet<(String, String)>, FeralError> {
    let mut routes = BTreeSet::new();
    for entry in ledger.entries().await? {
        let reference = parse_route_reference(&entry.endpoint_or_target);
        routes.insert((reference.method, reference.route));
    }
    for task in ledger.task_nodes().await? {
        routes.insert((task.method.to_ascii_uppercase(), task.route));
    }
    Ok(routes)
}

pub async fn verify_variant(
    engine: &VerificationEngine,
    ledger: &Ledger,
    plan: &VariantPlan,
    scope: &Scope,
) -> Result<AttemptResult, FeralError> {
    if let Some(violation) = scope.policy_violation(plan.class, time::OffsetDateTime::now_utc()) {
        let entry = LedgerEntry::new(
            format!("{} {}", plan.method, plan.location),
            plan.class,
            plan.technique.clone(),
            "variant-sweep",
            AttemptResult::Rejected,
            0,
        );
        ledger.record(&entry).await?;
        let proof = ProofRecord::new(
            entry.id,
            AttemptResult::Rejected,
            None,
            format!("engagement authorization policy blocked variant: {violation}"),
            vec!["Variant sweep blocked by the deterministic scope gate".to_string()],
        )
        .with_lineage(plan.parent_proof_id, plan.variant_of.clone());
        ledger.record_proof(&proof).await?;
        ledger.set_result(entry.id, AttemptResult::Rejected).await?;
        mark_variant_task(
            ledger,
            plan,
            TaskStatus::Failed,
            "blocked by authorization policy",
        )
        .await?;
        return Ok(AttemptResult::Rejected);
    }
    let entry = LedgerEntry::new(
        format!("{} {}", plan.method, plan.location),
        plan.class,
        plan.technique.clone(),
        "variant-sweep",
        AttemptResult::FoundCandidate,
        0,
    );
    ledger.record(&entry).await?;
    let mut template = RequestTemplate::from_location(&plan.location)
        .map_err(|err| FeralError::Config(format!("variant request: {err}")))?;
    template.method = plan.method.clone();
    let candidate = Candidate {
        target: plan.target.clone(),
        location: plan.location.clone(),
        class: plan.class,
        technique: plan.technique.clone(),
        request: Some(template),
        setup: None,
    };
    let verdict = match engine.verify(&candidate).await {
        Ok(verdict) => verdict,
        Err(err) => {
            let proof = ProofRecord::new(
                entry.id,
                AttemptResult::Inconclusive,
                None,
                redact_secrets(&format!("variant verification failed: {err}")),
                vec!["Variant replay did not complete".to_string()],
            )
            .with_lineage(plan.parent_proof_id, plan.variant_of.clone());
            ledger.record_proof(&proof).await?;
            ledger
                .set_result(entry.id, AttemptResult::Inconclusive)
                .await?;
            mark_variant_task(
                ledger,
                plan,
                TaskStatus::Failed,
                "variant verification failed",
            )
            .await?;
            return Ok(AttemptResult::Inconclusive);
        }
    };
    let (outcome, kind, evidence, steps, curl) = match verdict {
        Some(Verdict::Confirmed(artifact)) => {
            let evidence = if artifact.warnings.is_empty() {
                artifact.evidence
            } else {
                format!(
                    "{} [warnings: {}]",
                    artifact.evidence,
                    artifact.warnings.join("; ")
                )
            };
            (
                AttemptResult::Confirmed,
                Some(artifact.kind.as_str().to_string()),
                evidence,
                artifact.reproducible_steps,
                artifact.curl,
            )
        }
        Some(Verdict::Likely { reason }) => (
            AttemptResult::Likely,
            None,
            reason,
            vec!["Variant replay produced a passive signal".to_string()],
            None,
        ),
        Some(Verdict::Rejected { reason }) => (
            AttemptResult::Rejected,
            None,
            reason,
            vec!["Variant replay was rejected by the deterministic verifier".to_string()],
            None,
        ),
        Some(Verdict::Inconclusive { reason }) => (
            AttemptResult::Inconclusive,
            None,
            reason,
            vec!["Variant replay was inconclusive".to_string()],
            None,
        ),
        None => {
            let proof = ProofRecord::new(
                entry.id,
                AttemptResult::Inconclusive,
                None,
                "no deterministic verifier applies to the variant route",
                vec!["Variant left without a verifier".to_string()],
            )
            .with_lineage(plan.parent_proof_id, plan.variant_of.clone());
            ledger.record_proof(&proof).await?;
            ledger
                .set_result(entry.id, AttemptResult::Inconclusive)
                .await?;
            mark_variant_task(ledger, plan, TaskStatus::Failed, "no verifier applied").await?;
            return Ok(AttemptResult::Inconclusive);
        }
    };
    let mut proof = ProofRecord::new(entry.id, outcome, kind, redact_secrets(&evidence), steps)
        .with_lineage(plan.parent_proof_id, plan.variant_of.clone());
    if let Some(curl) = curl {
        proof = proof.with_curl(redact_secrets(&curl));
    }
    ledger.record_proof(&proof).await?;
    ledger.set_result(entry.id, outcome).await?;
    let status = if matches!(outcome, AttemptResult::Confirmed | AttemptResult::Likely) {
        TaskStatus::Verified
    } else {
        TaskStatus::Failed
    };
    mark_variant_task(
        ledger,
        plan,
        status,
        &format!("outcome={}", outcome.as_str()),
    )
    .await?;
    Ok(outcome)
}

pub async fn mark_variant_task(
    ledger: &Ledger,
    plan: &VariantPlan,
    status: TaskStatus,
    detail: &str,
) -> Result<(), FeralError> {
    let mut node = plan.task_node();
    if let Some(existing) = ledger
        .task_nodes()
        .await?
        .into_iter()
        .find(|task| task.id == plan.task_id)
    {
        node.parents = existing.parents;
    }
    node.status = status;
    node.detail = format!(
        "{}; detail={}",
        plan.lineage_detail(),
        redact_secrets(detail)
    );
    ledger.record_task_node(&node).await?;
    Ok(())
}
