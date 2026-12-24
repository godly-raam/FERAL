use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use async_trait::async_trait;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::FeralError;
use crate::ledger::{
    AttemptResult, Endpoint, HypothesisRecord, Ledger, LedgerEntry, ProofRecord, VerdictRecord,
};
use crate::scope::{self, Scope};
use crate::skills::SkillSet;
use crate::task_graph::{setup_task_id, task_id, TaskGraph, TaskNode, TaskStatus};
use crate::tool::{SecurityTool, ToolCapabilities, ToolMode, ToolTask, VulnClass};

#[derive(Debug, Clone, PartialEq)]
pub struct SweepFinding {
    pub endpoint: String,
    pub class: VulnClass,
    pub verdict: AttemptResult,
    pub kind: Option<String>,
    pub evidence: String,
    pub steps: Vec<String>,
    pub curl: Option<String>,
    pub tokens: u64,
    pub response_summary: Option<String>,
}

#[async_trait]
pub trait SurfaceSweeper: Send + Sync {
    async fn sweep(
        &self,
        endpoints: &[Endpoint],
        scope: &Scope,
    ) -> Result<Vec<SweepFinding>, FeralError>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hypothesis {
    pub target: String,
    pub class: VulnClass,
    pub technique: String,
    pub priority: f32,
    pub rationale: String,
    pub method: String,
    pub route: String,
    pub parameter: Option<String>,
    pub actor: String,
    pub location: String,
    pub setup: Option<crate::chain::ChainSetup>,
}

impl Hypothesis {
    pub fn new(
        target: impl Into<String>,
        class: VulnClass,
        technique: impl Into<String>,
        priority: f32,
        rationale: impl Into<String>,
    ) -> Self {
        let target = target.into();
        Self {
            route: route_template(&target),
            location: target.clone(),
            target,
            class,
            technique: technique.into(),
            priority,
            rationale: rationale.into(),
            method: "GET".to_string(),
            parameter: None,
            actor: "anon".to_string(),
            setup: None,
        }
    }

    pub fn with_setup(mut self, setup: Option<crate::chain::ChainSetup>) -> Self {
        self.setup = setup;
        self
    }

    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = location.into();
        self
    }

    pub fn with_request(
        mut self,
        method: impl Into<String>,
        route: impl Into<String>,
        parameter: Option<String>,
        actor: impl Into<String>,
    ) -> Self {
        self.method = method.into().to_ascii_uppercase();
        self.route = route_template(&route.into());
        self.parameter = parameter.filter(|value| !value.trim().is_empty());
        self.actor = actor.into();
        self
    }

    pub fn dedupe_key(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.target.trim_end_matches('/'),
            self.method,
            self.route,
            self.parameter.as_deref().unwrap_or("-"),
            self.class.as_str(),
            self.actor
        )
    }
}

pub fn route_template(location: &str) -> String {
    let path = if let Ok(url) = url::Url::parse(location) {
        url.path().to_string()
    } else {
        location
            .split(['?', '#'])
            .next()
            .unwrap_or(location)
            .to_string()
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };

    let mut segments: Vec<String> = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        }
        let looks_numeric = segment.parse::<u64>().is_ok();
        let looks_uuid =
            segment.len() == 36 && segment.chars().filter(|ch| *ch == '-').count() == 4;
        let looks_template = segment.starts_with('{') && segment.ends_with('}');
        if looks_numeric || looks_uuid || looks_template {
            segments.push("{id}".to_string());
        } else {
            segments.push(segment.to_string());
        }
    }
    format!("/{}", segments.join("/"))
}

fn normalize_hypothesis(mut hypothesis: Hypothesis) -> Hypothesis {
    if hypothesis.class == VulnClass::InfoDisclosure && hypothesis.route.starts_with('/') {
        hypothesis.technique = format!("auth_bypass differential: {}", hypothesis.technique);
        hypothesis.class = VulnClass::AuthBypass;
    }
    hypothesis
}

#[async_trait]
pub trait Planner: Send + Sync {
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, FeralError>;

    async fn plan(
        &self,
        scope: &Scope,
        _surface: &crate::ledger::AttackSurface,
        _skills: &SkillSet,
    ) -> Result<Vec<Hypothesis>, FeralError> {
        self.decompose(scope).await
    }

    fn tokens_used(&self) -> u64 {
        0
    }
}

pub struct MockPlanner {
    limit: usize,
}

impl MockPlanner {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
        }
    }
}

#[async_trait]
impl Planner for MockPlanner {
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
        let hypotheses = scope
            .targets
            .iter()
            .take(self.limit)
            .map(|target| {
                Hypothesis::new(
                    target.clone(),
                    VulnClass::Recon,
                    "mock-baseline-recon",
                    0.5,
                    "mock planner: baseline recon probe",
                )
            })
            .collect();
        Ok(hypotheses)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProof {
    pub verdict: AttemptResult,
    pub kind: Option<String>,
    pub evidence: String,
    pub steps: Vec<String>,
    pub curl: Option<String>,
}

#[async_trait]
pub trait CandidateVerifier: Send + Sync {
    async fn verify(&self, hypothesis: &Hypothesis) -> Result<Option<VerifiedProof>, FeralError>;
}

pub struct ToolRegistry {
    tools: Vec<Arc<dyn SecurityTool>>,
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self { tools: Vec::new() }
    }

    pub fn register(&mut self, tool: Arc<dyn SecurityTool>) {
        self.tools.push(tool);
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn SecurityTool>> {
        self.tools.iter().find(|tool| tool.name() == name).cloned()
    }

    pub fn capabilities(&self, name: &str) -> Option<ToolCapabilities> {
        self.get(name).map(|tool| tool.capabilities())
    }

    pub fn select(
        &self,
        class: VulnClass,
        enabled: &[String],
    ) -> Result<Arc<dyn SecurityTool>, FeralError> {
        let mut candidates: Vec<&Arc<dyn SecurityTool>> = self
            .tools
            .iter()
            .filter(|tool| enabled.iter().any(|name| name == tool.name()))
            .filter(|tool| tool.capabilities().supports(class))
            .collect();
        candidates.sort_by_key(|tool| tool.capabilities().mode.intrusiveness());

        candidates
            .first()
            .map(|tool| Arc::clone(tool))
            .ok_or(FeralError::NoToolAvailable { vuln_class: class })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Budget {
    pub max_tokens: Option<u64>,
    pub max_tool_invocations: Option<u64>,
}

impl Budget {
    pub fn exhausted(&self, tokens_used: u64, tool_invocations: u64) -> bool {
        self.max_tokens
            .map(|max| tokens_used >= max)
            .unwrap_or(false)
            || self
                .max_tool_invocations
                .map(|max| tool_invocations >= max)
                .unwrap_or(false)
    }
}

struct TokenLedger {
    limit: Option<u64>,
    lease: u64,
    reserved: AtomicU64,
    spent: AtomicU64,
}

impl TokenLedger {
    fn new(limit: Option<u64>, lease: u64) -> Self {
        Self {
            limit,
            lease: lease.max(1),
            reserved: AtomicU64::new(0),
            spent: AtomicU64::new(0),
        }
    }

    fn try_reserve(&self) -> bool {
        let Some(limit) = self.limit else {
            return true;
        };
        loop {
            let reserved = self.reserved.load(Ordering::SeqCst);
            let spent = self.spent.load(Ordering::Acquire);
            if spent.saturating_add(reserved).saturating_add(self.lease) > limit {
                return false;
            }
            if self
                .reserved
                .compare_exchange(
                    reserved,
                    reserved + self.lease,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                return true;
            }
        }
    }

    fn settle(&self, actual: u64) {
        if self.limit.is_none() {
            self.spent.fetch_add(actual, Ordering::SeqCst);
            return;
        }
        self.reserved.fetch_sub(self.lease, Ordering::SeqCst);
        self.spent.fetch_add(actual, Ordering::SeqCst);
    }

    fn refund(&self) {
        if self.limit.is_some() {
            self.reserved.fetch_sub(self.lease, Ordering::SeqCst);
        }
    }

    fn tokens_seen(&self) -> u64 {
        self.spent.load(Ordering::SeqCst) + self.reserved.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct EngagementSummary {
    pub hypotheses: usize,
    pub tokens: u64,
    pub attempted: usize,
    pub candidates: usize,
    pub confirmed: usize,
    pub likely: usize,
    pub rejected: usize,
    pub inconclusive: usize,
    pub skipped_duplicates: usize,
    pub errors: usize,
    pub iterations: usize,
    pub budget_halted: bool,
    pub budget_exhausted: bool,
    pub spent_usd: f64,
    pub remaining_usd: Option<f64>,
    pub max_cost_usd: Option<f64>,
    pub spend_by_phase: BTreeMap<String, f64>,
}

impl EngagementSummary {
    pub fn report(&self, engagement: &str, ledger_entries: i64) {
        println!("engagement:        {engagement}");
        println!("hypotheses:        {}", self.hypotheses);
        println!("iterations:        {}", self.iterations);
        println!("attempted:         {}", self.attempted);
        println!("candidates:        {}", self.candidates);
        println!("confirmed:         {}", self.confirmed);
        println!("likely:            {}", self.likely);
        println!("rejected:          {}", self.rejected);
        println!("inconclusive:      {}", self.inconclusive);
        println!("skipped (deduped): {}", self.skipped_duplicates);
        println!("errors:            {}", self.errors);
        println!("spent usd:         ${:.6}", self.spent_usd);
        println!(
            "cost cap usd:      {}",
            self.max_cost_usd
                .map(|value| format!("${value:.6}"))
                .unwrap_or_else(|| "unbounded".to_string())
        );
        println!(
            "remaining usd:     {}",
            self.remaining_usd
                .map(|value| format!("${value:.6}"))
                .unwrap_or_else(|| "unbounded".to_string())
        );
        if !self.spend_by_phase.is_empty() {
            let phases: Vec<String> = self
                .spend_by_phase
                .iter()
                .map(|(phase, cost)| format!("{phase}=${cost:.6}"))
                .collect();
            println!("cost by phase:     {}", phases.join(" | "));
        }
        if self.budget_exhausted {
            println!("budget:            budget_exhausted (Partial run)");
        } else if self.budget_halted {
            println!("budget:            HALTED (partial report)");
        }
        println!("ledger entries:    {ledger_entries}");
    }
}

enum TaskOutcome {
    Attempted {
        pending: usize,
        confirmed: usize,
        likely: usize,
        rejected: usize,
        inconclusive: usize,
        cost_tokens: u64,
    },
    Error {
        invoked: bool,
    },
}

pub const DEFAULT_MAX_CONCURRENCY: usize = 8;
pub const DEFAULT_MAX_ITERATIONS: usize = 8;

pub struct Orchestrator {
    registry: Arc<ToolRegistry>,
    ledger: Ledger,
    agent_id: String,
    task_timeout: Duration,
    max_concurrency: usize,
    budget: Budget,
    token_lease: Option<u64>,
    max_iterations: usize,
    verifier: Option<Arc<dyn CandidateVerifier>>,
    skills: SkillSet,
    discovery_tools: Vec<String>,
    requests_per_second: Option<f64>,
    sweeper: Option<Arc<dyn SurfaceSweeper>>,
}

impl Orchestrator {
    pub fn new(registry: ToolRegistry, ledger: Ledger, agent_id: impl Into<String>) -> Self {
        Self {
            registry: Arc::new(registry),
            ledger,
            agent_id: agent_id.into(),
            task_timeout: Duration::from_secs(120),
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            budget: Budget::default(),
            token_lease: None,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            verifier: None,
            skills: SkillSet::default(),
            discovery_tools: Vec::new(),
            requests_per_second: None,
            sweeper: None,
        }
    }

    pub fn with_sweeper(mut self, sweeper: Arc<dyn SurfaceSweeper>) -> Self {
        self.sweeper = Some(sweeper);
        self
    }

    pub fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = budget;
        self
    }

    pub fn with_task_timeout(mut self, timeout: Duration) -> Self {
        self.task_timeout = timeout;
        self
    }

    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    pub fn with_token_lease(mut self, lease: u64) -> Self {
        self.token_lease = Some(lease.max(1));
        self
    }

    pub fn with_max_iterations(mut self, iterations: usize) -> Self {
        self.max_iterations = iterations.max(1);
        self
    }

    pub fn with_verifier(mut self, verifier: Arc<dyn CandidateVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    pub fn with_rate_limit(mut self, per_second: Option<f64>) -> Self {
        self.requests_per_second = per_second;
        self
    }

    pub fn with_skills(mut self, skills: SkillSet) -> Self {
        self.skills = skills;
        self
    }

    pub fn with_discovery_tools(mut self, tools: Vec<String>) -> Self {
        self.discovery_tools = tools;
        self
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn registry(&self) -> &ToolRegistry {
        &self.registry
    }

    pub async fn run(
        &self,
        planner: &dyn Planner,
        scope: &Scope,
        enabled_tools: &[String],
    ) -> Result<EngagementSummary, FeralError> {
        if let Some(violation) = scope.time_violation(time::OffsetDateTime::now_utc()) {
            return Err(FeralError::Config(format!(
                "engagement authorization policy: {violation}"
            )));
        }
        let mut summary = EngagementSummary::default();
        let lease = self.token_lease.unwrap_or_else(|| {
            let limit = self.budget.max_tokens.unwrap_or(0);
            (limit / self.max_concurrency as u64).max(1)
        });
        let tokens = TokenLedger::new(self.budget.max_tokens, lease);
        let subagents = crate::subagent::SubagentCoordinator::new(
            self.ledger.clone(),
            scope.clone(),
            self.budget.max_tokens,
        );
        let mut planner_seen = planner.tokens_used();
        if planner_seen > 0 {
            tokens.spent.fetch_add(planner_seen, Ordering::SeqCst);
        }
        let mut invocations: u64 = 0;
        let mut claimed: HashSet<String> = HashSet::new();
        let mut skipped: HashSet<String> = HashSet::new();
        let mut swept: HashSet<(String, &'static str)> = HashSet::new();
        let mut task_graph = TaskGraph::from_nodes(self.ledger.task_nodes().await?);

        let mut plan_scope = scope.clone();
        for iteration in 0..self.max_iterations {
            if iteration > 0 {
                let changed = task_graph.replan_failed();
                for id in changed {
                    let node = task_graph.node(&id).cloned();
                    if let Some(node) = node {
                        self.ledger.record_task_node(&node).await?;
                    }
                }
            }
            if iteration == 0 {
                subagents
                    .begin(
                        crate::subagent::SubagentRole::SurfaceMapper,
                        "surface_ingest",
                        "ingest sources, shadow drift, and custom recon tools",
                    )
                    .await?;
                for target in self.discover_wildcards(scope, &mut summary).await {
                    if !plan_scope.targets.contains(&target) {
                        plan_scope.targets.push(target);
                    }
                }
                plan_scope.targets.retain(|target| !target.contains('*'));
            }
            self.discover(scope, &mut summary).await;
            if iteration == 0 {
                let endpoints = self.ledger.endpoints().await?.len();
                let shadows = self.ledger.shadow_routes().await?.len();
                subagents
                    .finish(
                        crate::subagent::SubagentRole::SurfaceMapper,
                        "surface_ingest",
                        "success",
                        &format!("{endpoints} endpoints, {shadows} shadow routes"),
                        0,
                    )
                    .await?;
            }

            if iteration == 0 {
                subagents
                    .begin(
                        crate::subagent::SubagentRole::AuthWeaver,
                        "matrix_sweep",
                        "5-state zero-token role/token differential sweep",
                    )
                    .await?;
                let before_rejected = summary.rejected;
                self.sweep(scope, &mut summary, &mut swept, &mut task_graph)
                    .await?;
                let status = if self.sweeper.is_some() {
                    "success"
                } else {
                    "skipped"
                };
                let detail = if self.sweeper.is_some() {
                    format!(
                        "5-state sweep completed; {} new rejected rows",
                        summary.rejected.saturating_sub(before_rejected)
                    )
                } else {
                    "no sweeper configured".to_string()
                };
                subagents
                    .finish(
                        crate::subagent::SubagentRole::AuthWeaver,
                        "matrix_sweep",
                        status,
                        &detail,
                        0,
                    )
                    .await?;
            }

            let surface = self.ledger.attack_surface().await?;
            subagents
                .begin(
                    crate::subagent::SubagentRole::CreativeExplorer,
                    "creative_plan",
                    &format!(
                        "{} endpoints, {} shadow routes, {} negative controls",
                        surface.endpoints.len(),
                        surface.shadow_routes.len(),
                        surface.negative_feedback.len()
                    ),
                )
                .await?;
            let hypotheses = match planner.plan(&plan_scope, &surface, &self.skills).await {
                Ok(hypotheses) => hypotheses,
                Err(FeralError::BudgetExhausted(detail)) => {
                    summary.budget_exhausted = true;
                    summary.budget_halted = true;
                    let _ = self.ledger.record_run_status("Partial", &detail).await;
                    tracing::warn!(%detail, "planner stopped: budget_exhausted");
                    break;
                }
                Err(err) => return Err(err),
            };
            let planner_total = planner.tokens_used();
            let planner_delta = planner_total.saturating_sub(planner_seen);
            let creative_chains = hypotheses
                .iter()
                .filter(|hypothesis| hypothesis.setup.is_some())
                .count();
            let charged = subagents
                .finish(
                    crate::subagent::SubagentRole::CreativeExplorer,
                    "creative_plan",
                    "success",
                    &format!(
                        "{} hypotheses, {} creative 2-step chains",
                        hypotheses.len(),
                        creative_chains
                    ),
                    planner_delta,
                )
                .await?;
            if planner_delta > 0 {
                tokens.spent.fetch_add(charged, Ordering::SeqCst);
                planner_seen = planner_total;
            }
            if charged < planner_delta {
                summary.budget_halted = true;
                tracing::warn!(
                    planner_tokens = planner_delta,
                    allowed_tokens = charged,
                    "review planner budget cap reached"
                );
                break;
            }
            summary.hypotheses = summary.hypotheses.max(hypotheses.len());
            summary.iterations = iteration + 1;

            let mut queue: Vec<Hypothesis> = Vec::new();
            for hypothesis in hypotheses.into_iter().map(normalize_hypothesis) {
                let key = hypothesis.dedupe_key();
                let (task, _setup_task, inserted) =
                    ensure_hypothesis_tasks(&mut task_graph, &hypothesis);
                let fresh_task = inserted.contains(&task);
                for id in inserted {
                    persist_task(&self.ledger, &task_graph, &id).await?;
                }
                if swept.contains(&(hypothesis.route.clone(), hypothesis.class.as_str())) {
                    if fresh_task
                        && task_graph
                            .node(&task)
                            .map(|node| node.status == TaskStatus::Pending)
                            .unwrap_or(false)
                        && task_graph.mark_pruned(&task, "already covered by sweep")
                    {
                        persist_task(&self.ledger, &task_graph, &task).await?;
                    }
                    continue;
                }
                let known =
                    !claimed.insert(key.clone()) || self.ledger.hypothesis_seen(&key).await?;
                if known {
                    if iteration == 0 && skipped.insert(key.clone()) {
                        summary.skipped_duplicates += 1;
                    }
                    if fresh_task
                        && task_graph
                            .node(&task)
                            .map(|node| node.status == TaskStatus::Pending)
                            .unwrap_or(false)
                        && task_graph.mark_pruned(&task, "duplicate hypothesis")
                    {
                        persist_task(&self.ledger, &task_graph, &task).await?;
                    }
                    tracing::info!(
                        key = %key,
                        "skipping: duplicate hypothesis (method/route/parameter/class/actor)"
                    );
                    continue;
                }
                queue.push(hypothesis);
            }

            if queue.is_empty() {
                subagents
                    .begin(
                        crate::subagent::SubagentRole::VerifierSwarm,
                        "verify",
                        "no queued hypotheses",
                    )
                    .await?;
                subagents
                    .finish(
                        crate::subagent::SubagentRole::VerifierSwarm,
                        "verify",
                        "skipped",
                        "no queued hypotheses",
                        0,
                    )
                    .await?;
                break;
            }

            queue.sort_by(|a, b| b.priority.total_cmp(&a.priority));
            subagents
                .begin(
                    crate::subagent::SubagentRole::VerifierSwarm,
                    "verify",
                    &format!("{} queued hypotheses", queue.len()),
                )
                .await?;
            let before_confirmed = summary.confirmed;
            let before_rejected = summary.rejected;
            let (ran, blocked) = self
                .dispatch(
                    queue,
                    enabled_tools,
                    &tokens,
                    &mut invocations,
                    &mut summary,
                    &plan_scope,
                    &mut task_graph,
                )
                .await?;
            subagents
                .finish(
                    crate::subagent::SubagentRole::VerifierSwarm,
                    "verify",
                    "success",
                    &format!(
                        "{ran} verified, {} confirmed, {} rejected",
                        summary.confirmed.saturating_sub(before_confirmed),
                        summary.rejected.saturating_sub(before_rejected)
                    ),
                    0,
                )
                .await?;

            if blocked {
                summary.budget_halted = true;
                tracing::warn!(
                    tokens_seen = tokens.tokens_seen(),
                    tool_invocations = invocations,
                    "budget cap reached; halting before the next iteration"
                );
                break;
            }
            if ran == 0 {
                break;
            }
        }

        summary.tokens = planner.tokens_used();
        Ok(summary)
    }

    async fn sweep(
        &self,
        scope: &Scope,
        summary: &mut EngagementSummary,
        swept: &mut HashSet<(String, &'static str)>,
        task_graph: &mut TaskGraph,
    ) -> Result<(), FeralError> {
        let Some(sweeper) = &self.sweeper else {
            return Ok(());
        };
        let mut endpoints = self.ledger.endpoints().await?;
        let shadow: HashSet<(String, String)> =
            self.ledger.shadow_routes().await?.into_iter().collect();
        endpoints.sort_by_key(|endpoint| {
            !shadow.contains(&(endpoint.target.clone(), endpoint.route.clone()))
        });
        for finding in sweeper.sweep(&endpoints, scope).await? {
            let entry = LedgerEntry::new(
                finding.endpoint.clone(),
                finding.class,
                "matrix: role differential sweep",
                "matrix",
                finding.verdict,
                finding.tokens,
            );
            self.ledger.record(&entry).await?;
            let route = route_template(&finding.endpoint);
            let task = task_id(&format!(
                "matrix:{}:{}:{}",
                finding.endpoint,
                finding.class.as_str(),
                route
            ));
            let task_status = match finding.verdict {
                AttemptResult::Confirmed | AttemptResult::Likely => TaskStatus::Verified,
                AttemptResult::Rejected | AttemptResult::Inconclusive => TaskStatus::Failed,
                _ => TaskStatus::Pending,
            };
            let node = TaskNode::new(
                task.clone(),
                format!("matrix {} {}", finding.class.as_str(), route),
                finding.endpoint.clone(),
                "GET",
                route.clone(),
                finding.class.as_str(),
            )
            .with_status(task_status)
            .with_detail(finding.evidence.clone());
            if task_graph.ensure_node(node) {
                persist_task(&self.ledger, task_graph, &task).await?;
            }
            if let Some(summary) = &finding.response_summary {
                self.ledger
                    .record_response_digest(&finding.endpoint, &route, summary)
                    .await?;
            }
            if finding.verdict != AttemptResult::Tried {
                let mut proof = ProofRecord::new(
                    entry.id,
                    finding.verdict,
                    finding.kind,
                    finding.evidence,
                    finding.steps,
                );
                if let Some(curl) = finding.curl {
                    proof = proof.with_curl(curl);
                }
                self.ledger.record_proof(&proof).await?;
            }
            match finding.verdict {
                AttemptResult::Confirmed => summary.confirmed += 1,
                AttemptResult::Likely => summary.likely += 1,
                AttemptResult::Rejected => summary.rejected += 1,
                _ => {}
            }
            swept.insert((route_template(&finding.endpoint), finding.class.as_str()));
        }
        Ok(())
    }

    async fn discover(&self, scope: &Scope, summary: &mut EngagementSummary) {
        for name in &self.discovery_tools {
            let Some(tool) = self.registry.get(name) else {
                continue;
            };
            for target in &scope.targets {
                if target.contains('*') {
                    continue;
                }
                if let Err(err) = scope::guard_in(target, scope) {
                    tracing::warn!(target = %target, tool = %name, %err, "discovery refused");
                    summary.errors += 1;
                    continue;
                }
                let task = ToolTask::new(
                    target.clone(),
                    VulnClass::Recon,
                    "discovery: enumerate the request surface",
                );
                match tokio::time::timeout(self.task_timeout, tool.invoke(task)).await {
                    Ok(Ok(output)) => {
                        for finding in output.findings {
                            let endpoint = Endpoint {
                                target: target.clone(),
                                method: finding
                                    .evidence
                                    .split_whitespace()
                                    .next()
                                    .filter(|method| {
                                        matches!(
                                            method.to_ascii_uppercase().as_str(),
                                            "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                                        )
                                    })
                                    .map(|method| method.to_ascii_uppercase())
                                    .unwrap_or_else(|| "GET".to_string()),
                                route: route_template(&finding.location),
                                parameter: parameter_of(&finding.location),
                                technology: None,
                                source: format!("discovery:{name}"),
                            };
                            if let Err(err) = self.ledger.record_endpoint(&endpoint).await {
                                tracing::warn!(%err, "failed to record discovered endpoint");
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(tool = %name, %err, "discovery tool failed");
                        summary.errors += 1;
                    }
                    Err(_) => {
                        tracing::warn!(tool = %name, "discovery tool timed out");
                        summary.errors += 1;
                    }
                }
            }
        }
    }

    async fn discover_wildcards(
        &self,
        scope: &Scope,
        summary: &mut EngagementSummary,
    ) -> Vec<String> {
        let patterns = scope.wildcards();
        if patterns.is_empty() {
            return Vec::new();
        }
        let mut candidates: Vec<String> = patterns
            .iter()
            .map(|pattern| pattern.trim_start_matches("*.").to_string())
            .collect();

        for name in &self.discovery_tools {
            if !matches!(name.as_str(), "subfinder" | "httpx" | "amass" | "dnsx") {
                continue;
            }
            let Some(tool) = self.registry.get(name) else {
                continue;
            };
            for pattern in &patterns {
                let task = ToolTask::new(
                    pattern.clone(),
                    VulnClass::Recon,
                    "wildcard asset enumeration",
                );
                match tokio::time::timeout(self.task_timeout, tool.invoke(task)).await {
                    Ok(Ok(output)) => {
                        for finding in output.findings {
                            if let Some(base) = base_url_of(&finding.location) {
                                if scope.allows(&base) {
                                    candidates.push(base);
                                }
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(tool = %name, %err, "wildcard enumeration failed");
                        summary.errors += 1;
                    }
                    Err(_) => {
                        tracing::warn!(tool = %name, "wildcard enumeration timed out");
                        summary.errors += 1;
                    }
                }
            }
        }

        candidates.sort();
        candidates.dedup();
        let client = match reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
        {
            Ok(client) => client,
            Err(err) => {
                tracing::warn!(%err, "wildcard probe client unavailable");
                return Vec::new();
            }
        };

        let mut live = Vec::new();
        for candidate in candidates {
            let bases = if candidate.starts_with("http://") || candidate.starts_with("https://") {
                vec![candidate.clone()]
            } else {
                vec![
                    format!("https://{candidate}"),
                    format!("http://{candidate}"),
                ]
            };
            for base in bases {
                if !scope.allows(&base) {
                    continue;
                }
                if let Err(err) = scope::guard_in(&base, scope) {
                    tracing::warn!(%base, %err, "wildcard candidate rejected");
                    continue;
                }
                match client.get(&base).send().await {
                    Ok(response) => {
                        let status = response.status().as_u16();
                        let technology = technology_of(&response);
                        let endpoint = Endpoint {
                            target: base.clone(),
                            method: "GET".to_string(),
                            route: "/".to_string(),
                            parameter: None,
                            technology: Some(format!("HTTP {status}; {technology}")),
                            source: "discovery:wildcard".to_string(),
                        };
                        if let Err(err) = self.ledger.record_endpoint(&endpoint).await {
                            tracing::warn!(%err, "failed to record discovered wildcard host");
                        }
                        live.push(base);
                        break;
                    }
                    Err(err) => {
                        tracing::debug!(%base, %err, "wildcard candidate did not answer");
                    }
                }
            }
        }
        live
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch(
        &self,
        queue: Vec<Hypothesis>,
        enabled_tools: &[String],
        tokens: &TokenLedger,
        invocations: &mut u64,
        summary: &mut EngagementSummary,
        plan_scope: &Scope,
        task_graph: &mut TaskGraph,
    ) -> Result<(usize, bool), FeralError> {
        let permits = Arc::new(Semaphore::new(self.max_concurrency));
        let rate = Arc::new(crate::scope::HostRateLimiter::new(self.requests_per_second));
        let mut agents = JoinSet::new();
        let mut queue = queue.into_iter().peekable();
        let mut ran = 0usize;

        loop {
            while agents.len() < self.max_concurrency {
                let Some(next) = queue.peek() else { break };
                let violation =
                    plan_scope.policy_violation(next.class, time::OffsetDateTime::now_utc());
                if let Some(violation) = violation {
                    let Some(hypothesis) = queue.next() else {
                        break;
                    };
                    let detail = format!(
                        "engagement authorization policy blocked the hypothesis: {violation}"
                    );
                    self.ledger
                        .record_policy_block(violation.as_str(), &hypothesis.target)
                        .await?;
                    self.ledger
                        .record(&LedgerEntry::new(
                            hypothesis.target.clone(),
                            hypothesis.class,
                            detail.clone(),
                            "policy",
                            AttemptResult::Tried,
                            0,
                        ))
                        .await?;
                    self.ledger
                        .record_hypothesis(&HypothesisRecord {
                            id: uuid::Uuid::new_v4(),
                            dedupe_key: hypothesis.dedupe_key(),
                            target: hypothesis.target.clone(),
                            method: hypothesis.method.clone(),
                            route: hypothesis.route.clone(),
                            parameter: hypothesis.parameter.clone(),
                            vuln_class: hypothesis.class,
                            actor_role: hypothesis.actor.clone(),
                            technique: hypothesis.technique.clone(),
                            priority: hypothesis.priority,
                            status: "error".to_string(),
                        })
                        .await?;
                    let task = task_id(&hypothesis.dedupe_key());
                    if task_graph.mark_pruned(&task, &detail) {
                        persist_task(&self.ledger, task_graph, &task).await?;
                    }
                    tracing::warn!(
                        target = %hypothesis.target,
                        class = %hypothesis.class,
                        violation = violation.as_str(),
                        "refusing to run: engagement authorization policy"
                    );
                    summary.errors += 1;
                    ran += 1;
                    continue;
                }
                if self.budget.exhausted(tokens.tokens_seen(), *invocations) {
                    break;
                }
                if !tokens.try_reserve() {
                    break;
                }
                let Some(hypothesis) = queue.next() else {
                    tokens.refund();
                    break;
                };

                *invocations += 1;
                ran += 1;
                let registry = Arc::clone(&self.registry);
                let ledger = self.ledger.clone();
                let agent_id = self.agent_id.clone();
                let permits = Arc::clone(&permits);
                let env = RunEnv {
                    task_timeout: self.task_timeout,
                    enabled: enabled_tools.to_vec(),
                    verifier: self.verifier.clone(),
                    rate: Arc::clone(&rate),
                    scope: plan_scope.clone(),
                };

                let record = HypothesisRecord {
                    id: uuid::Uuid::new_v4(),
                    dedupe_key: hypothesis.dedupe_key(),
                    target: hypothesis.target.clone(),
                    method: hypothesis.method.clone(),
                    route: hypothesis.route.clone(),
                    parameter: hypothesis.parameter.clone(),
                    vuln_class: hypothesis.class,
                    actor_role: hypothesis.actor.clone(),
                    technique: hypothesis.technique.clone(),
                    priority: hypothesis.priority,
                    status: "claimed".to_string(),
                };
                self.ledger.record_hypothesis(&record).await?;
                let key = hypothesis.dedupe_key();
                let task = task_id(&key);
                let setup_task = hypothesis.setup.as_ref().map(|_| setup_task_id(&key));
                if task_graph.mark_running(&task, "dispatched") {
                    persist_task(&self.ledger, task_graph, &task).await?;
                }
                if let Some(setup_id) = &setup_task {
                    if task_graph.mark_running(setup_id, "dispatched setup") {
                        persist_task(&self.ledger, task_graph, setup_id).await?;
                    }
                }

                agents.spawn(async move {
                    let outcome = match permits.acquire_owned().await {
                        Ok(_permit) => {
                            run_hypothesis(registry, ledger, agent_id, env, hypothesis).await
                        }
                        Err(_) => TaskOutcome::Error { invoked: false },
                    };
                    (task, setup_task, outcome)
                });
            }

            let Some(joined) = agents.join_next().await else {
                break;
            };
            match joined {
                Ok((
                    task,
                    setup_task,
                    TaskOutcome::Attempted {
                        pending,
                        confirmed,
                        likely,
                        rejected,
                        inconclusive,
                        cost_tokens,
                    },
                )) => {
                    summary.attempted += 1;
                    tokens.settle(cost_tokens);
                    summary.confirmed += confirmed;
                    summary.likely += likely;
                    summary.rejected += rejected;
                    summary.inconclusive += inconclusive;
                    summary.candidates += pending + confirmed + likely + rejected + inconclusive;
                    let status = if confirmed > 0 || likely > 0 {
                        TaskStatus::Verified
                    } else {
                        TaskStatus::Failed
                    };
                    let detail = format!(
                        "confirmed={confirmed}, likely={likely}, rejected={rejected}, inconclusive={inconclusive}, pending={pending}"
                    );
                    if task_graph.mark(&task, status, &detail) {
                        persist_task(&self.ledger, task_graph, &task).await?;
                    }
                    if let Some(setup_id) = &setup_task {
                        if task_graph.mark(setup_id, status, &detail) {
                            persist_task(&self.ledger, task_graph, setup_id).await?;
                        }
                    }
                }
                Ok((task, setup_task, TaskOutcome::Error { invoked })) => {
                    summary.errors += 1;
                    tokens.refund();
                    if !invoked {
                        *invocations = invocations.saturating_sub(1);
                    }
                    if task_graph.mark_failed(&task, "task failed before verification") {
                        persist_task(&self.ledger, task_graph, &task).await?;
                    }
                    if let Some(setup_id) = &setup_task {
                        if task_graph.mark_failed(setup_id, "setup failed before verification") {
                            persist_task(&self.ledger, task_graph, setup_id).await?;
                        }
                    }
                }
                Err(err) => {
                    summary.errors += 1;
                    tokens.refund();
                    tracing::warn!(%err, "agent task failed");
                }
            }
        }

        let blocked = queue.peek().is_some();
        Ok((ran, blocked))
    }
}

async fn persist_task(ledger: &Ledger, task_graph: &TaskGraph, id: &str) -> Result<(), FeralError> {
    if let Some(node) = task_graph.node(id) {
        ledger.record_task_node(node).await?;
    }
    Ok(())
}

fn ensure_hypothesis_tasks(
    task_graph: &mut TaskGraph,
    hypothesis: &Hypothesis,
) -> (String, Option<String>, Vec<String>) {
    let key = hypothesis.dedupe_key();
    let attack = task_id(&key);
    let mut inserted = Vec::new();
    let setup = hypothesis.setup.as_ref().map(|setup| {
        let id = setup_task_id(&key);
        let node = TaskNode::new(
            id.clone(),
            format!("setup {} {} {}", setup.role, setup.method, setup.location),
            hypothesis.target.clone(),
            setup.method.clone(),
            setup.location.clone(),
            "setup",
        );
        if task_graph.ensure_node(node) {
            inserted.push(id.clone());
        }
        id
    });
    let mut node = TaskNode::new(
        attack.clone(),
        format!(
            "{} {} {}",
            hypothesis.method,
            hypothesis.route,
            hypothesis.class.as_str()
        ),
        hypothesis.target.clone(),
        hypothesis.method.clone(),
        hypothesis.route.clone(),
        hypothesis.class.as_str(),
    );
    if let Some(setup_id) = &setup {
        node = node.with_parents(vec![setup_id.clone()]);
    }
    if task_graph.ensure_node(node) {
        inserted.push(attack.clone());
    }
    (attack, setup, inserted)
}

fn base_url_of(location: &str) -> Option<String> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(url) = url::Url::parse(trimmed) {
        let host = url.host_str()?;
        let port = url
            .port()
            .map(|port| format!(":{port}"))
            .unwrap_or_default();
        return Some(format!("{}://{host}{port}", url.scheme()));
    }
    let host = trimmed.split(['/', '?']).next()?;
    (!host.is_empty()).then(|| host.to_string())
}

fn technology_of(response: &reqwest::Response) -> String {
    let mut parts = Vec::new();
    for header in ["server", "x-powered-by", "via", "x-generator"] {
        if let Some(value) = response
            .headers()
            .get(header)
            .and_then(|value| value.to_str().ok())
        {
            parts.push(format!("{header}={value}"));
        }
    }
    if parts.is_empty() {
        "no tech headers".to_string()
    } else {
        parts.join("; ")
    }
}

fn parameter_of(location: &str) -> Option<String> {
    let query = location.split_once('?')?.1;
    let pair = query.split('&').next()?;
    let (key, _) = pair.split_once('=')?;
    (!key.is_empty()).then(|| key.to_string())
}

struct RunEnv {
    task_timeout: Duration,
    enabled: Vec<String>,
    verifier: Option<Arc<dyn CandidateVerifier>>,
    rate: Arc<crate::scope::HostRateLimiter>,
    scope: Scope,
}

async fn run_hypothesis(
    registry: Arc<ToolRegistry>,
    ledger: Ledger,
    agent_id: String,
    env: RunEnv,
    hypothesis: Hypothesis,
) -> TaskOutcome {
    let tool = match registry.select(hypothesis.class, &env.enabled) {
        Ok(tool) => tool,
        Err(err) => {
            let _ = ledger
                .set_hypothesis_status(&hypothesis.dedupe_key(), "error")
                .await;
            tracing::warn!(target = %hypothesis.target, %err, "no adapter for hypothesis");
            return TaskOutcome::Error { invoked: false };
        }
    };

    if let Err(err) = scope::guard_in(&hypothesis.target, &env.scope) {
        tracing::warn!(
            target = %hypothesis.target,
            tool = %tool.name(),
            %err,
            "refusing to run: out of lab scope"
        );
        let _ = ledger
            .set_hypothesis_status(&hypothesis.dedupe_key(), "error")
            .await;
        return TaskOutcome::Error { invoked: false };
    }
    if let Err(err) = env.scope.check_method(&hypothesis.method) {
        tracing::warn!(
            target = %hypothesis.target,
            method = %hypothesis.method,
            %err,
            "refusing to run: destructive method blocked"
        );
        let _ = ledger
            .set_hypothesis_status(&hypothesis.dedupe_key(), "error")
            .await;
        return TaskOutcome::Error { invoked: false };
    }

    let location = if hypothesis.route == "/" {
        hypothesis.target.clone()
    } else {
        format!(
            "{}{}",
            hypothesis.target.trim_end_matches('/'),
            hypothesis.route
        )
    };
    let setup_violation = hypothesis.setup.as_ref().and_then(|setup| {
        let setup_url =
            if setup.location.starts_with("http://") || setup.location.starts_with("https://") {
                setup.location.clone()
            } else {
                format!(
                    "{}{}",
                    hypothesis.target.trim_end_matches('/'),
                    setup.location
                )
            };
        let body = setup
            .body
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
        env.scope
            .check_side_effects(&setup.method, &setup_url, body.as_ref())
            .err()
    });
    let side_effect_violation = setup_violation.or_else(|| {
        env.scope
            .check_side_effects(&hypothesis.method, &location, None)
            .err()
    });
    if let Some(err) = side_effect_violation {
        let reason = err.to_string();
        let entry = LedgerEntry::new(
            location.clone(),
            hypothesis.class,
            hypothesis.technique.clone(),
            agent_id.clone(),
            AttemptResult::Rejected,
            0,
        );
        if let Err(err) = ledger.record(&entry).await {
            tracing::warn!(%err, "failed to record side-effect rejection");
            return TaskOutcome::Error { invoked: false };
        }
        let proof = ProofRecord::new(
            entry.id,
            AttemptResult::Rejected,
            None,
            reason.clone(),
            vec![
                "Side-effect policy gate blocked the request before it left the process"
                    .to_string(),
            ],
        );
        let _ = ledger.record_proof(&proof).await;
        let _ = ledger.set_result(entry.id, AttemptResult::Rejected).await;
        let _ = ledger
            .set_hypothesis_status(&hypothesis.dedupe_key(), "rejected")
            .await;
        tracing::warn!(
            target = %hypothesis.target,
            method = %hypothesis.method,
            reason = %reason,
            "refusing to run: side-effect policy"
        );
        return TaskOutcome::Attempted {
            pending: 0,
            confirmed: 0,
            likely: 0,
            rejected: 1,
            inconclusive: 0,
            cost_tokens: 0,
        };
    }
    let mut task = ToolTask::new(
        hypothesis.target.clone(),
        hypothesis.class,
        hypothesis.technique.clone(),
    );
    task.params = serde_json::json!({
        "method": hypothesis.method,
        "route": hypothesis.route,
        "location": location,
        "parameter": hypothesis.parameter,
        "actor": hypothesis.actor,
    });

    env.rate.acquire(&hypothesis.target).await;
    let started = std::time::Instant::now();
    match tokio::time::timeout(env.task_timeout, tool.invoke(task)).await {
        Ok(Ok(output)) => {
            let duration_ms = started.elapsed().as_millis() as u64;
            let positive = output.looks_positive();
            let base_result = if positive {
                AttemptResult::FoundCandidate
            } else {
                AttemptResult::Tried
            };
            let cost_tokens = output.cost_tokens;
            let finding_count = output.findings.len();
            let findings = output.findings;
            let mut targets: Vec<Option<String>> = findings
                .iter()
                .map(|finding| Some(finding.location.clone()))
                .collect();
            if targets.is_empty() {
                targets.push(None);
            }
            let mut pending = 0usize;
            let mut confirmed = 0usize;
            let mut likely = 0usize;
            let mut rejected = 0usize;
            let mut inconclusive = 0usize;

            for (index, finding_location) in targets.into_iter().enumerate() {
                let verify_location = match &finding_location {
                    Some(finding) if finding.starts_with('/') => {
                        format!("{}{}", hypothesis.target.trim_end_matches('/'), finding)
                    }
                    Some(finding) => finding.clone(),
                    None => location.clone(),
                };
                let mut verify_target = hypothesis.clone();
                verify_target.location = verify_location.clone();
                let entry_location = if base_result == AttemptResult::FoundCandidate {
                    format!("{} {}", hypothesis.method, verify_location)
                } else {
                    location.clone()
                };
                let mut entry = LedgerEntry::new(
                    entry_location,
                    hypothesis.class,
                    hypothesis.technique.clone(),
                    agent_id.clone(),
                    base_result,
                    if index == 0 { cost_tokens } else { 0 },
                )
                .with_duration(duration_ms);
                if let Some(setup) = &hypothesis.setup {
                    if let Ok(raw) = serde_json::to_string(setup) {
                        entry = entry.with_setup(raw);
                    }
                }
                if let Err(err) = ledger.record(&entry).await {
                    tracing::warn!(%err, "failed to record ledger entry");
                    return TaskOutcome::Error { invoked: true };
                }
                if base_result != AttemptResult::FoundCandidate {
                    continue;
                }
                let Some(verifier) = &env.verifier else {
                    pending += 1;
                    continue;
                };
                match verifier.verify(&verify_target).await {
                    Ok(Some(proof)) => {
                        let outcome = proof.verdict;
                        let mut record = ProofRecord::new(
                            entry.id,
                            outcome,
                            proof.kind.clone(),
                            proof.evidence.clone(),
                            proof.steps.clone(),
                        );
                        if let Some(curl) = proof.curl.clone() {
                            record = record.with_curl(curl);
                        }
                        if let Err(err) = ledger.record_proof(&record).await {
                            tracing::warn!(%err, "failed to record proof artifact");
                        } else if let Err(err) = ledger.set_result(entry.id, outcome).await {
                            tracing::warn!(%err, "failed to set verified result");
                        } else {
                            match outcome {
                                AttemptResult::Confirmed => confirmed += 1,
                                AttemptResult::Likely => likely += 1,
                                AttemptResult::Rejected => rejected += 1,
                                _ => inconclusive += 1,
                            }
                            let _ = ledger
                                .set_hypothesis_status(&hypothesis.dedupe_key(), outcome.as_str())
                                .await;
                            let _ = ledger
                                .record_verdict(&VerdictRecord {
                                    dedupe_key: hypothesis.dedupe_key(),
                                    ledger_id: Some(entry.id),
                                    outcome: outcome.as_str().to_string(),
                                    kind: proof.kind.clone(),
                                    evidence: proof.evidence.clone(),
                                })
                                .await;
                        }
                    }
                    Ok(None) => {
                        pending += 1;
                        tracing::info!(
                            location = %entry.endpoint_or_target,
                            "candidate left pending: no verifier or reproduction recipe"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(location = %entry.endpoint_or_target, %err, "verification failed");
                    }
                }
            }

            let status = if confirmed > 0 {
                "confirmed"
            } else if likely > 0 {
                "likely"
            } else if rejected > 0 {
                "rejected"
            } else if positive {
                "found_candidate"
            } else {
                "tried"
            };
            let _ = ledger
                .set_hypothesis_status(&hypothesis.dedupe_key(), status)
                .await;

            if positive {
                tracing::info!(
                    tool = %tool.name(),
                    findings = finding_count,
                    "candidate queued for verification"
                );
            }

            TaskOutcome::Attempted {
                pending,
                confirmed,
                likely,
                rejected,
                inconclusive,
                cost_tokens,
            }
        }
        Ok(Err(err)) => {
            let _ = ledger
                .set_hypothesis_status(&hypothesis.dedupe_key(), "error")
                .await;
            tracing::warn!(tool = %tool.name(), %err, "tool invocation failed");
            TaskOutcome::Error { invoked: true }
        }
        Err(_elapsed) => {
            let _ = ledger
                .set_hypothesis_status(&hypothesis.dedupe_key(), "error")
                .await;
            tracing::warn!(
                tool = %tool.name(),
                timeout_secs = env.task_timeout.as_secs(),
                "tool invocation timed out"
            );
            TaskOutcome::Error { invoked: true }
        }
    }
}

fn assert_object_safe(tool: &dyn SecurityTool) -> ToolMode {
    tool.capabilities().mode
}

const _: fn(&dyn SecurityTool) -> ToolMode = assert_object_safe;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;

    use super::*;
    use crate::ledger::Ledger;
    use crate::tool::{Finding, SecurityTool, ToolCapabilities, ToolOutput, ToolTask};

    #[test]
    fn route_templates_normalize_identifiers() {
        assert_eq!(route_template("/rest/basket/7"), "/rest/basket/{id}");
        assert_eq!(
            route_template("http://127.0.0.1:3000/api/Users/31?x=1"),
            "/api/Users/{id}"
        );
        assert_eq!(route_template("/api/Users"), "/api/Users");
        assert_eq!(route_template("http://host"), "/");
        assert_eq!(
            route_template("/api/o/123e4567-e89b-12d3-a456-426614174000"),
            "/api/o/{id}"
        );
        assert_eq!(route_template("/api/users/{userId}"), "/api/users/{id}");
    }

    #[test]
    fn dedupe_key_separates_parameters_and_actors() {
        let base = Hypothesis::new("http://h/orders/1", VulnClass::Idor, "t", 0.5, "");
        let with_parameter =
            base.clone()
                .with_request("GET", "/orders/1", Some("id".to_string()), "user_a");
        assert_ne!(base.dedupe_key(), with_parameter.dedupe_key());
        assert!(with_parameter.dedupe_key().contains("/orders/{id}"));
    }

    struct SplitTool;

    #[async_trait]
    impl SecurityTool for SplitTool {
        fn name(&self) -> &str {
            "split"
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities {
                categories: vec![VulnClass::Recon],
                mode: ToolMode::Passive,
            }
        }

        async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, crate::tool::ToolError> {
            Ok(ToolOutput::new(
                "split",
                task.target,
                vec![
                    Finding::new(VulnClass::Recon, "/one", "first", 0.5),
                    Finding::new(VulnClass::Recon, "/two", "second", 0.5),
                    Finding::new(VulnClass::Recon, "/three", "third", 0.5),
                ],
            ))
        }
    }

    struct SplitVerifier;

    #[async_trait]
    impl CandidateVerifier for SplitVerifier {
        async fn verify(
            &self,
            hypothesis: &Hypothesis,
        ) -> Result<Option<VerifiedProof>, FeralError> {
            if hypothesis.location.ends_with("/one") {
                Ok(Some(VerifiedProof {
                    verdict: AttemptResult::Confirmed,
                    kind: Some("test".to_string()),
                    evidence: "one confirmed".to_string(),
                    steps: Vec::new(),
                    curl: None,
                }))
            } else if hypothesis.location.ends_with("/two") {
                Ok(Some(VerifiedProof {
                    verdict: AttemptResult::Rejected,
                    kind: None,
                    evidence: "two discarded".to_string(),
                    steps: Vec::new(),
                    curl: None,
                }))
            } else {
                Ok(None)
            }
        }
    }

    fn split_orchestrator(ledger: Ledger) -> Orchestrator {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(SplitTool));
        Orchestrator::new(registry, ledger, "agent-1").with_verifier(Arc::new(SplitVerifier))
    }

    fn scope() -> Scope {
        Scope::new(vec!["http://127.0.0.1:3000".to_string()])
    }

    struct BlockedPlanner;

    #[async_trait]
    impl Planner for BlockedPlanner {
        async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
            Ok(vec![Hypothesis::new(
                "https://out-of-scope.test",
                VulnClass::Recon,
                "blocked probe",
                0.5,
                "",
            )])
        }
    }

    struct ClassPlanner;

    #[async_trait]
    impl Planner for ClassPlanner {
        async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
            Ok(vec![
                Hypothesis::new(
                    "http://127.0.0.1:3000",
                    VulnClass::Idor,
                    "read another account's object",
                    0.9,
                    "",
                ),
                Hypothesis::new(
                    "http://127.0.0.1:3000",
                    VulnClass::Rce,
                    "execute an operator command",
                    0.8,
                    "",
                ),
            ])
        }
    }

    struct CountingTool {
        invocations: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl SecurityTool for CountingTool {
        fn name(&self) -> &str {
            "counting"
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities {
                categories: vec![VulnClass::Idor, VulnClass::Rce],
                mode: ToolMode::Passive,
            }
        }

        async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, crate::tool::ToolError> {
            self.invocations
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(ToolOutput::new("counting", task.target, Vec::new()))
        }
    }

    #[tokio::test]
    async fn expired_engagements_are_refused_before_discovery() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let mut registry = ToolRegistry::new();
        registry.register(std::sync::Arc::new(SplitTool));
        let orchestrator = Orchestrator::new(registry, ledger, "agent-1");
        let authorization =
            crate::scope::Authorization::parse(Some("2020-01-01T00:00:00Z"), None, &[])
                .expect("authorization");
        let scope = scope().with_authorization(authorization);

        let error = orchestrator
            .run(&MockPlanner::new(1), &scope, &["split".to_string()])
            .await
            .expect_err("expired engagement must be refused");
        assert!(error.to_string().contains("expired"));
    }

    #[tokio::test]
    async fn allowed_classes_block_disallowed_hypotheses_before_dispatch() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut registry = ToolRegistry::new();
        registry.register(std::sync::Arc::new(CountingTool {
            invocations: std::sync::Arc::clone(&calls),
        }));
        let orchestrator = Orchestrator::new(registry, ledger.clone(), "agent-1");
        let authorization = crate::scope::Authorization::parse(None, None, &["idor".to_string()])
            .expect("authorization");
        let scope =
            Scope::new(vec!["http://127.0.0.1:3000".to_string()]).with_authorization(authorization);

        let summary = orchestrator
            .run(&ClassPlanner, &scope, &["counting".to_string()])
            .await
            .expect("run");

        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(summary.errors, 1);
        let hypotheses = ledger.hypotheses().await.expect("hypotheses");
        let blocked = hypotheses
            .iter()
            .find(|record| record.vuln_class == VulnClass::Rce)
            .expect("blocked row");
        assert_eq!(blocked.status, "error");
        let audit = ledger.entries().await.expect("entries");
        let policy_rows: Vec<_> = audit
            .iter()
            .filter(|entry| entry.agent_id == "policy")
            .collect();
        assert_eq!(policy_rows.len(), 1);
        assert!(policy_rows[0].technique.contains("disallowed_class"));
    }

    #[tokio::test]
    async fn scope_blocked_hypotheses_are_marked_error() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let orchestrator = split_orchestrator(ledger.clone());

        let summary = orchestrator
            .run(&BlockedPlanner, &scope(), &["split".to_string()])
            .await
            .expect("run");

        assert_eq!(summary.errors, 1);
        let hypotheses = ledger.hypotheses().await.expect("hypotheses");
        assert_eq!(hypotheses.len(), 1);
        assert_eq!(hypotheses[0].status, "error");
    }

    struct ExposurePlanner;

    #[async_trait]
    impl Planner for ExposurePlanner {
        async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
            Ok(vec![Hypothesis::new(
                "http://127.0.0.1:3000",
                VulnClass::InfoDisclosure,
                "profile endpoint exposes other users",
                0.9,
                "",
            )
            .with_request("GET", "/api/users/2", None, "anon")])
        }
    }

    struct ExposureTool;

    #[async_trait]
    impl SecurityTool for ExposureTool {
        fn name(&self) -> &str {
            "exposure"
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities {
                categories: vec![VulnClass::AuthBypass],
                mode: ToolMode::Passive,
            }
        }

        async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, crate::tool::ToolError> {
            Ok(ToolOutput::new(
                "exposure",
                task.target,
                vec![Finding::new(
                    VulnClass::AuthBypass,
                    "/api/users/2",
                    "endpoint answers without a session",
                    0.5,
                )],
            ))
        }
    }

    struct ClassVerifier {
        seen: Arc<std::sync::Mutex<Vec<VulnClass>>>,
    }

    #[async_trait]
    impl CandidateVerifier for ClassVerifier {
        async fn verify(
            &self,
            hypothesis: &Hypothesis,
        ) -> Result<Option<VerifiedProof>, FeralError> {
            self.seen.lock().expect("lock").push(hypothesis.class);
            Ok(Some(VerifiedProof {
                verdict: AttemptResult::Confirmed,
                kind: Some("differential".to_string()),
                evidence: "anon and user_a differ".to_string(),
                steps: Vec::new(),
                curl: None,
            }))
        }
    }

    #[tokio::test]
    async fn info_disclosure_hypothesis_dispatches_through_auth_bypass() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(ExposureTool));
        let orchestrator = Orchestrator::new(registry, ledger.clone(), "agent-1").with_verifier(
            Arc::new(ClassVerifier {
                seen: Arc::clone(&seen),
            }),
        );

        let summary = orchestrator
            .run(&ExposurePlanner, &scope(), &["exposure".to_string()])
            .await
            .expect("run");

        assert_eq!(*seen.lock().expect("lock"), vec![VulnClass::AuthBypass]);
        assert_eq!(summary.confirmed, 1);
        let hypotheses = ledger.hypotheses().await.expect("hypotheses");
        assert_eq!(hypotheses[0].vuln_class, VulnClass::AuthBypass);
    }

    struct CreativePlanner {
        tokens: Arc<std::sync::atomic::AtomicU64>,
    }

    #[async_trait]
    impl Planner for CreativePlanner {
        async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
            self.tokens
                .fetch_add(5, std::sync::atomic::Ordering::SeqCst);
            let setup = crate::chain::ChainSetup {
                role: "user_a".to_string(),
                method: "POST".to_string(),
                location: "/api/notes".to_string(),
                body: Some(r#"{"body":"secret-note"}"#.to_string()),
                extract: [("note_id".to_string(), "json:data.id".to_string())]
                    .into_iter()
                    .collect(),
            };
            Ok(vec![Hypothesis::new(
                "http://127.0.0.1:3000/api/notes/{{note_id}}",
                VulnClass::Idor,
                "creative 2-step chain",
                0.9,
                "",
            )
            .with_request(
                "GET",
                "/api/notes/{{note_id}}",
                Some("id".to_string()),
                "user_b",
            )
            .with_setup(Some(setup))])
        }

        fn tokens_used(&self) -> u64 {
            self.tokens.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct CreativeTool;

    #[async_trait]
    impl SecurityTool for CreativeTool {
        fn name(&self) -> &str {
            "creative"
        }

        fn capabilities(&self) -> ToolCapabilities {
            ToolCapabilities {
                categories: vec![VulnClass::Idor],
                mode: ToolMode::Passive,
            }
        }

        async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, crate::tool::ToolError> {
            Ok(ToolOutput::new(
                "creative",
                task.target,
                vec![Finding::new(
                    VulnClass::Idor,
                    "/api/notes/{{note_id}}",
                    "candidate idor",
                    0.9,
                )],
            ))
        }
    }

    struct SetupVerifier {
        seen: Arc<std::sync::Mutex<Vec<Option<crate::chain::ChainSetup>>>>,
    }

    #[async_trait]
    impl CandidateVerifier for SetupVerifier {
        async fn verify(
            &self,
            hypothesis: &Hypothesis,
        ) -> Result<Option<VerifiedProof>, FeralError> {
            self.seen
                .lock()
                .expect("lock")
                .push(hypothesis.setup.clone());
            Ok(Some(VerifiedProof {
                verdict: AttemptResult::Confirmed,
                kind: Some("chain".to_string()),
                evidence: "creative chain confirmed".to_string(),
                steps: vec!["extract -> inject".to_string()],
                curl: None,
            }))
        }
    }

    struct EmptySweeper;

    #[async_trait]
    impl SurfaceSweeper for EmptySweeper {
        async fn sweep(
            &self,
            _endpoints: &[Endpoint],
            _scope: &Scope,
        ) -> Result<Vec<SweepFinding>, FeralError> {
            Ok(Vec::new())
        }
    }

    struct ParameterSkippingSweeper {
        routes: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl SurfaceSweeper for ParameterSkippingSweeper {
        async fn sweep(
            &self,
            endpoints: &[Endpoint],
            _scope: &Scope,
        ) -> Result<Vec<SweepFinding>, FeralError> {
            for endpoint in endpoints {
                self.routes
                    .lock()
                    .expect("lock")
                    .push(endpoint.route.clone());
            }
            Ok(Vec::new())
        }
    }

    struct ConcreteRoutePlanner;

    #[async_trait]
    impl Planner for ConcreteRoutePlanner {
        async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
            Ok(vec![Hypothesis::new(
                "http://127.0.0.1:3000",
                VulnClass::Idor,
                "concrete planner route",
                0.9,
                "",
            )
            .with_request(
                "GET",
                "/api/users/42",
                Some("id".to_string()),
                "user_b",
            )])
        }
    }

    #[tokio::test]
    async fn parameterized_sweep_skip_does_not_prune_concrete_planner_route() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        ledger
            .record_endpoint(&Endpoint {
                target: "http://127.0.0.1:3000".to_string(),
                method: "GET".to_string(),
                route: "/api/users/{id}".to_string(),
                parameter: Some("id".to_string()),
                technology: None,
                source: "test".to_string(),
            })
            .await
            .expect("endpoint");
        let routes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(CountingTool {
            invocations: Arc::clone(&calls),
        }));
        let orchestrator = Orchestrator::new(registry, ledger, "agent-1")
            .with_sweeper(Arc::new(ParameterSkippingSweeper {
                routes: Arc::clone(&routes),
            }))
            .with_max_iterations(1);
        let summary = orchestrator
            .run(&ConcreteRoutePlanner, &scope(), &["counting".to_string()])
            .await
            .expect("run");
        assert_eq!(summary.attempted, 1);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            routes.lock().expect("lock").as_slice(),
            &["/api/users/{id}".to_string()]
        );
    }

    #[tokio::test]
    async fn subagent_lifecycle_records_stages_and_feeds_creative_chain() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let tokens = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let planner = CreativePlanner {
            tokens: Arc::clone(&tokens),
        };
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(CreativeTool));
        let orchestrator = Orchestrator::new(registry, ledger.clone(), "agent-1")
            .with_sweeper(Arc::new(EmptySweeper))
            .with_max_iterations(1)
            .with_budget(Budget {
                max_tokens: Some(10),
                max_tool_invocations: None,
            })
            .with_verifier(Arc::new(SetupVerifier {
                seen: Arc::clone(&seen),
            }));

        let summary = orchestrator
            .run(&planner, &scope(), &["creative".to_string()])
            .await
            .expect("run");

        assert_eq!(summary.confirmed, 1);
        assert!(!summary.budget_halted);
        let seen_setup = {
            let seen = seen.lock().expect("lock");
            assert_eq!(seen.len(), 1);
            seen[0].clone()
        };
        let setup = seen_setup
            .as_ref()
            .expect("creative setup reached verifier");
        assert_eq!(setup.role, "user_a");
        assert_eq!(setup.location, "/api/notes");
        assert_eq!(
            setup.extract.get("note_id").map(String::as_str),
            Some("json:data.id")
        );
        let runs = ledger.subagent_runs().await.expect("runs");
        for role in [
            "SurfaceMapper",
            "AuthWeaver",
            "CreativeExplorer",
            "VerifierSwarm",
        ] {
            assert!(
                runs.iter().any(|run| run.subagent == role),
                "missing lifecycle events for {role}: {runs:?}"
            );
        }
        assert!(runs
            .iter()
            .all(|run| run.subagent != "CreativeExplorer" || run.tokens_used <= 10));
        let entries = ledger.entries().await.expect("entries");
        let setup_entry = entries
            .iter()
            .find(|entry| entry.setup.is_some())
            .expect("setup serialized on ledger entry");
        assert!(setup_entry
            .setup
            .as_deref()
            .unwrap_or_default()
            .contains("user_a"));
    }

    #[tokio::test]
    async fn creative_subagent_budget_is_bounded_and_halts_dispatch() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let tokens = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let planner = CreativePlanner {
            tokens: Arc::clone(&tokens),
        };
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(CreativeTool));
        let orchestrator = Orchestrator::new(registry, ledger.clone(), "agent-1")
            .with_sweeper(Arc::new(EmptySweeper))
            .with_max_iterations(1)
            .with_budget(Budget {
                max_tokens: Some(3),
                max_tool_invocations: None,
            })
            .with_verifier(Arc::new(SetupVerifier {
                seen: Arc::clone(&seen),
            }));

        let summary = orchestrator
            .run(&planner, &scope(), &["creative".to_string()])
            .await
            .expect("run");

        assert!(summary.budget_halted);
        assert_eq!(summary.confirmed, 0);
        assert!(seen.lock().expect("lock").is_empty());
        let runs = ledger.subagent_runs().await.expect("runs");
        let creative: u64 = runs
            .iter()
            .filter(|run| run.subagent == "CreativeExplorer")
            .map(|run| run.tokens_used)
            .sum();
        assert_eq!(creative, 3);
        assert!(runs
            .iter()
            .any(|run| run.subagent == "CreativeExplorer" && run.status == "budget_halted"));
    }
}
