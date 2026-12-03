//! Closed-loop supervision: discover, persist a compact attack surface, plan
//! against it, execute adapters concurrently, and dispatch every candidate to
//! an independent verifier before it can be called confirmed.
//!
//! All tool interaction goes through the registry, so no adapter name is
//! hardcoded here.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use async_trait::async_trait;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::HarnessError;
use crate::ledger::{
    AttemptResult, Endpoint, HypothesisRecord, Ledger, LedgerEntry, ProofRecord, VerdictRecord,
};
use crate::scope::{self, Scope};
use crate::skills::SkillSet;
use crate::tool::{SecurityTool, ToolCapabilities, ToolMode, ToolTask, VulnClass};

/// A bounded, ranked unit of work produced by the planner.
#[derive(Debug, Clone, PartialEq)]
pub struct Hypothesis {
    pub target: String,
    pub class: VulnClass,
    pub technique: String,
    pub priority: f32,
    pub rationale: String,
    /// HTTP method the verifier replays (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: String,
    /// Normalized route template, for example `/rest/basket/{id}`.
    pub route: String,
    /// Parameter under test, when the hypothesis targets one.
    pub parameter: Option<String>,
    /// Named actor role the request runs as.
    pub actor: String,
    /// Concrete finding location (URL or path) when a tool reported one.
    pub location: String,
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
        }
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

    /// The deduplication identity: method, route template, parameter, class and
    /// actor. Two parameters on the same route are different work.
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

/// Normalize a URL or path into a route template: drop scheme/host/query and
/// replace identifier-shaped segments with `{id}`.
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
        if looks_numeric || looks_uuid {
            segments.push("{id}".to_string());
        } else {
            segments.push(segment.to_string());
        }
    }
    format!("/{}", segments.join("/"))
}

#[async_trait]
pub trait Planner: Send + Sync {
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, HarnessError>;

    /// Iterative planning against the compact attack surface and the matched
    /// skills. Deterministic planners can keep the default.
    async fn plan(
        &self,
        scope: &Scope,
        _surface: &crate::ledger::AttackSurface,
        _skills: &SkillSet,
    ) -> Result<Vec<Hypothesis>, HarnessError> {
        self.decompose(scope).await
    }

    /// Tokens this planner has spent so far.
    fn tokens_used(&self) -> u64 {
        0
    }
}

/// Deterministic no-op planner: one baseline recon hypothesis per target,
/// truncated to `limit`. Proves the loop without touching an LLM.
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
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, HarnessError> {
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

/// An independent replay verdict handed back to the supervisor by the
/// verification engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProof {
    pub confirmed: bool,
    pub kind: Option<String>,
    pub evidence: String,
    pub steps: Vec<String>,
    pub curl: Option<String>,
}

/// The verification seam. `crates/core` must not depend on `crates/verify`, so
/// the CLI adapts the real verification engine to this trait.
#[async_trait]
pub trait CandidateVerifier: Send + Sync {
    /// `Ok(None)` means the candidate could not be judged and stays pending.
    async fn verify(&self, hypothesis: &Hypothesis) -> Result<Option<VerifiedProof>, HarnessError>;
}

/// Name + capability indexed adapter set. Selection is capability-driven.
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

    /// Pick the least intrusive enabled adapter that covers `class`.
    pub fn select(
        &self,
        class: VulnClass,
        enabled: &[String],
    ) -> Result<Arc<dyn SecurityTool>, HarnessError> {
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
            .ok_or(HarnessError::NoToolAvailable { vuln_class: class })
    }
}

/// Per-engagement caps, checked before each step. `None` means unlimited.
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

/// Atomic token lease bookkeeping.
///
/// A task reserves a fixed lease before dispatch and settles to its actual
/// spend when it finishes. Reservations make concurrent dispatch
/// deterministic: a task that cannot reserve stays queued instead of
/// overshooting the cap by an unknown amount.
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
            if reserved + self.lease > limit {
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

    /// Refund a lease for a task that never reached an adapter.
    fn refund(&self) {
        if self.limit.is_some() {
            self.reserved.fetch_sub(self.lease, Ordering::SeqCst);
        }
    }

    fn tokens_seen(&self) -> u64 {
        self.spent.load(Ordering::SeqCst) + self.reserved.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EngagementSummary {
    pub hypotheses: usize,
    pub attempted: usize,
    pub candidates: usize,
    pub confirmed: usize,
    pub discarded: usize,
    pub skipped_duplicates: usize,
    pub errors: usize,
    /// Number of closed-loop iterations that produced work.
    pub iterations: usize,
    /// True when a cap stopped the run early; the summary is partial.
    pub budget_halted: bool,
}

impl EngagementSummary {
    pub fn report(&self, engagement: &str, ledger_entries: i64) {
        println!("engagement:        {engagement}");
        println!("hypotheses:        {}", self.hypotheses);
        println!("iterations:        {}", self.iterations);
        println!("attempted:         {}", self.attempted);
        println!("candidates:        {}", self.candidates);
        println!("confirmed:         {}", self.confirmed);
        println!("discarded:         {}", self.discarded);
        println!("skipped (deduped): {}", self.skipped_duplicates);
        println!("errors:            {}", self.errors);
        if self.budget_halted {
            println!("budget:            HALTED (partial report)");
        }
        println!("ledger entries:    {ledger_entries}");
    }
}

/// Result of one spawned agent task.
enum TaskOutcome {
    Attempted {
        candidate: bool,
        confirmed: bool,
        discarded: bool,
        cost_tokens: u64,
    },
    /// `invoked` is false when the step never reached the adapter (no adapter,
    /// out-of-scope target); its reserved tool invocation is refunded.
    Error { invoked: bool },
}

/// Default number of agents that may run tool invocations at the same time.
pub const DEFAULT_MAX_CONCURRENCY: usize = 8;
/// Default bound on closed-loop iterations per engagement.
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
        }
    }

    pub fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = budget;
        self
    }

    pub fn with_task_timeout(mut self, timeout: Duration) -> Self {
        self.task_timeout = timeout;
        self
    }

    /// Bound on tool invocations in flight. Values below 1 are clamped to 1.
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Tokens reserved per in-flight task before dispatch.
    pub fn with_token_lease(mut self, lease: u64) -> Self {
        self.token_lease = Some(lease.max(1));
        self
    }

    pub fn with_max_iterations(mut self, iterations: usize) -> Self {
        self.max_iterations = iterations.max(1);
        self
    }

    /// Wire independent verification directly into the loop.
    pub fn with_verifier(mut self, verifier: Arc<dyn CandidateVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Outbound request pacing, enforced before every adapter invocation.
    pub fn with_rate_limit(mut self, per_second: Option<f64>) -> Self {
        self.requests_per_second = per_second;
        self
    }

    pub fn with_skills(mut self, skills: SkillSet) -> Self {
        self.skills = skills;
        self
    }

    /// Adapters that run in the discovery phase. Their findings become
    /// `endpoints` rows, not attempts.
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

    /// Closed loop: discover, plan, claim, execute, verify. Stops when an
    /// iteration produces no new work, the budget blocks dispatch, or the
    /// iteration bound is reached.
    pub async fn run(
        &self,
        planner: &dyn Planner,
        scope: &Scope,
        enabled_tools: &[String],
    ) -> Result<EngagementSummary, HarnessError> {
        let mut summary = EngagementSummary::default();
        let lease = self.token_lease.unwrap_or_else(|| {
            let limit = self.budget.max_tokens.unwrap_or(0);
            (limit / self.max_concurrency as u64).max(1)
        });
        let tokens = TokenLedger::new(self.budget.max_tokens, lease);
        // Planner tokens are already spent; charge them before dispatch.
        if planner.tokens_used() > 0 {
            tokens
                .spent
                .fetch_add(planner.tokens_used(), Ordering::SeqCst);
        }
        let mut invocations: u64 = 0;
        let mut claimed: HashSet<String> = HashSet::new();
        let mut skipped: HashSet<String> = HashSet::new();

        // Wildcard scopes are expanded once: live hosts join the planning
        // targets, the `*.example.com` patterns themselves never do.
        let mut plan_scope = scope.clone();
        for iteration in 0..self.max_iterations {
            if iteration == 0 {
                for target in self.discover_wildcards(scope, &mut summary).await {
                    if !plan_scope.targets.contains(&target) {
                        plan_scope.targets.push(target);
                    }
                }
                plan_scope.targets.retain(|target| !target.contains('*'));
            }
            self.discover(scope, &mut summary).await;

            let surface = self.ledger.attack_surface().await?;
            let hypotheses = planner.plan(&plan_scope, &surface, &self.skills).await?;
            summary.hypotheses = summary.hypotheses.max(hypotheses.len());
            summary.iterations = iteration + 1;

            let mut queue: Vec<Hypothesis> = Vec::new();
            for hypothesis in hypotheses {
                let key = hypothesis.dedupe_key();
                let known =
                    !claimed.insert(key.clone()) || self.ledger.hypothesis_seen(&key).await?;
                if known {
                    // Dedup is counted against the first plan of the run; later
                    // iterations intentionally re-see handled hypotheses.
                    if iteration == 0 && skipped.insert(key.clone()) {
                        summary.skipped_duplicates += 1;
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
                break;
            }

            queue.sort_by(|a, b| b.priority.total_cmp(&a.priority));
            let (ran, blocked) = self
                .dispatch(
                    queue,
                    enabled_tools,
                    &tokens,
                    &mut invocations,
                    &mut summary,
                    &plan_scope,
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

        Ok(summary)
    }

    /// Run configured discovery adapters and persist compact endpoint rows.
    async fn discover(&self, scope: &Scope, summary: &mut EngagementSummary) {
        for name in &self.discovery_tools {
            let Some(tool) = self.registry.get(name) else {
                continue;
            };
            for target in &scope.targets {
                if target.contains('*') {
                    // Expanded by `discover_wildcards`; a pattern is not a URL.
                    continue;
                }
                if let Err(err) = scope::guard_in(target, tool.capabilities().mode, scope) {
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

    /// Expand `*.example.com` scopes: ask configured recon adapters first, then
    /// fall back to native HTTP(S) probing of the apex and any host those
    /// adapters reported. Every live base URL, its status code and its tech
    /// fingerprint is persisted, so the planner sees real hosts.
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
                if let Err(err) = scope::guard_in(&base, ToolMode::Passive, scope) {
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

    /// Execute the queue concurrently, bounded by `max_concurrency` and by the
    /// token lease. Returns how many tasks actually ran.
    async fn dispatch(
        &self,
        queue: Vec<Hypothesis>,
        enabled_tools: &[String],
        tokens: &TokenLedger,
        invocations: &mut u64,
        summary: &mut EngagementSummary,
        plan_scope: &Scope,
    ) -> Result<(usize, bool), HarnessError> {
        let permits = Arc::new(Semaphore::new(self.max_concurrency));
        let rate = Arc::new(crate::scope::HostRateLimiter::new(self.requests_per_second));
        let mut agents = JoinSet::new();
        let mut queue = queue.into_iter().peekable();
        let mut ran = 0usize;

        loop {
            while agents.len() < self.max_concurrency {
                let Some(_) = queue.peek() else { break };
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

                // Claim the dedupe key before dispatch, so a concurrent run
                // cannot start the same tuple.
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

                agents.spawn(async move {
                    let Ok(_permit) = permits.acquire_owned().await else {
                        return TaskOutcome::Error { invoked: false };
                    };
                    run_hypothesis(registry, ledger, agent_id, env, hypothesis).await
                });
            }

            let Some(joined) = agents.join_next().await else {
                break;
            };
            match joined {
                Ok(TaskOutcome::Attempted {
                    candidate,
                    confirmed,
                    discarded,
                    cost_tokens,
                }) => {
                    summary.attempted += 1;
                    tokens.settle(cost_tokens);
                    if candidate {
                        summary.candidates += 1;
                    }
                    if confirmed {
                        summary.confirmed += 1;
                        summary.candidates += 1;
                    }
                    if discarded {
                        summary.discarded += 1;
                        summary.candidates += 1;
                    }
                }
                Ok(TaskOutcome::Error { invoked }) => {
                    summary.errors += 1;
                    tokens.refund();
                    if !invoked {
                        *invocations = invocations.saturating_sub(1);
                    }
                }
                Err(err) => {
                    summary.errors += 1;
                    tokens.refund();
                    tracing::warn!(%err, "agent task failed");
                }
            }
        }

        // Work left in the queue after the loop means a cap stopped dispatch.
        let blocked = queue.peek().is_some();
        Ok((ran, blocked))
    }
}

/// `https://host[:port]/x` -> `https://host[:port]`; bare host is kept as a host.
fn base_url_of(location: &str) -> Option<String> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let url = url_like(trimmed)?;
        return Some(url);
    }
    let host = trimmed.split(['/', '?']).next()?;
    (!host.is_empty()).then(|| host.to_string())
}

fn url_like(location: &str) -> Option<String> {
    let after_scheme = location.split_once("://")?;
    let rest = after_scheme.1;
    let host = rest.split(['/', '?', '#']).next()?;
    if host.is_empty() {
        return None;
    }
    Some(format!("{}://{host}", after_scheme.0))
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

/// Everything one task needs from its supervisor, cloned once per dispatch.
struct RunEnv {
    task_timeout: Duration,
    enabled: Vec<String>,
    verifier: Option<Arc<dyn CandidateVerifier>>,
    rate: Arc<crate::scope::HostRateLimiter>,
    scope: Scope,
}

/// One agent's work: pick an adapter, enforce policy, invoke, record, verify.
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
            tracing::warn!(target = %hypothesis.target, %err, "no adapter for hypothesis");
            return TaskOutcome::Error { invoked: false };
        }
    };

    let mode = tool.capabilities().mode;
    if let Err(err) = scope::guard_in(&hypothesis.target, mode, &env.scope) {
        tracing::warn!(
            target = %hypothesis.target,
            tool = %tool.name(),
            %err,
            "refusing to run: out of lab scope"
        );
        return TaskOutcome::Error { invoked: false };
    }
    if let Err(err) = scope::guard_method(&hypothesis.method) {
        tracing::warn!(
            target = %hypothesis.target,
            method = %hypothesis.method,
            %err,
            "refusing to run: destructive method blocked"
        );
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
            let mut result = if output.looks_positive() {
                AttemptResult::FoundCandidate
            } else {
                AttemptResult::Tried
            };
            let mut verify_target = hypothesis.clone();
            if let Some(finding) = output.findings.first() {
                verify_target.location = if finding.location.starts_with('/') {
                    format!(
                        "{}{}",
                        hypothesis.target.trim_end_matches('/'),
                        finding.location
                    )
                } else {
                    finding.location.clone()
                };
            }
            let entry = LedgerEntry::new(
                if result == AttemptResult::FoundCandidate {
                    verify_target.location.clone()
                } else {
                    location
                },
                hypothesis.class,
                hypothesis.technique.clone(),
                agent_id,
                result,
                output.cost_tokens,
            )
            .with_duration(duration_ms);
            if let Err(err) = ledger.record(&entry).await {
                tracing::warn!(%err, "failed to record ledger entry");
                return TaskOutcome::Error { invoked: true };
            }

            let mut confirmed = false;
            let mut discarded = false;
            if result == AttemptResult::FoundCandidate {
                if let Some(verifier) = &env.verifier {
                    match verifier.verify(&verify_target).await {
                        Ok(Some(proof)) => {
                            let outcome = if proof.confirmed {
                                AttemptResult::Confirmed
                            } else {
                                AttemptResult::Discarded
                            };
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
                                result = outcome;
                                confirmed = proof.confirmed;
                                discarded = !proof.confirmed;
                                let _ = ledger
                                    .set_hypothesis_status(
                                        &hypothesis.dedupe_key(),
                                        outcome.as_str(),
                                    )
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
                if result == AttemptResult::FoundCandidate {
                    tracing::info!(
                        tool = %tool.name(),
                        findings = output.findings.len(),
                        "candidate queued for verification"
                    );
                }
            }

            TaskOutcome::Attempted {
                candidate: result == AttemptResult::FoundCandidate,
                confirmed,
                discarded,
                cost_tokens: output.cost_tokens,
            }
        }
        Ok(Err(err)) => {
            tracing::warn!(tool = %tool.name(), %err, "tool invocation failed");
            TaskOutcome::Error { invoked: true }
        }
        Err(_elapsed) => {
            tracing::warn!(
                tool = %tool.name(),
                timeout_secs = env.task_timeout.as_secs(),
                "tool invocation timed out"
            );
            TaskOutcome::Error { invoked: true }
        }
    }
}

/// Compile-time reminder that the trait stays object-safe: agents hold `dyn SecurityTool`.
#[allow(dead_code)]
fn assert_object_safe(tool: &dyn SecurityTool) -> ToolMode {
    tool.capabilities().mode
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
