//! Planning and the agent loop. All tool interaction goes through the registry,
//! so no adapter name is ever hardcoded here.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use async_trait::async_trait;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::HarnessError;
use crate::ledger::{AttemptResult, Ledger, LedgerEntry};
use crate::scope::{self, Scope};
use crate::tool::{SecurityTool, ToolCapabilities, ToolMode, ToolTask, VulnClass};

/// A bounded, ranked unit of work produced by the planner.
#[derive(Debug, Clone, PartialEq)]
pub struct Hypothesis {
    pub target: String,
    pub class: VulnClass,
    pub technique: String,
    pub priority: f32,
    pub rationale: String,
}

impl Hypothesis {
    pub fn new(
        target: impl Into<String>,
        class: VulnClass,
        technique: impl Into<String>,
        priority: f32,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            target: target.into(),
            class,
            technique: technique.into(),
            priority,
            rationale: rationale.into(),
        }
    }
}

#[async_trait]
pub trait Planner: Send + Sync {
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, HarnessError>;

    /// Tokens this planner has spent so far. The orchestrator charges them to
    /// the engagement budget before each step.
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EngagementSummary {
    pub hypotheses: usize,
    pub attempted: usize,
    pub candidates: usize,
    pub skipped_duplicates: usize,
    pub errors: usize,
    /// True when a cap stopped the run early; the summary is partial.
    pub budget_halted: bool,
}

impl EngagementSummary {
    pub fn report(&self, engagement: &str, ledger_entries: i64) {
        println!("engagement:        {engagement}");
        println!("hypotheses:        {}", self.hypotheses);
        println!("attempted:         {}", self.attempted);
        println!("candidates:        {}", self.candidates);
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
        cost_tokens: u64,
    },
    /// `invoked` is false when the step never reached the adapter (no adapter,
    /// out-of-scope target); its reserved tool invocation is refunded.
    Error {
        invoked: bool,
    },
}

/// Default number of agents that may run tool invocations at the same time.
pub const DEFAULT_MAX_CONCURRENCY: usize = 8;

pub struct Orchestrator {
    registry: Arc<ToolRegistry>,
    ledger: Ledger,
    agent_id: String,
    task_timeout: Duration,
    max_concurrency: usize,
    budget: Budget,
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

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn registry(&self) -> &ToolRegistry {
        &self.registry
    }

    /// Plan, claim each distinct `(target, vuln_class)` once, then run the
    /// claimed work concurrently, skipping anything already in the ledger.
    pub async fn run(
        &self,
        planner: &dyn Planner,
        scope: &Scope,
        enabled_tools: &[String],
    ) -> Result<EngagementSummary, HarnessError> {
        let mut hypotheses = planner.decompose(scope).await?;
        hypotheses.sort_by(|a, b| b.priority.total_cmp(&a.priority));

        let mut summary = EngagementSummary {
            hypotheses: hypotheses.len(),
            ..EngagementSummary::default()
        };

        // Claim pass: one attempt per (target, vuln_class). Claiming before
        // dispatch is what keeps two concurrent agents from racing the same pair.
        let mut claimed: HashSet<(String, VulnClass)> = HashSet::new();
        let mut queue = Vec::new();
        for hypothesis in hypotheses {
            let key = (hypothesis.target.clone(), hypothesis.class);
            if !claimed.insert(key) {
                summary.skipped_duplicates += 1;
                tracing::info!(
                    target = %hypothesis.target,
                    class = %hypothesis.class,
                    "skipping: duplicate hypothesis in this plan"
                );
                continue;
            }

            if self
                .ledger
                .already_tried(&hypothesis.target, hypothesis.class)
                .await?
            {
                summary.skipped_duplicates += 1;
                tracing::info!(
                    target = %hypothesis.target,
                    class = %hypothesis.class,
                    "skipping: already recorded in ledger"
                );
                continue;
            }

            queue.push(hypothesis);
        }

        // A token cap serializes steps: a step's token cost is only known when
        // it completes, so concurrent steps could overspend the cap before the
        // next check. Invocation caps stay concurrent because they are exact.
        let concurrency = if self.budget.max_tokens.is_some() {
            1
        } else {
            self.max_concurrency
        };
        let permits = Arc::new(Semaphore::new(concurrency));
        let mut agents = JoinSet::new();

        // Pre-commit accounting: a tool invocation is reserved at dispatch and
        // refunded if the step never reaches an adapter. Tokens settle when the
        // step completes; a token-capped run is serialized so every check sees
        // the full settled spend and cannot overshoot.
        let mut tokens_spent = planner.tokens_used();
        let mut invocations: u64 = 0;
        let mut queue = queue.into_iter().peekable();

        loop {
            // Fill the in-flight window, but stop dispatching as soon as the
            // budget is exhausted.
            while agents.len() < concurrency {
                let Some(_) = queue.peek() else { break };
                if self.budget.exhausted(tokens_spent, invocations) {
                    break;
                }
                let hypothesis = queue.next().expect("peeked hypothesis");
                invocations += 1;

                let registry = Arc::clone(&self.registry);
                let ledger = self.ledger.clone();
                let agent_id = self.agent_id.clone();
                let task_timeout = self.task_timeout;
                let enabled = enabled_tools.to_vec();
                let permits = Arc::clone(&permits);

                agents.spawn(async move {
                    // Acquire inside the task so at most `concurrency` agents
                    // are ever invoking tools at once.
                    let Ok(_permit) = permits.acquire_owned().await else {
                        return TaskOutcome::Error { invoked: false };
                    };
                    run_hypothesis(
                        registry,
                        ledger,
                        agent_id,
                        task_timeout,
                        enabled,
                        hypothesis,
                    )
                    .await
                });
            }

            if agents.is_empty() {
                // Nothing in flight: either the queue is drained or the budget
                // blocks the next step. Refunds have already been applied, so
                // this is a final halt rather than a premature one.
                if queue.peek().is_some() && self.budget.exhausted(tokens_spent, invocations) {
                    summary.budget_halted = true;
                    tracing::warn!(
                        tokens_used = tokens_spent,
                        tool_invocations = invocations,
                        "budget cap reached; halting before the next step"
                    );
                }
                break;
            }

            let Some(joined) = agents.join_next().await else {
                break;
            };
            match joined {
                Ok(TaskOutcome::Attempted {
                    candidate,
                    cost_tokens,
                }) => {
                    summary.attempted += 1;
                    tokens_spent += cost_tokens;
                    if candidate {
                        summary.candidates += 1;
                    }
                }
                Ok(TaskOutcome::Error { invoked }) => {
                    summary.errors += 1;
                    if !invoked {
                        invocations = invocations.saturating_sub(1);
                    }
                }
                Err(err) => {
                    summary.errors += 1;
                    tracing::warn!(%err, "agent task failed");
                }
            }
        }

        Ok(summary)
    }
}

/// One agent's work: pick an adapter, enforce the scope guard, invoke, record.
async fn run_hypothesis(
    registry: Arc<ToolRegistry>,
    ledger: Ledger,
    agent_id: String,
    task_timeout: Duration,
    enabled: Vec<String>,
    hypothesis: Hypothesis,
) -> TaskOutcome {
    let tool = match registry.select(hypothesis.class, &enabled) {
        Ok(tool) => tool,
        Err(err) => {
            tracing::warn!(target = %hypothesis.target, %err, "no adapter for hypothesis");
            return TaskOutcome::Error { invoked: false };
        }
    };

    let mode = tool.capabilities().mode;
    if let Err(err) = scope::guard(&hypothesis.target, mode) {
        tracing::warn!(
            target = %hypothesis.target,
            tool = %tool.name(),
            %err,
            "refusing to run: out of lab scope"
        );
        return TaskOutcome::Error { invoked: false };
    }

    let task = ToolTask::new(
        hypothesis.target.clone(),
        hypothesis.class,
        hypothesis.technique.clone(),
    );

    let started = std::time::Instant::now();
    match tokio::time::timeout(task_timeout, tool.invoke(task)).await {
        Ok(Ok(output)) => {
            let duration_ms = started.elapsed().as_millis() as u64;
            let result = if output.looks_positive() {
                AttemptResult::FoundCandidate
            } else {
                AttemptResult::Tried
            };
            let entry = LedgerEntry::new(
                hypothesis.target,
                hypothesis.class,
                hypothesis.technique,
                agent_id,
                result,
                output.cost_tokens,
            )
            .with_duration(duration_ms);
            if let Err(err) = ledger.record(&entry).await {
                tracing::warn!(%err, "failed to record ledger entry");
                return TaskOutcome::Error { invoked: true };
            }

            if result == AttemptResult::FoundCandidate {
                tracing::info!(
                    tool = %tool.name(),
                    findings = output.findings.len(),
                    "candidate queued for verification"
                );
            }
            TaskOutcome::Attempted {
                candidate: result == AttemptResult::FoundCandidate,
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
                timeout_secs = task_timeout.as_secs(),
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
