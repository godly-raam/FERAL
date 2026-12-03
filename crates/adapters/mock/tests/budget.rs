use std::sync::Arc;

use async_trait::async_trait;
use harness_adapters_mock::MockTool;
use harness_core::ledger::Ledger;
use harness_core::orchestrator::{Budget, Hypothesis, Orchestrator, Planner, ToolRegistry};
use harness_core::scope::Scope;
use harness_core::tool::{Finding, VulnClass};
use harness_core::HarnessError;

struct FixedPlanner {
    hypotheses: Vec<Hypothesis>,
}

#[async_trait]
impl Planner for FixedPlanner {
    async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, HarnessError> {
        Ok(self.hypotheses.clone())
    }
}

const TARGETS: [&str; 5] = [
    "http://127.0.0.1:3000",
    "http://127.0.0.1:3001",
    "http://127.0.0.1:3002",
    "http://127.0.0.1:3003",
    "http://127.0.0.1:3004",
];

fn planner() -> FixedPlanner {
    FixedPlanner {
        hypotheses: TARGETS
            .iter()
            .map(|target| Hypothesis::new(*target, VulnClass::Recon, "budget probe", 0.5, ""))
            .collect(),
    }
}

fn registry(cost_tokens: u64) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    registry.register(Arc::new(
        MockTool::passive("mock")
            .with_finding(Finding::new(
                VulnClass::Recon,
                "/",
                "mock evidence: recon probe returned the document",
                0.2,
            ))
            .with_cost(cost_tokens),
    ));
    registry
}

fn scope() -> Scope {
    Scope::new(TARGETS.iter().map(|target| target.to_string()).collect())
}

#[tokio::test]
async fn token_cap_halts_before_the_next_step() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(registry(60), ledger, "agent-1")
        .with_max_concurrency(1)
        .with_budget(Budget {
            max_tokens: Some(100),
            max_tool_invocations: None,
        });

    let summary = orchestrator
        .run(&planner(), &scope(), &["mock".to_string()])
        .await
        .expect("run");

    // 0 -> 60 -> 120; the third dispatch is refused even though 5 were queued.
    assert_eq!(summary.attempted, 2);
    assert!(summary.budget_halted, "run should stop at the token cap");
    assert_eq!(orchestrator.ledger().len().await.unwrap(), 2);
}

#[tokio::test]
async fn invocation_cap_halts_and_keeps_partial_results() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(registry(0), ledger, "agent-1")
        .with_max_concurrency(1)
        .with_budget(Budget {
            max_tokens: None,
            max_tool_invocations: Some(2),
        });

    let summary = orchestrator
        .run(&planner(), &scope(), &["mock".to_string()])
        .await
        .expect("run");

    assert_eq!(summary.attempted, 2);
    assert_eq!(summary.hypotheses, 5);
    assert!(summary.budget_halted);
}

#[tokio::test]
async fn token_lease_bounds_concurrent_dispatch() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    // Steps run concurrently, but each one reserves a 50-token lease before
    // dispatch. Two leases fit the 100-token cap; the third cannot reserve and
    // the run halts instead of overspending.
    let orchestrator = Orchestrator::new(registry(60), ledger, "agent-1")
        .with_max_concurrency(4)
        .with_token_lease(50)
        .with_budget(Budget {
            max_tokens: Some(100),
            max_tool_invocations: None,
        });

    let summary = orchestrator
        .run(&planner(), &scope(), &["mock".to_string()])
        .await
        .expect("run");

    assert_eq!(summary.attempted, 2);
    assert!(summary.budget_halted);
    assert_eq!(orchestrator.ledger().len().await.unwrap(), 2);
}

#[tokio::test]
async fn rejected_steps_refund_their_reserved_invocation() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    // No adapters are registered, so every step fails before invoking a tool.
    // Its reserved invocation must be refunded or a cap of 1 would halt the
    // run after the first rejection and hide the remaining failures.
    let orchestrator = Orchestrator::new(ToolRegistry::new(), ledger, "agent-1")
        .with_max_concurrency(2)
        .with_budget(Budget {
            max_tokens: None,
            max_tool_invocations: Some(1),
        });

    let summary = orchestrator
        .run(&planner(), &scope(), &["mock".to_string()])
        .await
        .expect("run");

    assert_eq!(summary.attempted, 0);
    assert_eq!(summary.errors, 5);
    assert!(
        !summary.budget_halted,
        "refunded invocations must not count against the cap"
    );
}

#[tokio::test]
async fn no_budget_runs_every_hypothesis() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(registry(10), ledger, "agent-1").with_max_concurrency(1);

    let summary = orchestrator
        .run(&planner(), &scope(), &["mock".to_string()])
        .await
        .expect("run");

    assert_eq!(summary.attempted, 5);
    assert!(!summary.budget_halted);
}
