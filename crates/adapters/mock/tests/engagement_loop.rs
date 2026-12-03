use std::sync::Arc;

use harness_adapters_mock::MockTool;
use harness_core::ledger::{AttemptResult, Ledger};
use harness_core::orchestrator::{MockPlanner, Orchestrator, ToolRegistry};
use harness_core::scope::Scope;
use harness_core::tool::{Finding, VulnClass};

fn registry_with(tool: MockTool) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    registry.register(Arc::new(tool));
    registry
}

fn scope(target: &str) -> Scope {
    Scope::new(vec![target.to_string()])
}

fn idor_tool() -> MockTool {
    MockTool::passive("mock").with_finding(Finding::new(
        VulnClass::Idor,
        "/api/orders/1",
        "mock evidence: sequential id returned another user's order",
        0.6,
    ))
}

#[tokio::test]
async fn mock_engagement_writes_candidate_to_ledger() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator =
        Orchestrator::new(registry_with(MockTool::passive("mock")), ledger, "agent-1");

    let summary = orchestrator
        .run(
            &MockPlanner::new(1),
            &scope("http://127.0.0.1:3000"),
            &["mock".to_string()],
        )
        .await
        .expect("run");

    assert_eq!(summary.hypotheses, 1);
    assert_eq!(summary.attempted, 1);
    assert_eq!(summary.errors, 0);
    assert_eq!(summary.candidates, 0);
    assert_eq!(orchestrator.ledger().len().await.unwrap(), 1);

    let entries = orchestrator.ledger().entries().await.unwrap();
    assert_eq!(entries[0].agent_id, "agent-1");
    assert_eq!(entries[0].hypothesis, VulnClass::Recon);
    assert_eq!(entries[0].result, AttemptResult::Tried);
}

#[tokio::test]
async fn positive_output_becomes_a_candidate() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(registry_with(idor_tool()), ledger, "agent-1");

    let summary = orchestrator
        .run(
            &MockPlanner::new(1),
            &scope("http://127.0.0.1:3000"),
            &["mock".to_string()],
        )
        .await
        .expect("run");

    assert_eq!(summary.attempted, 1);
    assert_eq!(summary.candidates, 1);

    let entries = orchestrator.ledger().entries().await.unwrap();
    assert_eq!(entries[0].result, AttemptResult::FoundCandidate);
}

#[tokio::test]
async fn second_run_dedups_against_the_ledger() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(registry_with(idor_tool()), ledger, "agent-1");
    let enabled = ["mock".to_string()];
    let scope = scope("http://127.0.0.1:3000");

    orchestrator
        .run(&MockPlanner::new(1), &scope, &enabled)
        .await
        .expect("first run");
    let second = orchestrator
        .run(&MockPlanner::new(1), &scope, &enabled)
        .await
        .expect("second run");

    assert_eq!(second.attempted, 0);
    assert_eq!(second.skipped_duplicates, 1);
    assert_eq!(orchestrator.ledger().len().await.unwrap(), 1);
}

#[tokio::test]
async fn active_tool_requires_a_public_target_to_be_explicitly_scoped() {
    // Explicitly named public host: the engagement asked for it, so it runs.
    let orchestrator = Orchestrator::new(
        registry_with(MockTool::active("mock-active")),
        Ledger::in_memory().await.expect("ledger"),
        "agent-1",
    );
    let summary = orchestrator
        .run(
            &MockPlanner::new(1),
            &scope("https://example.com"),
            &["mock-active".to_string()],
        )
        .await
        .expect("run");
    assert_eq!(summary.errors, 0);
    assert_eq!(summary.attempted, 1);

    // The same host excluded by policy is refused before the adapter runs.
    let orchestrator = Orchestrator::new(
        registry_with(MockTool::active("mock-active")),
        Ledger::in_memory().await.expect("ledger"),
        "agent-1",
    );
    let summary = orchestrator
        .run(
            &MockPlanner::new(1),
            &Scope::new(vec!["https://example.com".to_string()])
                .with_exclude(vec!["example.com".to_string()]),
            &["mock-active".to_string()],
        )
        .await
        .expect("run");
    assert_eq!(summary.attempted, 0);
    assert_eq!(summary.errors, 1);
    assert_eq!(orchestrator.ledger().len().await.unwrap(), 0);
}

#[tokio::test]
async fn failing_tool_is_counted_and_not_recorded() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(
        registry_with(MockTool::passive("mock").failing("boom")),
        ledger,
        "agent-1",
    );

    let summary = orchestrator
        .run(
            &MockPlanner::new(1),
            &scope("http://127.0.0.1:3000"),
            &["mock".to_string()],
        )
        .await
        .expect("run");

    assert_eq!(summary.errors, 1);
    assert_eq!(summary.attempted, 0);
    assert_eq!(orchestrator.ledger().len().await.unwrap(), 0);
}
