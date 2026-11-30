use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use harness_core::ledger::Ledger;
use harness_core::orchestrator::{Hypothesis, Orchestrator, Planner, ToolRegistry};
use harness_core::scope::Scope;
use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};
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

/// A passive tool that records how many invocations overlap in time.
struct SlowTool {
    name: String,
    delay: Duration,
    in_flight: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

#[async_trait]
impl SecurityTool for SlowTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: VulnClass::ALL.to_vec(),
            mode: ToolMode::Passive,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);

        Ok(ToolOutput::new(
            self.name.clone(),
            task.target,
            vec![Finding::new(
                task.vuln_class,
                "/",
                "mock evidence: slow probe returned the document",
                0.4,
            )],
        ))
    }
}

const TARGETS: [&str; 2] = ["http://127.0.0.1:3000", "http://127.0.0.1:3001"];
const CLASSES: [VulnClass; 3] = [VulnClass::Recon, VulnClass::Idor, VulnClass::Xss];

fn slow_registry(in_flight: Arc<AtomicUsize>, peak: Arc<AtomicUsize>) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    registry.register(Arc::new(SlowTool {
        name: "slow".to_string(),
        delay: Duration::from_millis(75),
        in_flight,
        peak,
    }));
    registry
}

#[tokio::test]
async fn five_plus_hypotheses_run_concurrently_without_duplicate_rows() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(
        slow_registry(Arc::clone(&in_flight), Arc::clone(&peak)),
        ledger,
        "agent-1",
    )
    .with_max_concurrency(8);

    // Six distinct (target, class) pairs, the same pair twice, and one extra
    // pair that only exists through the duplicate target/class.
    let mut hypotheses = Vec::new();
    for target in TARGETS {
        for class in CLASSES {
            hypotheses.push(Hypothesis::new(
                target,
                class,
                "slow probe",
                0.5,
                "day 2 concurrency test",
            ));
        }
    }
    hypotheses.push(Hypothesis::new(
        TARGETS[0],
        VulnClass::Recon,
        "duplicate technique",
        0.9,
        "must be claimed once",
    ));

    let planner = FixedPlanner { hypotheses };
    let scope = Scope::new(TARGETS.iter().map(|target| target.to_string()).collect());
    let summary = orchestrator
        .run(&planner, &scope, &["slow".to_string()])
        .await
        .expect("run");

    assert!(summary.hypotheses >= 7, "planner produced 5+ hypotheses");
    assert_eq!(summary.attempted, 6);
    assert_eq!(summary.skipped_duplicates, 1);
    assert_eq!(summary.errors, 0);
    assert_eq!(orchestrator.ledger().len().await.unwrap(), 6);

    let entries = orchestrator.ledger().entries().await.unwrap();
    let pairs: HashSet<(String, VulnClass)> = entries
        .iter()
        .map(|entry| (entry.endpoint_or_target.clone(), entry.hypothesis))
        .collect();
    assert_eq!(
        pairs.len(),
        entries.len(),
        "no duplicate (target, class) rows"
    );

    assert!(
        peak.load(Ordering::SeqCst) >= 2,
        "agents overlapped instead of running one at a time"
    );
}

#[tokio::test]
async fn concurrency_is_bounded_by_the_semaphore() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let ledger = Ledger::in_memory().await.expect("ledger");
    let orchestrator = Orchestrator::new(
        slow_registry(Arc::clone(&in_flight), Arc::clone(&peak)),
        ledger,
        "agent-1",
    )
    .with_max_concurrency(2);

    let hypotheses = CLASSES
        .iter()
        .map(|class| Hypothesis::new(TARGETS[0], *class, "slow probe", 0.5, ""))
        .collect();
    let summary = orchestrator
        .run(
            &FixedPlanner { hypotheses },
            &Scope::new(vec![TARGETS[0].to_string()]),
            &["slow".to_string()],
        )
        .await
        .expect("run");

    assert_eq!(summary.attempted, 3);
    assert!(
        peak.load(Ordering::SeqCst) <= 2,
        "semaphore allowed more than max_concurrency invocations"
    );
}
