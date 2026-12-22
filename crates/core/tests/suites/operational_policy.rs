use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use feral_core::config::{PacingConfig, SideEffectMode, SideEffectsConfig};
use feral_core::ledger::{AttemptResult, Ledger};
use feral_core::orchestrator::{Hypothesis, Orchestrator, Planner, ToolRegistry};
use feral_core::scope::{
    guard_request_in, HostRateLimiter, Scope, SideEffectMode as PolicyMode, SideEffectPolicy,
};
use feral_core::tool::{
    SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};
use feral_core::FeralError;
use serde_json::json;

fn host() -> &'static str {
    "http://127.0.0.1:3000"
}

fn scope() -> Scope {
    Scope::new(vec![host().to_string()])
}

#[test]
fn broadcast_is_blocked_in_scope_until_explicitly_allowed() {
    let scope = scope();
    let target = format!("{}/api/notifications/broadcast", host());
    let err = guard_request_in(&target, "POST", &scope, Some(&json!({"message": "hi"})))
        .expect_err("broadcast must be blocked");
    assert!(
        err.to_string().contains("side_effect_policy_blocked"),
        "got {err}"
    );
    assert!(guard_request_in(&target, "GET", &scope, None).is_ok());
    assert!(guard_request_in(&format!("{}/api/notes", host()), "POST", &scope, None).is_ok());

    let allowed = scope.clone().with_side_effects(SideEffectPolicy {
        mode: PolicyMode::Block,
        allow_patterns: vec!["/api/notifications/broadcast".to_string()],
        allow_single_recipient: false,
        allowed_recipient_domains: Vec::new(),
    });
    assert!(guard_request_in(&target, "POST", &allowed, None).is_ok());

    let single = scope.clone().with_side_effects(SideEffectPolicy {
        mode: PolicyMode::Block,
        allow_patterns: Vec::new(),
        allow_single_recipient: true,
        allowed_recipient_domains: Vec::new(),
    });
    let send = format!("{}/api/emails/send", host());
    assert!(guard_request_in(
        &send,
        "POST",
        &single,
        Some(&json!({"to": "one@example.test", "subject": "hello"}))
    )
    .is_ok());
    assert!(guard_request_in(
        &send,
        "POST",
        &single,
        Some(&json!({"to": ["one@example.test", "two@example.test"]}))
    )
    .is_err());
    assert!(guard_request_in(
        &target,
        "POST",
        &single,
        Some(&json!({"to": "one@example.test"}))
    )
    .is_err());

    let defaults = SideEffectsConfig::default();
    assert_eq!(defaults.mode, SideEffectMode::Block);
    assert!(!defaults.allow_single_recipient);
    let parsed: PacingConfig = toml::from_str(
        "max_rps = 2.5\nmax_concurrent_per_host = 2\nmax_consecutive_auth_failures = 3\nmax_campaign_requests = 40\n",
    )
    .expect("pacing toml");
    assert_eq!(parsed.max_rps, Some(2.5));
    assert_eq!(parsed.max_consecutive_auth_failures, Some(3));
    assert_eq!(parsed.rate_per_second(Some(9.0)), Some(2.5));
}

struct BroadcastPlanner;

#[async_trait]
impl Planner for BroadcastPlanner {
    async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
        Ok(vec![Hypothesis::new(
            host(),
            VulnClass::Recon,
            "attempt a broadcast notification",
            0.9,
            "planner should be stopped by the policy gate",
        )
        .with_request(
            "POST",
            "/api/notifications/broadcast",
            None,
            "anon",
        )])
    }
}

struct CountingTool {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SecurityTool for CountingTool {
    fn name(&self) -> &str {
        "probe"
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: vec![VulnClass::Recon],
            mode: ToolMode::Passive,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::new("probe", task.target, Vec::new()))
    }
}

#[tokio::test]
async fn orchestrator_records_side_effect_rejection_for_creative_explorer() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let calls = Arc::new(AtomicUsize::new(0));
    let mut registry = ToolRegistry::new();
    registry.register(Arc::new(CountingTool {
        calls: Arc::clone(&calls),
    }));
    let orchestrator = Orchestrator::new(registry, ledger.clone(), "agent-1");
    let summary = orchestrator
        .run(&BroadcastPlanner, &scope(), &["probe".to_string()])
        .await
        .expect("run");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(summary.rejected, 1);
    assert_eq!(summary.errors, 0);
    let entries = ledger.entries().await.expect("entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].result, AttemptResult::Rejected);
    let proofs = ledger.proofs().await.expect("proofs");
    assert!(proofs
        .iter()
        .any(|proof| proof.evidence.contains("side_effect_policy_blocked")));
    let surface = ledger.attack_surface().await.expect("surface");
    assert!(surface
        .rejection_deltas
        .iter()
        .any(|delta| delta.contains("side_effect_policy_blocked")));
}

#[tokio::test]
async fn pacing_circuit_breaker_and_campaign_cap_block_requests() {
    let limiter = HostRateLimiter::new(None).with_pacing_limits(None, Some(2), None);
    let key = "https://target.example/api/login";
    assert!(limiter.acquire_permit(key).await.is_ok());
    limiter.record_failure(key);
    limiter.record_failure(key);
    let err = limiter
        .acquire_permit(key)
        .await
        .err()
        .expect("circuit breaker must open");
    assert!(err.contains("circuit_breaker_open"), "got {err}");
    limiter.record_circuit_success(key);
    assert!(limiter.acquire_permit(key).await.is_ok());

    let capped = HostRateLimiter::new(None).with_pacing_limits(None, None, Some(1));
    assert!(capped
        .acquire_permit("https://target.example/a")
        .await
        .is_ok());
    let err = capped
        .acquire_permit("https://target.example/b")
        .await
        .err()
        .expect("campaign cap must trip");
    assert!(err.contains("campaign_request_cap_reached"), "got {err}");
}
