use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use feral_core::config::{BudgetConfig, EngagementConfig, ModelPriceConfig};
use feral_core::ledger::{Ledger, LlmSpendRecord};
use feral_core::planner::{LlmCompletion, LlmProvider, LlmRequest, LlmUsage};
use feral_core::spend::{BudgetedProvider, SpendBudget};
use feral_core::FeralError;
use serde_json::json;

struct PricedMock {
    model: String,
    usage: LlmUsage,
    calls: Arc<AtomicUsize>,
    delay_ms: u64,
}

#[async_trait]
impl LlmProvider for PricedMock {
    fn name(&self) -> &str {
        "priced_mock"
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    async fn complete(&self, _request: LlmRequest) -> Result<LlmCompletion, FeralError> {
        if self.delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(LlmCompletion {
            tool_input: Some(json!({ "ok": true })),
            ..LlmCompletion::default()
        }
        .with_usage(self.usage))
    }
}

fn request(user: &str, max_tokens: u32) -> LlmRequest {
    LlmRequest {
        system: "budget test system prompt".to_string(),
        user: user.to_string(),
        tool_name: "budget_tool".to_string(),
        tool_description: "budget test tool".to_string(),
        tool_schema: json!({
            "type": "object",
            "properties": { "ok": { "type": "boolean" } }
        }),
        max_tokens,
        temperature: Some(0.0),
    }
}

fn budget_config(
    max_cost_usd: Option<f64>,
    model: &str,
    input_per_mtok: f64,
    output_per_mtok: f64,
    cached_input_per_mtok: Option<f64>,
) -> BudgetConfig {
    BudgetConfig {
        max_cost_usd,
        model_prices: BTreeMap::from([(
            model.to_string(),
            ModelPriceConfig {
                input_per_mtok,
                output_per_mtok,
                cached_input_per_mtok,
            },
        )]),
        ..BudgetConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_mock_calls_stop_before_exceeding_hard_cost_cap() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let model = "mock-priced-model";
    let config = BudgetConfig {
        max_cost_usd: Some(0.0045),
        warn_at_ratio: 0.5,
        ..budget_config(Some(0.0045), model, 10.0, 0.0, None)
    };
    let budget = SpendBudget::new(&config, Some(ledger.clone()))
        .await
        .expect("budget");
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(BudgetedProvider::new(
        Arc::new(PricedMock {
            model: model.to_string(),
            usage: LlmUsage {
                input_tokens: 80,
                output_tokens: 20,
                cached_input_tokens: 0,
            },
            calls: Arc::clone(&calls),
            delay_ms: 80,
        }),
        budget.clone(),
        "planner",
    ));
    let payload_request = request(&"x".repeat(200), 64);
    let barrier = Arc::new(tokio::sync::Barrier::new(20));
    let mut join = Vec::new();
    for _ in 0..20 {
        let provider = Arc::clone(&provider);
        let request = payload_request.clone();
        let barrier = Arc::clone(&barrier);
        join.push(tokio::spawn(async move {
            barrier.wait().await;
            provider.complete(request).await
        }));
    }
    let mut successes = 0usize;
    let mut blocked = 0usize;
    let mut other = 0usize;
    for handle in join {
        match handle.await.expect("join") {
            Ok(completion) => {
                successes += 1;
                assert!((completion.cost_usd - 0.0008).abs() < 1e-12);
            }
            Err(FeralError::BudgetExhausted(_)) => blocked += 1,
            Err(_) => other += 1,
        }
    }
    assert_eq!(other, 0);
    assert!(successes >= 1, "at least one call should fit");
    assert!(
        blocked >= 1,
        "concurrent calls beyond the reservation cap must be blocked: successes={successes}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), successes);
    let snapshot = budget.snapshot();
    assert!(snapshot.budget_exhausted);
    assert!(snapshot.spent_usd <= 0.0045 + 1e-12);
    assert!(snapshot.remaining_usd.unwrap_or(0.0) <= 0.0045 + 1e-12);
    let records = ledger.llm_spend_records().await.expect("spend records");
    assert_eq!(records.len(), successes);
    let total: f64 = records.iter().map(|record| record.cost_usd).sum();
    assert_eq!(total, snapshot.spent_usd);
    assert!(total <= 0.0045 + 1e-12);
    assert_eq!(
        ledger
            .run_status()
            .await
            .expect("run status")
            .map(|status| status.status),
        Some("Partial".to_string())
    );
    let summary = ledger.llm_spend_summary().await.expect("spend summary");
    assert_eq!(summary.calls as usize, successes);
    assert_eq!(summary.input_tokens, 80 * successes as u64);
    assert_eq!(summary.output_tokens, 20 * successes as u64);
    assert!(summary.by_phase.contains_key("planner"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_token_pricing_math_and_ledger_accounting() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let model = "cached-priced-model";
    let config = budget_config(Some(7.0), model, 2.0, 4.0, Some(0.5));
    let budget = SpendBudget::new(&config, Some(ledger.clone()))
        .await
        .expect("budget");
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = BudgetedProvider::new(
        Arc::new(PricedMock {
            model: model.to_string(),
            usage: LlmUsage {
                input_tokens: 1_000_000,
                output_tokens: 1_000_000,
                cached_input_tokens: 1_000_000,
            },
            calls: Arc::clone(&calls),
            delay_ms: 0,
        }),
        budget.clone(),
        "triage",
    );
    let completion = provider
        .complete(request("cached token test", 100))
        .await
        .expect("completion");
    let expected: f64 = 1_000_000.0 * 2.0 / 1_000_000.0
        + 1_000_000.0 * 0.5 / 1_000_000.0
        + 1_000_000.0 * 4.0 / 1_000_000.0;
    assert!((expected - 6.5).abs() < 1e-12);
    assert!((completion.cost_usd - expected).abs() < 1e-12);
    assert_eq!(completion.input_tokens, 1_000_000);
    assert_eq!(completion.output_tokens, 1_000_000);
    assert_eq!(completion.cached_input_tokens, 1_000_000);
    assert_eq!(completion.tokens, 3_000_000);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let snapshot = budget.snapshot();
    assert!((snapshot.spent_usd - expected).abs() < 1e-12);
    assert!((snapshot.remaining_usd.unwrap() - 0.5).abs() < 1e-12);
    let records = ledger.llm_spend_records().await.expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].phase, "triage");
    assert_eq!(records[0].provider, "priced_mock");
    assert_eq!(records[0].model, model);
    assert_eq!(records[0].input_tokens, 1_000_000);
    assert_eq!(records[0].output_tokens, 1_000_000);
    assert_eq!(records[0].cached_input_tokens, 1_000_000);
    assert!((records[0].cost_usd - expected).abs() < 1e-12);
    let summary = ledger.llm_spend_summary().await.expect("summary");
    assert!((summary.spent_usd - expected).abs() < 1e-12);
    assert_eq!(summary.calls, 1);
    assert_eq!(summary.cached_input_tokens, 1_000_000);
    assert!((summary.by_phase["triage"].spent_usd - expected).abs() < 1e-12);
    let trace = LlmSpendRecord::new("planner", "priced_mock", model, LlmUsage::default(), 0.0, 5);
    assert_eq!(trace.cost_usd, 0.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_model_fails_closed_and_zero_cap_disables_calls() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let calls = Arc::new(AtomicUsize::new(0));
    let unknown = Arc::new(BudgetedProvider::new(
        Arc::new(PricedMock {
            model: "unknown-model".to_string(),
            usage: LlmUsage {
                input_tokens: 10,
                output_tokens: 10,
                cached_input_tokens: 0,
            },
            calls: Arc::clone(&calls),
            delay_ms: 0,
        }),
        SpendBudget::new(
            &BudgetConfig {
                max_cost_usd: Some(10.0),
                ..BudgetConfig::default()
            },
            Some(ledger.clone()),
        )
        .await
        .expect("budget"),
        "planner",
    ));
    let err = unknown
        .complete(request("unknown model", 16))
        .await
        .expect_err("unknown model must fail closed");
    assert!(matches!(err, FeralError::UnpricedModel(_)), "{err}");
    assert!(err.to_string().contains("unpriced_model"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(ledger
        .llm_spend_records()
        .await
        .expect("records")
        .is_empty());

    let allow_config = BudgetConfig {
        max_cost_usd: Some(10.0),
        allow_unpriced_model: true,
        ..BudgetConfig::default()
    };
    let allow_budget = SpendBudget::new(&allow_config, Some(ledger.clone()))
        .await
        .expect("budget");
    let allowed = BudgetedProvider::new(
        Arc::new(PricedMock {
            model: "unknown-model".to_string(),
            usage: LlmUsage {
                input_tokens: 10,
                output_tokens: 10,
                cached_input_tokens: 0,
            },
            calls: Arc::clone(&calls),
            delay_ms: 0,
        }),
        allow_budget,
        "planner",
    );
    let completion = allowed
        .complete(request("unknown model allowed", 16))
        .await
        .expect("allow unpriced");
    assert_eq!(completion.cost_usd, 0.0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let zero_budget = SpendBudget::new(
        &budget_config(Some(0.0), "priced-zero", 1.0, 1.0, None),
        None,
    )
    .await
    .expect("budget");
    let zero_calls = Arc::new(AtomicUsize::new(0));
    let zero_provider = BudgetedProvider::new(
        Arc::new(PricedMock {
            model: "priced-zero".to_string(),
            usage: LlmUsage::default(),
            calls: Arc::clone(&zero_calls),
            delay_ms: 0,
        }),
        zero_budget,
        "planner",
    );
    let err = zero_provider
        .complete(request("zero cap", 16))
        .await
        .expect_err("zero cap must disable paid calls");
    assert!(matches!(err, FeralError::BudgetExhausted(_)), "{err}");
    assert!(err.to_string().contains("budget_exhausted"));
    assert_eq!(zero_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn config_parses_cost_cap_warn_ratio_and_model_price_overrides() {
    let root = std::env::temp_dir().join(format!("feral-budget-config-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("root");
    let raw = r#"
name = "budget-config"

[scope]
targets = ["http://127.0.0.1:3000"]

[planner]
backend = "mock"

[tools]
enabled = ["mock"]

[budget]
max_cost_usd = 12.5

[budget.model_prices."custom-model"]
input_per_mtok = 1.25
output_per_mtok = 5.0
cached_input_per_mtok = 0.25

[ledger]
path = "ledger.sqlite"
"#;
    let path = root.join("engagement.toml");
    std::fs::write(&path, raw).expect("config");
    let config = EngagementConfig::load(&path).expect("load");
    assert_eq!(config.budget.max_cost_usd, Some(12.5));
    assert_eq!(config.budget.warn_at_ratio, 0.8);
    let price = &config.budget.model_prices["custom-model"];
    assert_eq!(price.input_per_mtok, 1.25);
    assert_eq!(price.output_per_mtok, 5.0);
    assert_eq!(price.cached_input_per_mtok, Some(0.25));
    let _ = std::fs::remove_dir_all(&root);
}
