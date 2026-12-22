use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::config::{BudgetConfig, ModelPriceConfig};
use crate::error::FeralError;
use crate::ledger::{Ledger, LlmSpendRecord};
use crate::planner::{LlmCompletion, LlmProvider, LlmRequest, LlmUsage};

pub const BUILTIN_PRICES_JSON: &str = include_str!("../../../prices.json");

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
struct RawPrice {
    input_per_mtok: f64,
    output_per_mtok: f64,
    #[serde(default)]
    cached_input_per_mtok: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPrice {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
    pub cached_input_per_mtok: f64,
}

impl ModelPrice {
    pub fn zero() -> Self {
        Self {
            input_per_mtok: 0.0,
            output_per_mtok: 0.0,
            cached_input_per_mtok: 0.0,
        }
    }

    pub fn from_config(config: &ModelPriceConfig) -> Self {
        let cached = config
            .cached_input_per_mtok
            .unwrap_or(config.input_per_mtok);
        Self {
            input_per_mtok: config.input_per_mtok,
            output_per_mtok: config.output_per_mtok,
            cached_input_per_mtok: cached,
        }
    }

    fn from_raw(raw: RawPrice) -> Self {
        Self {
            input_per_mtok: raw.input_per_mtok,
            output_per_mtok: raw.output_per_mtok,
            cached_input_per_mtok: raw.cached_input_per_mtok.unwrap_or(raw.input_per_mtok),
        }
    }

    pub fn cost_usd(&self, usage: LlmUsage) -> f64 {
        let input = usage.input_tokens as f64 * self.input_per_mtok;
        let cached = usage.cached_input_tokens as f64 * self.cached_input_per_mtok;
        let output = usage.output_tokens as f64 * self.output_per_mtok;
        (input + cached + output) / 1_000_000.0
    }

    pub fn estimate_cost_usd(&self, request: &LlmRequest) -> f64 {
        let schema_bytes = serde_json::to_string(&request.tool_schema)
            .map(|text| text.len())
            .unwrap_or(0);
        let prompt_bytes = request.system.len()
            + request.user.len()
            + request.tool_name.len()
            + request.tool_description.len()
            + schema_bytes
            + 16;
        let input = prompt_bytes as f64 * self.input_per_mtok;
        let output = request.max_tokens as f64 * self.output_per_mtok;
        (input + output) / 1_000_000.0 + 1e-12
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
struct PriceDocument {
    as_of: String,
    #[serde(default)]
    models: BTreeMap<String, RawPrice>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PriceBook {
    pub as_of: String,
    pub models: BTreeMap<String, ModelPrice>,
}

impl PriceBook {
    pub fn builtin() -> Self {
        let document: PriceDocument =
            serde_json::from_str(BUILTIN_PRICES_JSON).expect("built-in prices.json must parse");
        Self::from_document(document)
    }

    fn from_document(document: PriceDocument) -> Self {
        Self {
            as_of: document.as_of,
            models: document
                .models
                .into_iter()
                .map(|(model, raw)| (model, ModelPrice::from_raw(raw)))
                .collect(),
        }
    }

    pub fn from_config(config: &BudgetConfig) -> Self {
        let mut book = Self::builtin();
        for (model, price) in &config.model_prices {
            book.models
                .insert(model.trim().to_string(), ModelPrice::from_config(price));
        }
        book
    }

    pub fn price(&self, model: &str) -> Option<ModelPrice> {
        self.models.get(model).copied()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct SpendSnapshot {
    pub spent_usd: f64,
    pub reserved_usd: f64,
    pub remaining_usd: Option<f64>,
    pub max_cost_usd: Option<f64>,
    pub warn_at_ratio: f64,
    pub budget_exhausted: bool,
    pub calls: u64,
}

#[derive(Debug, Default)]
struct SpendState {
    spent_usd: f64,
    reserved_usd: f64,
    calls: u64,
}

#[derive(Debug, Clone)]
pub struct SpendReservation {
    pub provider: String,
    pub model: String,
    pub price: ModelPrice,
    pub estimated_cost_usd: f64,
}

pub struct SpendBudget {
    max_cost_usd: Option<f64>,
    warn_at_ratio: f64,
    allow_unpriced_model: bool,
    price_book: PriceBook,
    ledger: Option<Ledger>,
    state: Mutex<SpendState>,
    exhausted: AtomicBool,
    warned: AtomicBool,
}

impl SpendBudget {
    pub async fn new(
        config: &BudgetConfig,
        ledger: Option<Ledger>,
    ) -> Result<Arc<Self>, FeralError> {
        if let Some(max_cost) = config.max_cost_usd {
            if !max_cost.is_finite() || max_cost < 0.0 {
                return Err(FeralError::Config(
                    "budget.max_cost_usd must be a finite value >= 0".to_string(),
                ));
            }
        }
        if !config.warn_at_ratio.is_finite() || !(0.0..=1.0).contains(&config.warn_at_ratio) {
            return Err(FeralError::Config(
                "budget.warn_at_ratio must be between 0 and 1".to_string(),
            ));
        }
        for (model, price) in &config.model_prices {
            if model.trim().is_empty() {
                return Err(FeralError::Config(
                    "budget.model_prices contains an empty model name".to_string(),
                ));
            }
            if !price.input_per_mtok.is_finite()
                || price.input_per_mtok < 0.0
                || !price.output_per_mtok.is_finite()
                || price.output_per_mtok < 0.0
                || price
                    .cached_input_per_mtok
                    .is_some_and(|value| !value.is_finite() || value < 0.0)
            {
                return Err(FeralError::Config(format!(
                    "budget.model_prices.{model} rates must be finite values >= 0"
                )));
            }
        }
        let initial_spent = match &ledger {
            Some(ledger) => ledger.llm_spend_total_cost().await?,
            None => 0.0,
        };
        let exhausted = config
            .max_cost_usd
            .is_some_and(|max_cost| max_cost > 0.0 && initial_spent >= max_cost);
        Ok(Arc::new(Self {
            max_cost_usd: config.max_cost_usd,
            warn_at_ratio: config.warn_at_ratio,
            allow_unpriced_model: config.allow_unpriced_model,
            price_book: PriceBook::from_config(config),
            ledger,
            state: Mutex::new(SpendState {
                spent_usd: initial_spent,
                reserved_usd: 0.0,
                calls: 0,
            }),
            exhausted: AtomicBool::new(exhausted),
            warned: AtomicBool::new(false),
        }))
    }

    pub fn as_of(&self) -> &str {
        &self.price_book.as_of
    }

    pub fn price_book(&self) -> &PriceBook {
        &self.price_book
    }

    pub fn max_cost_usd(&self) -> Option<f64> {
        self.max_cost_usd
    }

    pub fn warn_at_ratio(&self) -> f64 {
        self.warn_at_ratio
    }

    pub fn ledger(&self) -> Option<&Ledger> {
        self.ledger.as_ref()
    }

    pub fn reserve(
        &self,
        provider: &str,
        model: &str,
        request: &LlmRequest,
    ) -> Result<SpendReservation, FeralError> {
        if provider != "replay" && self.max_cost_usd.is_some_and(|max_cost| max_cost <= 0.0) {
            self.exhausted.store(true, Ordering::SeqCst);
            return Err(FeralError::BudgetExhausted(
                "budget.max_cost_usd is 0; paid LLM calls are disabled".to_string(),
            ));
        }
        if self.exhausted.load(Ordering::SeqCst) && self.max_cost_usd.is_some() {
            return Err(FeralError::BudgetExhausted(
                "max_cost_usd is already exhausted".to_string(),
            ));
        }
        let price = if provider == "replay" {
            ModelPrice::zero()
        } else if let Some(price) = self.price_book.price(model) {
            price
        } else if self.allow_unpriced_model {
            ModelPrice::zero()
        } else {
            return Err(FeralError::UnpricedModel(format!(
                "no price for model '{model}' (prices as_of {}); add [budget.model_prices.\"{model}\"] or pass --allow-unpriced-model",
                self.price_book.as_of
            )));
        };
        let estimated_cost_usd = price.estimate_cost_usd(request);
        let mut state = self
            .state
            .lock()
            .map_err(|_| FeralError::Planner("spend budget lock poisoned".to_string()))?;
        if let Some(max) = self.max_cost_usd {
            let projected = state.spent_usd + state.reserved_usd + estimated_cost_usd;
            if projected > max + 1e-9 {
                self.exhausted.store(true, Ordering::SeqCst);
                return Err(FeralError::BudgetExhausted(format!(
                    "spent ${:.6} + reserved ${:.6} + estimate ${:.6} exceeds max_cost_usd ${:.6}",
                    state.spent_usd, state.reserved_usd, estimated_cost_usd, max
                )));
            }
        }
        state.reserved_usd += estimated_cost_usd;
        Ok(SpendReservation {
            provider: provider.to_string(),
            model: model.to_string(),
            price,
            estimated_cost_usd,
        })
    }

    pub fn release(&self, reservation: &SpendReservation) {
        if let Ok(mut state) = self.state.lock() {
            state.reserved_usd = (state.reserved_usd - reservation.estimated_cost_usd).max(0.0);
        }
    }

    pub fn settle(&self, reservation: &SpendReservation, usage: LlmUsage) -> f64 {
        let cost = reservation.price.cost_usd(usage);
        let (spent, reserved) = if let Ok(mut state) = self.state.lock() {
            state.reserved_usd = (state.reserved_usd - reservation.estimated_cost_usd).max(0.0);
            state.spent_usd += cost;
            state.calls += 1;
            (state.spent_usd, state.reserved_usd)
        } else {
            return cost;
        };
        if let Some(max) = self.max_cost_usd {
            if spent + reserved >= max - 1e-9 {
                self.exhausted.store(true, Ordering::SeqCst);
            }
            if max > 0.0
                && spent >= max * self.warn_at_ratio
                && !self.warned.swap(true, Ordering::SeqCst)
            {
                tracing::warn!(
                    spent_usd = spent,
                    max_cost_usd = max,
                    warn_at_ratio = self.warn_at_ratio,
                    "LLM spend reached the warning threshold"
                );
            }
        }
        cost
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn settle_and_record(
        &self,
        reservation: &SpendReservation,
        usage: LlmUsage,
        phase: &str,
        latency_ms: u64,
    ) -> f64 {
        let cost = self.settle(reservation, usage);
        if let Some(ledger) = &self.ledger {
            let record = LlmSpendRecord::new(
                phase,
                &reservation.provider,
                &reservation.model,
                usage,
                cost,
                latency_ms,
            );
            if let Err(err) = ledger.record_llm_spend(&record).await {
                tracing::warn!(%err, "failed to persist LLM spend record");
            }
        }
        cost
    }

    pub async fn mark_partial(&self, detail: &str) {
        self.exhausted.store(true, Ordering::SeqCst);
        if let Some(ledger) = &self.ledger {
            if let Err(err) = ledger.record_run_status("Partial", detail).await {
                tracing::warn!(%err, "failed to persist partial run status");
            }
        }
    }

    pub fn budget_exhausted(&self) -> bool {
        self.exhausted.load(Ordering::SeqCst)
    }

    pub fn snapshot(&self) -> SpendSnapshot {
        let state = self.state.lock().ok();
        let (spent_usd, reserved_usd, calls) = state
            .as_ref()
            .map(|state| (state.spent_usd, state.reserved_usd, state.calls))
            .unwrap_or_default();
        let remaining_usd = self
            .max_cost_usd
            .map(|max| (max - spent_usd - reserved_usd).max(0.0));
        SpendSnapshot {
            spent_usd,
            reserved_usd,
            remaining_usd,
            max_cost_usd: self.max_cost_usd,
            warn_at_ratio: self.warn_at_ratio,
            budget_exhausted: self.budget_exhausted(),
            calls,
        }
    }
}

pub struct BudgetedProvider {
    inner: Arc<dyn LlmProvider>,
    budget: Arc<SpendBudget>,
    phase: String,
}

impl BudgetedProvider {
    pub fn new(
        inner: Arc<dyn LlmProvider>,
        budget: Arc<SpendBudget>,
        phase: impl Into<String>,
    ) -> Self {
        Self {
            inner,
            budget,
            phase: phase.into(),
        }
    }

    pub fn budget(&self) -> &Arc<SpendBudget> {
        &self.budget
    }
}

#[async_trait]
impl LlmProvider for BudgetedProvider {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn model_name(&self) -> &str {
        self.inner.model_name()
    }

    fn tokens_used(&self) -> u64 {
        self.inner.tokens_used()
    }

    async fn complete(&self, request: LlmRequest) -> Result<LlmCompletion, FeralError> {
        let model = self.inner.model_name().to_string();
        let reservation = match self.budget.reserve(self.inner.name(), &model, &request) {
            Ok(reservation) => reservation,
            Err(err) => {
                if matches!(err, FeralError::BudgetExhausted(_)) {
                    self.budget.mark_partial(&err.to_string()).await;
                }
                return Err(err);
            }
        };
        let started = Instant::now();
        match self.inner.complete(request).await {
            Ok(mut completion) => {
                let usage = completion.usage();
                let cost = self
                    .budget
                    .settle_and_record(
                        &reservation,
                        usage,
                        &self.phase,
                        started.elapsed().as_millis() as u64,
                    )
                    .await;
                completion.cost_usd = cost;
                if completion.tokens == 0 {
                    completion.tokens = usage.total_tokens();
                }
                Ok(completion)
            }
            Err(err) => {
                self.budget.release(&reservation);
                Err(err)
            }
        }
    }
}
