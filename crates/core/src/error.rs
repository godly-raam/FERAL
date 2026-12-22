use thiserror::Error;

use crate::tool::VulnClass;

#[derive(Debug, Error)]
pub enum FeralError {
    #[error("config error: {0}")]
    Config(String),

    #[error("missing required secret: {0} (put it in .env, never commit it)")]
    MissingSecret(String),

    #[error("ledger error: {0}")]
    Ledger(#[from] sqlx::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("no registered tool handles vulnerability class '{vuln_class}'")]
    NoToolAvailable { vuln_class: VulnClass },

    #[error("corrupt ledger row: {0}")]
    CorruptRow(String),

    #[error("planner error: {0}")]
    Planner(String),

    #[error("llm request failed: {0}")]
    Llm(String),

    #[error("budget_exhausted: {0}")]
    BudgetExhausted(String),

    #[error("unpriced_model: {0}")]
    UnpricedModel(String),

    #[error("retest gate failed: {0}")]
    Retest(String),
}
