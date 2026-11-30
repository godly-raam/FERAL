use thiserror::Error;

use crate::tool::VulnClass;

/// Top-level error for configuration, ledger and orchestration failures.
#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("config error: {0}")]
    Config(String),

    #[error("missing required secret: {0} (put it in .env, never commit it)")]
    MissingSecret(&'static str),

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
}
