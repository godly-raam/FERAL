//! Per-engagement configuration loaded from TOML, plus secret loading that
//! fails loudly instead of defaulting to an empty value.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::HarnessError;
use crate::scope;

/// Environment variable holding the LLM API key. Never read from config files.
pub const LLM_KEY_ENV: &str = "HARNESS_LLM_API_KEY";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngagementConfig {
    pub name: String,
    pub scope: ScopeConfig,
    pub planner: PlannerConfig,
    #[serde(default)]
    pub agents: AgentsConfig,
    pub tools: ToolsConfig,
    #[serde(default)]
    pub budget: BudgetConfig,
    #[serde(default)]
    pub methodology: MethodologyConfig,
    #[serde(default)]
    pub verify: VerifyConfig,
    pub ledger: LedgerConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannerConfig {
    pub backend: PlannerKind,
    pub max_hypotheses: usize,
    /// Claude model alias; defaults to the current source in `planner`.
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentsConfig {
    pub max_concurrency: usize,
    /// Wall-clock budget for one tool invocation. Real scans need more than the
    /// 120 s default; the orchestrator cancels the task when it is exceeded.
    pub task_timeout_secs: u64,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            max_concurrency: crate::orchestrator::DEFAULT_MAX_CONCURRENCY,
            task_timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct BudgetConfig {
    pub max_tokens: Option<u64>,
    pub max_tool_invocations: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MethodologyConfig {
    /// SQLite file holding ingested checklist chunks and their embeddings.
    pub path: PathBuf,
    /// Markdown checklist to ingest before planning. Optional: without a file
    /// the planner is chosen from `planner.backend`.
    #[serde(default)]
    pub file: Option<PathBuf>,
    pub top_k: usize,
}

impl Default for MethodologyConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("state/methodology.db"),
            file: None,
            top_k: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct VerifyConfig {
    /// Container image replayed for each candidate. Keep it lab-controlled.
    pub image: String,
    /// Container port the target listens on.
    pub port: u16,
    pub startup_timeout_secs: u64,
    /// Image holding a sanitizer-instrumented sample binary. When set, the
    /// crash verifier is registered for the binary/RE class.
    #[serde(default)]
    pub crash_image: Option<String>,
    /// Sample binary path inside `crash_image`.
    #[serde(default)]
    pub crash_binary: Option<String>,
    /// Runtime image for code-vulnerability reproductions (for example
    /// `python:3.12-slim`). When set, the semgrep/code-vuln verifier is
    /// registered for findings that carry a semgrep rule id.
    #[serde(default)]
    pub code_image: Option<String>,
    /// Host directory holding the analysed source tree. Reproductions run on a
    /// copy of it; defaults to the working directory.
    #[serde(default)]
    pub code_root: Option<String>,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            image: "bkimminich/juice-shop:latest".to_string(),
            port: 3000,
            startup_timeout_secs: 120,
            crash_image: None,
            crash_binary: None,
            code_image: None,
            code_root: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannerKind {
    Mock,
    Llm,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfig {
    pub enabled: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerConfig {
    pub path: PathBuf,
}

impl EngagementConfig {
    pub fn load(path: &Path) -> Result<Self, HarnessError> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            HarnessError::Config(format!("cannot read {}: {err}", path.display()))
        })?;
        let config: Self = toml::from_str(&raw)
            .map_err(|err| HarnessError::Config(format!("invalid {}: {err}", path.display())))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), HarnessError> {
        if self.name.trim().is_empty() {
            return Err(HarnessError::Config("engagement name is empty".to_string()));
        }
        if self.scope.targets.is_empty() {
            return Err(HarnessError::Config(
                "scope.targets is empty: nothing to plan against".to_string(),
            ));
        }
        for target in &self.scope.targets {
            scope::inspect(target).map_err(|err| {
                HarnessError::Config(format!("invalid scope target '{target}': {err}"))
            })?;
        }
        if self.planner.max_hypotheses == 0 {
            return Err(HarnessError::Config(
                "planner.max_hypotheses must be at least 1".to_string(),
            ));
        }
        if let Some(model) = &self.planner.model {
            if model.trim().is_empty() {
                return Err(HarnessError::Config(
                    "planner.model is set but empty".to_string(),
                ));
            }
        }
        if self.agents.max_concurrency == 0 {
            return Err(HarnessError::Config(
                "agents.max_concurrency must be at least 1".to_string(),
            ));
        }
        if self.agents.task_timeout_secs == 0 {
            return Err(HarnessError::Config(
                "agents.task_timeout_secs must be at least 1".to_string(),
            ));
        }
        if self.tools.enabled.is_empty() {
            return Err(HarnessError::Config(
                "tools.enabled is empty: no adapters allowed for this engagement".to_string(),
            ));
        }
        if self.methodology.path.as_os_str().is_empty() {
            return Err(HarnessError::Config(
                "methodology.path is empty".to_string(),
            ));
        }
        if let Some(file) = &self.methodology.file {
            if file.as_os_str().is_empty() {
                return Err(HarnessError::Config(
                    "methodology.file is set but empty".to_string(),
                ));
            }
        }
        if self.methodology.top_k == 0 {
            return Err(HarnessError::Config(
                "methodology.top_k must be at least 1".to_string(),
            ));
        }
        if self.verify.image.trim().is_empty() {
            return Err(HarnessError::Config("verify.image is empty".to_string()));
        }
        if self.verify.port == 0 {
            return Err(HarnessError::Config(
                "verify.port must be at least 1".to_string(),
            ));
        }
        if self.verify.startup_timeout_secs == 0 {
            return Err(HarnessError::Config(
                "verify.startup_timeout_secs must be at least 1".to_string(),
            ));
        }
        if let Some(image) = &self.verify.crash_image {
            if image.trim().is_empty() {
                return Err(HarnessError::Config(
                    "verify.crash_image is set but empty".to_string(),
                ));
            }
            if self
                .verify
                .crash_binary
                .as_deref()
                .map(str::trim)
                .is_some_and(str::is_empty)
            {
                return Err(HarnessError::Config(
                    "verify.crash_binary is set but empty".to_string(),
                ));
            }
        }
        if self
            .verify
            .code_image
            .as_deref()
            .is_some_and(|image| image.trim().is_empty())
        {
            return Err(HarnessError::Config(
                "verify.code_image is set but empty".to_string(),
            ));
        }
        if self
            .verify
            .code_root
            .as_deref()
            .is_some_and(|root| root.trim().is_empty())
        {
            return Err(HarnessError::Config(
                "verify.code_root is set but empty".to_string(),
            ));
        }
        if self.ledger.path.as_os_str().is_empty() {
            return Err(HarnessError::Config("ledger.path is empty".to_string()));
        }
        Ok(())
    }
}

/// Read the LLM API key from the environment, failing loudly when absent.
pub fn llm_api_key() -> Result<String, HarnessError> {
    match std::env::var(LLM_KEY_ENV) {
        Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(HarnessError::MissingSecret(LLM_KEY_ENV)),
    }
}
