//! A deterministic adapter with no external dependencies. It exists so the
//! orchestrator loop can be tested end-to-end before any real tool is wired.

#![forbid(unsafe_code)]

use async_trait::async_trait;
use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

#[derive(Debug, Clone)]
pub struct MockTool {
    name: String,
    mode: ToolMode,
    categories: Vec<VulnClass>,
    findings: Vec<Finding>,
    failure: Option<String>,
    cost_tokens: u64,
}

impl MockTool {
    pub fn passive(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            mode: ToolMode::Passive,
            categories: VulnClass::ALL.to_vec(),
            findings: Vec::new(),
            failure: None,
            cost_tokens: 0,
        }
    }

    pub fn active(name: impl Into<String>) -> Self {
        Self {
            mode: ToolMode::Active,
            categories: VulnClass::ALL.to_vec(),
            ..Self::passive(name)
        }
    }

    pub fn with_finding(mut self, finding: Finding) -> Self {
        self.findings.push(finding);
        self
    }

    pub fn failing(mut self, message: impl Into<String>) -> Self {
        self.failure = Some(message.into());
        self
    }

    /// Simulate token spend so budget enforcement can be tested end-to-end.
    pub fn with_cost(mut self, cost_tokens: u64) -> Self {
        self.cost_tokens = cost_tokens;
        self
    }
}

impl Default for MockTool {
    fn default() -> Self {
        Self::passive("mock")
    }
}

#[async_trait]
impl SecurityTool for MockTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: self.categories.clone(),
            mode: self.mode,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        if let Some(message) = &self.failure {
            return Err(ToolError::Execution(message.clone()));
        }
        Ok(
            ToolOutput::new(self.name.clone(), task.target, self.findings.clone())
                .with_cost(self.cost_tokens),
        )
    }
}
