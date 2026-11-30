use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Vulnerability classes the planner reasons about and adapters claim to cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VulnClass {
    Recon,
    InfoDisclosure,
    Idor,
    Ssrf,
    Xss,
    AuthBypass,
    Deserialization,
    Rce,
    Other,
}

impl VulnClass {
    pub const ALL: [VulnClass; 9] = [
        VulnClass::Recon,
        VulnClass::InfoDisclosure,
        VulnClass::Idor,
        VulnClass::Ssrf,
        VulnClass::Xss,
        VulnClass::AuthBypass,
        VulnClass::Deserialization,
        VulnClass::Rce,
        VulnClass::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            VulnClass::Recon => "recon",
            VulnClass::InfoDisclosure => "info_disclosure",
            VulnClass::Idor => "idor",
            VulnClass::Ssrf => "ssrf",
            VulnClass::Xss => "xss",
            VulnClass::AuthBypass => "auth_bypass",
            VulnClass::Deserialization => "deserialization",
            VulnClass::Rce => "rce",
            VulnClass::Other => "other",
        }
    }
}

impl fmt::Display for VulnClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown vulnerability class: {0}")]
pub struct UnknownVulnClass(pub String);

impl FromStr for VulnClass {
    type Err = UnknownVulnClass;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "recon" => VulnClass::Recon,
            "info_disclosure" => VulnClass::InfoDisclosure,
            "idor" => VulnClass::Idor,
            "ssrf" => VulnClass::Ssrf,
            "xss" => VulnClass::Xss,
            "auth_bypass" => VulnClass::AuthBypass,
            "deserialization" => VulnClass::Deserialization,
            "rce" => VulnClass::Rce,
            "other" => VulnClass::Other,
            other => return Err(UnknownVulnClass(other.to_string())),
        })
    }
}

/// How invasive a tool is. Intrusive modes are only allowed against lab targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolMode {
    Passive,
    Active,
    Exploit,
}

impl ToolMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ToolMode::Passive => "passive",
            ToolMode::Active => "active",
            ToolMode::Exploit => "exploit",
        }
    }

    /// Anything that sends attack traffic or payloads, as opposed to observation.
    pub fn is_intrusive(self) -> bool {
        !matches!(self, ToolMode::Passive)
    }

    /// Lower is safer; used to prefer the least invasive adapter for a class.
    pub fn intrusiveness(self) -> u8 {
        match self {
            ToolMode::Passive => 0,
            ToolMode::Active => 1,
            ToolMode::Exploit => 2,
        }
    }
}

impl fmt::Display for ToolMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCapabilities {
    pub categories: Vec<VulnClass>,
    pub mode: ToolMode,
}

impl ToolCapabilities {
    pub fn supports(&self, class: VulnClass) -> bool {
        self.categories.contains(&class)
    }
}

/// One concrete unit of work handed to an adapter.
#[derive(Debug, Clone)]
pub struct ToolTask {
    pub target: String,
    pub vuln_class: VulnClass,
    pub technique: String,
    pub params: serde_json::Value,
}

impl ToolTask {
    pub fn new(
        target: impl Into<String>,
        vuln_class: VulnClass,
        technique: impl Into<String>,
    ) -> Self {
        Self {
            target: target.into(),
            vuln_class,
            technique: technique.into(),
            params: serde_json::Value::Null,
        }
    }
}

/// A single candidate produced by a tool. Never treated as confirmed: only the
/// verification sandbox (Day 4) may promote it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub vuln_class: VulnClass,
    pub location: String,
    pub evidence: String,
    pub confidence: f32,
}

impl Finding {
    pub fn new(
        vuln_class: VulnClass,
        location: impl Into<String>,
        evidence: impl Into<String>,
        confidence: f32,
    ) -> Self {
        Self {
            vuln_class,
            location: location.into(),
            evidence: evidence.into(),
            confidence,
        }
    }
}

/// Parsed, structured adapter output. Raw tool text never reaches an LLM.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolOutput {
    pub tool: String,
    pub target: String,
    pub findings: Vec<Finding>,
    /// Tokens the adapter (or the LLM that drove it) spent on this attempt.
    /// Budget accounting reads this; tools that do not call a model report 0.
    pub cost_tokens: u64,
}

impl ToolOutput {
    pub fn new(tool: impl Into<String>, target: impl Into<String>, findings: Vec<Finding>) -> Self {
        Self {
            tool: tool.into(),
            target: target.into(),
            findings,
            cost_tokens: 0,
        }
    }

    pub fn with_cost(mut self, cost_tokens: u64) -> Self {
        self.cost_tokens = cost_tokens;
        self
    }

    /// A candidate for the verification queue, not a confirmed finding.
    pub fn looks_positive(&self) -> bool {
        !self.findings.is_empty()
    }
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("tool unavailable: {0}")]
    Unavailable(String),

    #[error("tool timed out after {0:?}")]
    Timeout(Duration),

    #[error("target rejected by scope guard: {0}")]
    OutOfScope(String),

    #[error("tool execution failed: {0}")]
    Execution(String),

    #[error("could not parse tool output: {0}")]
    Parse(String),
}

/// The single adapter boundary. Every scanner/plugin implements exactly this.
#[async_trait]
pub trait SecurityTool: Send + Sync {
    fn name(&self) -> &str;

    fn capabilities(&self) -> ToolCapabilities;

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError>;

    fn supports_streaming(&self) -> bool {
        false
    }
}
