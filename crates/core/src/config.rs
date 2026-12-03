//! Per-engagement configuration loaded from TOML, plus secret loading that
//! fails loudly instead of defaulting to an empty value.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::error::HarnessError;
use crate::scope;

/// Default environment variable holding the LLM API key. Never read from
/// config files.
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
    pub skills: SkillsConfig,
    #[serde(default)]
    pub verify: VerifyConfig,
    #[serde(default)]
    pub ingest: IngestConfig,
    #[serde(default)]
    pub mcp: McpConfig,
    pub ledger: LedgerConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ScopeConfig {
    pub targets: Vec<String>,
    /// Patterns that are never touched, even when a target matches. Exclusions
    /// always win (`billing.example.com`, `*/logout`).
    pub exclude: Vec<String>,
    /// Per-host request cap for discovery and replay. Unset keeps the safe
    /// default (5 req/s).
    pub max_requests_per_sec: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannerKind {
    Mock,
    Llm,
}

/// How the planner talks to a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Anthropic Messages API.
    #[default]
    Anthropic,
    /// Any `/chat/completions` endpoint: OpenAI, OpenRouter, Ollama, vLLM.
    OpenaiCompatible,
    /// Recorded tool-call cassettes; no network, no key.
    Replay,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PlannerConfig {
    pub backend: PlannerKind,
    pub max_hypotheses: usize,
    /// Model id, e.g. `claude-sonnet-4-6` or `llama3.1`.
    pub model: Option<String>,
    pub provider: ProviderKind,
    /// API root for `openai_compatible` (for example
    /// `http://127.0.0.1:11434/v1`). Ignored by the Anthropic provider.
    pub base_url: Option<String>,
    /// Environment variable holding the API key. Empty means "no key", which
    /// is legal for local Ollama/vLLM and required for replay.
    pub api_key_env: Option<String>,
    /// Recorded cassette for the replay provider.
    pub replay_file: Option<PathBuf>,
}

impl Default for PlannerConfig {
    fn default() -> Self {
        Self {
            backend: PlannerKind::Mock,
            max_hypotheses: 5,
            model: None,
            provider: ProviderKind::Anthropic,
            base_url: None,
            api_key_env: Some(LLM_KEY_ENV.to_string()),
            replay_file: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentsConfig {
    pub max_concurrency: usize,
    /// Wall-clock budget for one tool invocation. Real scans need more than the
    /// 120 s default; the orchestrator cancels the task when it is exceeded.
    pub task_timeout_secs: u64,
    /// Tokens reserved per in-flight task before dispatch. Unset derives it
    /// from `budget.max_tokens / max_concurrency`.
    pub token_lease: Option<u64>,
    /// Closed-loop iterations per engagement.
    pub max_iterations: usize,
    /// Outbound request rate per second against each target.
    pub requests_per_second: Option<f64>,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            max_concurrency: crate::orchestrator::DEFAULT_MAX_CONCURRENCY,
            task_timeout_secs: 120,
            token_lease: None,
            max_iterations: crate::orchestrator::DEFAULT_MAX_ITERATIONS,
            requests_per_second: Some(5.0),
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
pub struct SkillsConfig {
    /// Directory of `*.md` playbooks. Defaults to `~/.feral/skills` plus
    /// `./.feral/skills`.
    pub dir: Option<PathBuf>,
    /// Engagement notes appended (bounded) to matched skill context.
    pub notes: Option<PathBuf>,
    /// Hard character cap for injected skill context.
    pub max_chars: usize,
}

impl Default for SkillsConfig {
    fn default() -> Self {
        Self {
            dir: None,
            notes: None,
            max_chars: 2500,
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
    /// Runtime image for code-vulnerability reproductions (for example
    /// `python:3.12-slim`). When set, the semgrep/code-vuln verifier is
    /// registered for findings that carry a semgrep rule id.
    pub code_image: Option<String>,
    /// Host directory holding the analysed source tree. Reproductions run on a
    /// copy of it; defaults to the working directory.
    pub code_root: Option<String>,
    /// Named roles used for authenticated replay.
    pub auth: AuthConfig,
    /// Container hardening for ephemeral verification targets.
    pub sandbox: SandboxConfig,
    /// Out-of-band callback infrastructure for blind findings.
    pub oast: OastConfig,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            image: "bkimminich/juice-shop:v17.1.1".to_string(),
            port: 3000,
            startup_timeout_secs: 120,
            code_image: None,
            code_root: None,
            auth: AuthConfig::default(),
            sandbox: SandboxConfig::default(),
            oast: OastConfig::default(),
        }
    }
}

/// Where out-of-band interactions are observed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OastConfig {
    /// `loopback` (local listener, the default) or `interactsh`.
    pub provider: String,
    /// Base URL of the interactsh server, e.g. `https://oast.example.net`.
    pub server_url: Option<String>,
    /// Optional registration token / correlation secret.
    pub token: Option<String>,
}

impl Default for OastConfig {
    fn default() -> Self {
        Self {
            provider: "loopback".to_string(),
            server_url: None,
            token: None,
        }
    }
}

impl OastConfig {
    pub fn is_interactsh(&self) -> bool {
        self.provider.eq_ignore_ascii_case("interactsh")
    }
}

/// `anon` is always implicit and needs no configuration. Every other role is
/// either a static header set or a replayable login flow.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    pub roles: Vec<RoleConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct RoleConfig {
    pub name: String,
    /// Extra headers sent with every request as this role (for example a
    /// pre-issued bearer token or cookie).
    pub headers: BTreeMap<String, String>,
    /// Template for a throwaway account email; `{nonce}` is replaced per run.
    pub email_template: Option<String>,
    /// Password used for account creation and login.
    pub password: Option<String>,
    /// Ordered login steps. Later steps see values captured by earlier ones.
    pub login: Vec<LoginStepConfig>,
    /// Values extracted from login responses, addressable as `{name}` in
    /// templates and used as identity canaries for attribution.
    pub capture: Vec<CaptureConfig>,
    /// Fresh-token lifecycle for state-changing replays.
    pub csrf: Option<CsrfConfig>,
    /// A response body matching this regex is treated as an expired session,
    /// in addition to HTTP 401.
    pub expired_regex: Option<String>,
    /// Playwright `storageState` JSON captured from a logged-in browser.
    pub playwright_state: Option<PathBuf>,
    /// Netscape `cookies.txt` (browser extension or `curl -c`).
    pub cookies_file: Option<PathBuf>,
    /// Raw request headers copied from DevTools or Burp Repeater.
    pub headers_file: Option<PathBuf>,
    /// `localStorage` key holding the bearer token. Defaults to the common
    /// names `token`, `access_token`, `id_token`, `jwt`.
    pub token_key: Option<String>,
}

/// Fetch a fresh anti-CSRF token with the role's session before every
/// state-changing replay, then inject it where the application expects it.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CsrfConfig {
    /// Page or API endpoint that serves the token (for example `/account`).
    pub fetch_path: Option<String>,
    pub extract: CsrfExtractConfig,
    pub inject: CsrfInjectConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CsrfExtractConfig {
    /// JSON pointer into the fetch response, e.g. `/csrfToken`.
    pub json_pointer: Option<String>,
    /// Response header carrying the token, e.g. `X-CSRF-Token`.
    pub header: Option<String>,
    /// Regex with one capture group over the raw body.
    pub regex: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CsrfInjectConfig {
    /// Header to set on the replayed request.
    pub header: Option<String>,
    /// JSON (or form-encoded) field to set on the replayed request.
    pub field: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct LoginStepConfig {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<Value>,
    /// JSON pointer into the response to capture as `capture_name`.
    pub capture_name: Option<String>,
    pub capture_pointer: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    pub name: String,
    /// JSON pointer into the last login response.
    pub pointer: String,
    /// Response header to capture instead of a JSON pointer.
    pub header: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxConfig {
    /// Mount the container root filesystem read-only where the target supports
    /// it. Off by default because many app images write at startup.
    pub readonly_rootfs: bool,
    pub memory_mb: u64,
    pub pids_limit: i64,
    pub cap_drop_all: bool,
    pub no_new_privileges: bool,
    /// Network mode. Empty keeps Docker's default bridge.
    pub network: Option<String>,
    /// Size of the writable `/tmp` tmpfs in MiB when the root is read-only.
    pub tmpfs_mb: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            readonly_rootfs: false,
            memory_mb: 1024,
            pids_limit: 512,
            cap_drop_all: true,
            no_new_privileges: true,
            network: None,
            tmpfs_mb: 64,
        }
    }
}

/// Native ingestion inputs, equivalent to the CLI flags.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct IngestConfig {
    pub openapi: Vec<PathBuf>,
    pub har: Vec<PathBuf>,
    pub burp_xml: Vec<PathBuf>,
    pub sarif: Vec<PathBuf>,
}

/// External MCP servers. Each one becomes an adapter named `name` that can be
/// listed in `tools.enabled`; no Rust change is needed to add a tool.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct McpConfig {
    pub servers: Vec<McpServerConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct McpServerConfig {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    /// Remote tool to call; empty means the first advertised tool.
    pub tool: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfig {
    pub enabled: Vec<String>,
    /// Role used for discovery crawling. When set, the web adapter replays its
    /// requests through the role's live session (401 refresh, CSRF) rather
    /// than stale static headers.
    #[serde(default)]
    pub discovery_role: Option<String>,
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
        if self.planner.backend == PlannerKind::Llm
            && self.planner.provider == ProviderKind::Replay
            && self.planner.replay_file.is_none()
        {
            return Err(HarnessError::Config(
                "planner.provider = \"replay\" requires planner.replay_file".to_string(),
            ));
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
        if self.agents.max_iterations == 0 {
            return Err(HarnessError::Config(
                "agents.max_iterations must be at least 1".to_string(),
            ));
        }
        if let Some(role) = &self.tools.discovery_role {
            if role != "anon" && !self.verify.auth.roles.iter().any(|r| &r.name == role) {
                return Err(HarnessError::Config(format!(
                    "tools.discovery_role '{role}' is not a configured auth role"
                )));
            }
        }
        if self.tools.enabled.is_empty() {
            return Err(HarnessError::Config(
                "tools.enabled is empty: no adapters allowed for this engagement".to_string(),
            ));
        }
        if self.skills.max_chars == 0 {
            return Err(HarnessError::Config(
                "skills.max_chars must be at least 1".to_string(),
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
        for (index, rule) in self.scope.exclude.iter().enumerate() {
            if rule.trim().is_empty() {
                return Err(HarnessError::Config(format!(
                    "scope.exclude[{index}] is empty"
                )));
            }
        }
        if self.scope.max_requests_per_sec == Some(0) {
            return Err(HarnessError::Config(
                "scope.max_requests_per_sec must be at least 1".to_string(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for role in &self.verify.auth.roles {
            if role.name.trim().is_empty() {
                return Err(HarnessError::Config(
                    "verify.auth.roles[].name is empty".to_string(),
                ));
            }
            if role.name == "anon" {
                return Err(HarnessError::Config(
                    "'anon' is implicit; do not configure it as a role".to_string(),
                ));
            }
            if !seen.insert(role.name.clone()) {
                return Err(HarnessError::Config(format!(
                    "duplicate auth role '{}'",
                    role.name
                )));
            }
            for step in &role.login {
                if step.path.trim().is_empty() {
                    return Err(HarnessError::Config(format!(
                        "auth role '{}' has a login step without a path",
                        role.name
                    )));
                }
            }
            if let Some(csrf) = &role.csrf {
                if csrf.fetch_path.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(HarnessError::Config(format!(
                        "auth role '{}' csrf requires fetch_path",
                        role.name
                    )));
                }
                if csrf.extract.json_pointer.is_none()
                    && csrf.extract.header.is_none()
                    && csrf.extract.regex.is_none()
                {
                    return Err(HarnessError::Config(format!(
                        "auth role '{}' csrf.extract needs json_pointer, header or regex",
                        role.name
                    )));
                }
                if csrf.inject.header.is_none() && csrf.inject.field.is_none() {
                    return Err(HarnessError::Config(format!(
                        "auth role '{}' csrf.inject needs header or field",
                        role.name
                    )));
                }
                if let Some(pattern) = &csrf.extract.regex {
                    regex::Regex::new(pattern).map_err(|err| {
                        HarnessError::Config(format!(
                            "auth role '{}' csrf.extract.regex is invalid: {err}",
                            role.name
                        ))
                    })?;
                }
            }
            if let Some(pattern) = &role.expired_regex {
                regex::Regex::new(pattern).map_err(|err| {
                    HarnessError::Config(format!(
                        "auth role '{}' expired_regex is invalid: {err}",
                        role.name
                    ))
                })?;
            }
        }
        for server in &self.mcp.servers {
            if server.name.trim().is_empty() {
                return Err(HarnessError::Config(
                    "mcp.servers[].name is empty".to_string(),
                ));
            }
            if server.command.trim().is_empty() {
                return Err(HarnessError::Config(format!(
                    "mcp server '{}' has no command",
                    server.name
                )));
            }
        }
        let provider = self.verify.oast.provider.trim().to_ascii_lowercase();
        if provider != "loopback" && provider != "interactsh" {
            return Err(HarnessError::Config(format!(
                "verify.oast.provider must be \"loopback\" or \"interactsh\", not '{}'",
                self.verify.oast.provider
            )));
        }
        if provider == "interactsh"
            && self
                .verify
                .oast
                .server_url
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            return Err(HarnessError::Config(
                "verify.oast.server_url is required for provider = \"interactsh\"".to_string(),
            ));
        }
        if self.verify.sandbox.memory_mb == 0 {
            return Err(HarnessError::Config(
                "verify.sandbox.memory_mb must be at least 1".to_string(),
            ));
        }
        if self.ledger.path.as_os_str().is_empty() {
            return Err(HarnessError::Config("ledger.path is empty".to_string()));
        }
        Ok(())
    }
}

/// Read an API key from the environment, failing loudly when absent.
pub fn llm_api_key() -> Result<String, HarnessError> {
    llm_api_key_from(LLM_KEY_ENV)
}

pub fn llm_api_key_from(env_var: &str) -> Result<String, HarnessError> {
    match std::env::var(env_var) {
        Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(HarnessError::MissingSecret(env_var.to_string())),
    }
}
