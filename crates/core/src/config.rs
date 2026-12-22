use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::clearance::SystemClearanceConfig;
use crate::error::FeralError;
use crate::planner::Creativity;
use crate::scope;

pub const LLM_KEY_ENV: &str = "FERAL_LLM_API_KEY";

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
    #[serde(default)]
    pub system_clearance: SystemClearanceConfig,
    #[serde(default)]
    pub side_effects: SideEffectsConfig,
    #[serde(default)]
    pub pacing: PacingConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub mailbox: MailboxConfig,
    #[serde(default)]
    pub variants: VariantsConfig,
    pub ledger: LedgerConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectMode {
    #[default]
    Block,
    Allow,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct SideEffectsConfig {
    pub mode: SideEffectMode,
    pub allow_patterns: Vec<String>,
    pub allow_single_recipient: bool,
    pub allowed_recipient_domains: Vec<String>,
}

impl SideEffectsConfig {
    pub fn policy(&self) -> scope::SideEffectPolicy {
        scope::SideEffectPolicy {
            mode: match self.mode {
                SideEffectMode::Block => scope::SideEffectMode::Block,
                SideEffectMode::Allow => scope::SideEffectMode::Allow,
            },
            allow_patterns: self.allow_patterns.clone(),
            allow_single_recipient: self.allow_single_recipient,
            allowed_recipient_domains: self.allowed_recipient_domains.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct PacingConfig {
    pub max_rps: Option<f64>,
    pub max_concurrent_per_host: Option<usize>,
    pub max_consecutive_auth_failures: Option<u32>,
    pub max_campaign_requests: Option<u64>,
}

impl PacingConfig {
    pub fn rate_per_second(&self, fallback: Option<f64>) -> Option<f64> {
        self.max_rps.filter(|rate| *rate > 0.0).or(fallback)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct VariantsConfig {
    pub max_per_confirmed: usize,
}

impl Default for VariantsConfig {
    fn default() -> Self {
        Self {
            max_per_confirmed: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyConfig {
    pub allow_loopback_lab: bool,
    pub engagement_header: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MailboxConfig {
    pub provider: String,
    pub base_url: Option<String>,
    pub domain: String,
    pub token_env: Option<String>,
    pub webhook_url: Option<String>,
    pub poll_interval_ms: u64,
    pub poll_timeout_secs: u64,
    pub run_id: Option<String>,
}

impl Default for MailboxConfig {
    fn default() -> Self {
        Self {
            provider: "none".to_string(),
            base_url: None,
            domain: "feral.test".to_string(),
            token_env: Some(crate::mailbox::MAILBOX_TOKEN_ENV.to_string()),
            webhook_url: None,
            poll_interval_ms: 250,
            poll_timeout_secs: 15,
            run_id: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ScopeConfig {
    pub targets: Vec<String>,
    pub exclude: Vec<String>,
    pub max_requests_per_sec: Option<u32>,
    pub expires_at: Option<String>,
    pub testing_window: Option<TestingWindow>,
    pub allowed_classes: Vec<String>,
    #[serde(default)]
    pub allow_destructive: bool,
}

impl ScopeConfig {
    pub fn authorization(&self) -> Result<scope::Authorization, String> {
        scope::Authorization::parse(
            self.expires_at.as_deref(),
            self.testing_window
                .as_ref()
                .map(|window| (window.start_utc.as_str(), window.end_utc.as_str())),
            &self.allowed_classes,
        )
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct TestingWindow {
    pub start_utc: String,
    pub end_utc: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannerKind {
    Mock,
    Llm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    #[default]
    Anthropic,
    OpenaiCompatible,
    Replay,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PlannerConfig {
    pub backend: PlannerKind,
    pub max_hypotheses: usize,
    pub model: Option<String>,
    pub provider: ProviderKind,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub replay_file: Option<PathBuf>,
    pub creativity: Creativity,
    pub triage_provider: Option<ProviderKind>,
    pub triage_model: Option<String>,
    pub triage_api_base: Option<String>,
    pub triage_api_key_env: Option<String>,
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
            creativity: Creativity::Balanced,
            triage_provider: None,
            triage_model: None,
            triage_api_base: None,
            triage_api_key_env: None,
        }
    }
}

impl PlannerConfig {
    pub fn triage_configured(&self) -> bool {
        self.triage_provider.is_some()
            || self.triage_model.is_some()
            || self.triage_api_base.is_some()
            || self.triage_api_key_env.is_some()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentsConfig {
    pub max_concurrency: usize,
    pub task_timeout_secs: u64,
    pub token_lease: Option<u64>,
    pub max_iterations: usize,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BudgetConfig {
    pub max_tokens: Option<u64>,
    pub max_tool_invocations: Option<u64>,
    pub max_cost_usd: Option<f64>,
    pub warn_at_ratio: f64,
    pub model_prices: BTreeMap<String, ModelPriceConfig>,
    pub allow_unpriced_model: bool,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_tokens: None,
            max_tool_invocations: None,
            max_cost_usd: None,
            warn_at_ratio: 0.8,
            model_prices: BTreeMap::new(),
            allow_unpriced_model: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPriceConfig {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
    #[serde(default)]
    pub cached_input_per_mtok: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SkillsConfig {
    pub dir: Option<PathBuf>,
    pub notes: Option<PathBuf>,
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
    pub image: String,
    pub port: u16,
    pub startup_timeout_secs: u64,
    pub code_image: Option<String>,
    pub code_root: Option<String>,
    pub auth: AuthConfig,
    pub sandbox: SandboxConfig,
    pub oast: OastConfig,
    pub direct_base: Option<String>,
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
            direct_base: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OastConfig {
    pub provider: String,
    pub server_url: Option<String>,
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

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    pub roles: Vec<RoleConfig>,
    pub expired_jwt: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct RoleConfig {
    pub name: String,
    pub headers: BTreeMap<String, String>,
    pub email_template: Option<String>,
    pub password: Option<String>,
    pub login: Vec<LoginStepConfig>,
    pub capture: Vec<CaptureConfig>,
    pub csrf: Option<CsrfConfig>,
    pub expired_regex: Option<String>,
    pub playwright_state: Option<PathBuf>,
    pub cookies_file: Option<PathBuf>,
    pub headers_file: Option<PathBuf>,
    pub token_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CsrfConfig {
    pub fetch_path: Option<String>,
    pub extract: CsrfExtractConfig,
    pub inject: CsrfInjectConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CsrfExtractConfig {
    pub json_pointer: Option<String>,
    pub header: Option<String>,
    pub regex: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CsrfInjectConfig {
    pub header: Option<String>,
    pub field: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct LoginStepConfig {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<Value>,
    pub capture_name: Option<String>,
    pub capture_pointer: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    pub name: String,
    pub pointer: String,
    pub header: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxConfig {
    pub readonly_rootfs: bool,
    pub memory_mb: u64,
    pub pids_limit: i64,
    pub cap_drop_all: bool,
    pub no_new_privileges: bool,
    pub network: Option<String>,
    pub tmpfs_mb: u64,
    pub env: Vec<String>,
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
            env: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct IngestConfig {
    pub openapi: Vec<PathBuf>,
    pub har: Vec<PathBuf>,
    pub burp_xml: Vec<PathBuf>,
    pub graphql: Vec<PathBuf>,
    pub sarif: Vec<PathBuf>,
}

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
    pub tool: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfig {
    pub enabled: Vec<String>,
    #[serde(default)]
    pub discovery_role: Option<String>,
    #[serde(default)]
    pub custom: Vec<CustomToolConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CustomToolConfig {
    pub name: String,
    pub binary: String,
    pub args: Vec<String>,
    pub parser: String,
    pub default_class: String,
}

impl Default for CustomToolConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            binary: String::new(),
            args: Vec::new(),
            parser: "line_url".to_string(),
            default_class: "auth_bypass".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerConfig {
    pub path: PathBuf,
}

impl EngagementConfig {
    pub fn load(path: &Path) -> Result<Self, FeralError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| FeralError::Config(format!("cannot read {}: {err}", path.display())))?;
        let mut config: Self = toml::from_str(&raw)
            .map_err(|err| FeralError::Config(format!("invalid {}: {err}", path.display())))?;
        for custom in &config.tools.custom {
            if !custom.name.trim().is_empty()
                && !config.tools.enabled.iter().any(|name| name == &custom.name)
            {
                config.tools.enabled.push(custom.name.clone());
            }
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), FeralError> {
        if self.name.trim().is_empty() {
            return Err(FeralError::Config("engagement name is empty".to_string()));
        }
        if self.scope.targets.is_empty() {
            return Err(FeralError::Config(
                "scope.targets is empty: nothing to plan against".to_string(),
            ));
        }
        for target in &self.scope.targets {
            scope::inspect(target).map_err(|err| {
                FeralError::Config(format!("invalid scope target '{target}': {err}"))
            })?;
        }
        if self.planner.max_hypotheses == 0 {
            return Err(FeralError::Config(
                "planner.max_hypotheses must be at least 1".to_string(),
            ));
        }
        if let Some(model) = &self.planner.model {
            if model.trim().is_empty() {
                return Err(FeralError::Config(
                    "planner.model is set but empty".to_string(),
                ));
            }
        }
        if let Some(model) = &self.planner.triage_model {
            if model.trim().is_empty() {
                return Err(FeralError::Config(
                    "planner.triage_model is set but empty".to_string(),
                ));
            }
        }
        if let Some(base) = &self.planner.triage_api_base {
            if base.trim().is_empty() {
                return Err(FeralError::Config(
                    "planner.triage_api_base is set but empty".to_string(),
                ));
            }
        }
        if self.planner.triage_provider == Some(ProviderKind::Replay)
            && self.planner.replay_file.is_none()
        {
            return Err(FeralError::Config(
                "planner.triage_provider = \"replay\" requires planner.replay_file".to_string(),
            ));
        }
        if self.planner.backend == PlannerKind::Llm
            && self.planner.provider == ProviderKind::Replay
            && self.planner.replay_file.is_none()
        {
            return Err(FeralError::Config(
                "planner.provider = \"replay\" requires planner.replay_file".to_string(),
            ));
        }
        if self.agents.max_concurrency == 0 {
            return Err(FeralError::Config(
                "agents.max_concurrency must be at least 1".to_string(),
            ));
        }
        if self.agents.task_timeout_secs == 0 {
            return Err(FeralError::Config(
                "agents.task_timeout_secs must be at least 1".to_string(),
            ));
        }
        if self.agents.max_iterations == 0 {
            return Err(FeralError::Config(
                "agents.max_iterations must be at least 1".to_string(),
            ));
        }
        if let Some(role) = &self.tools.discovery_role {
            if role != "anon" && !self.verify.auth.roles.iter().any(|r| &r.name == role) {
                return Err(FeralError::Config(format!(
                    "tools.discovery_role '{role}' is not a configured auth role"
                )));
            }
        }
        if self.tools.enabled.is_empty() {
            return Err(FeralError::Config(
                "tools.enabled is empty: no adapters allowed for this engagement".to_string(),
            ));
        }
        if self.skills.max_chars == 0 {
            return Err(FeralError::Config(
                "skills.max_chars must be at least 1".to_string(),
            ));
        }
        if self.verify.image.trim().is_empty() {
            return Err(FeralError::Config("verify.image is empty".to_string()));
        }
        if let Some(base) = &self.verify.direct_base {
            if !base.starts_with("http://") && !base.starts_with("https://") {
                return Err(FeralError::Config(
                    "verify.direct_base must be an http(s) URL".to_string(),
                ));
            }
        }
        if self.verify.port == 0 {
            return Err(FeralError::Config(
                "verify.port must be at least 1".to_string(),
            ));
        }
        if self.verify.startup_timeout_secs == 0 {
            return Err(FeralError::Config(
                "verify.startup_timeout_secs must be at least 1".to_string(),
            ));
        }
        if self
            .verify
            .code_image
            .as_deref()
            .is_some_and(|image| image.trim().is_empty())
        {
            return Err(FeralError::Config(
                "verify.code_image is set but empty".to_string(),
            ));
        }
        if self
            .verify
            .code_root
            .as_deref()
            .is_some_and(|root| root.trim().is_empty())
        {
            return Err(FeralError::Config(
                "verify.code_root is set but empty".to_string(),
            ));
        }
        for (index, rule) in self.scope.exclude.iter().enumerate() {
            if rule.trim().is_empty() {
                return Err(FeralError::Config(format!(
                    "scope.exclude[{index}] is empty"
                )));
            }
        }
        if self.scope.max_requests_per_sec == Some(0) {
            return Err(FeralError::Config(
                "scope.max_requests_per_sec must be at least 1".to_string(),
            ));
        }
        self.scope.authorization().map_err(FeralError::Config)?;
        let mut seen = std::collections::HashSet::new();
        for role in &self.verify.auth.roles {
            if role.name.trim().is_empty() {
                return Err(FeralError::Config(
                    "verify.auth.roles[].name is empty".to_string(),
                ));
            }
            if role.name == "anon" {
                return Err(FeralError::Config(
                    "'anon' is implicit; do not configure it as a role".to_string(),
                ));
            }
            if !seen.insert(role.name.clone()) {
                return Err(FeralError::Config(format!(
                    "duplicate auth role '{}'",
                    role.name
                )));
            }
            for step in &role.login {
                if step.path.trim().is_empty() {
                    return Err(FeralError::Config(format!(
                        "auth role '{}' has a login step without a path",
                        role.name
                    )));
                }
            }
            if let Some(csrf) = &role.csrf {
                if csrf.fetch_path.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(FeralError::Config(format!(
                        "auth role '{}' csrf requires fetch_path",
                        role.name
                    )));
                }
                if csrf.extract.json_pointer.is_none()
                    && csrf.extract.header.is_none()
                    && csrf.extract.regex.is_none()
                {
                    return Err(FeralError::Config(format!(
                        "auth role '{}' csrf.extract needs json_pointer, header or regex",
                        role.name
                    )));
                }
                if csrf.inject.header.is_none() && csrf.inject.field.is_none() {
                    return Err(FeralError::Config(format!(
                        "auth role '{}' csrf.inject needs header or field",
                        role.name
                    )));
                }
                if let Some(pattern) = &csrf.extract.regex {
                    regex::Regex::new(pattern).map_err(|err| {
                        FeralError::Config(format!(
                            "auth role '{}' csrf.extract.regex is invalid: {err}",
                            role.name
                        ))
                    })?;
                }
            }
            if let Some(pattern) = &role.expired_regex {
                regex::Regex::new(pattern).map_err(|err| {
                    FeralError::Config(format!(
                        "auth role '{}' expired_regex is invalid: {err}",
                        role.name
                    ))
                })?;
            }
        }
        for server in &self.mcp.servers {
            if server.name.trim().is_empty() {
                return Err(FeralError::Config(
                    "mcp.servers[].name is empty".to_string(),
                ));
            }
            if server.command.trim().is_empty() {
                return Err(FeralError::Config(format!(
                    "mcp server '{}' has no command",
                    server.name
                )));
            }
        }
        let provider = self.verify.oast.provider.trim().to_ascii_lowercase();
        if provider != "loopback" && provider != "interactsh" {
            return Err(FeralError::Config(format!(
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
            return Err(FeralError::Config(
                "verify.oast.server_url is required for provider = \"interactsh\"".to_string(),
            ));
        }
        if self.verify.sandbox.memory_mb == 0 {
            return Err(FeralError::Config(
                "verify.sandbox.memory_mb must be at least 1".to_string(),
            ));
        }
        if self.system_clearance.max_runtime_secs == 0 {
            return Err(FeralError::Config(
                "system_clearance.max_runtime_secs must be at least 1".to_string(),
            ));
        }
        for binary in &self.system_clearance.allowed_binaries {
            if binary.trim().is_empty() {
                return Err(FeralError::Config(
                    "system_clearance.allowed_binaries contains an empty entry".to_string(),
                ));
            }
        }
        for custom in &self.tools.custom {
            if custom.name.trim().is_empty() {
                return Err(FeralError::Config(
                    "tools.custom[].name is empty".to_string(),
                ));
            }
            if custom.binary.trim().is_empty() {
                return Err(FeralError::Config(format!(
                    "custom tool '{}' has an empty binary",
                    custom.name
                )));
            }
            if custom.parser != "jsonl_url" && custom.parser != "line_url" {
                let Some(pattern) = custom.parser.strip_prefix("regex:") else {
                    return Err(FeralError::Config(format!(
                        "custom tool '{}' has unknown parser '{}'",
                        custom.name, custom.parser
                    )));
                };
                regex::Regex::new(pattern).map_err(|err| {
                    FeralError::Config(format!(
                        "custom tool '{}' parser regex is invalid: {err}",
                        custom.name
                    ))
                })?;
            }
            custom
                .default_class
                .parse::<crate::tool::VulnClass>()
                .map_err(|_| {
                    FeralError::Config(format!(
                        "custom tool '{}' has unknown default_class '{}'",
                        custom.name, custom.default_class
                    ))
                })?;
        }
        if let Some(rate) = self.pacing.max_rps {
            if !rate.is_finite() || rate <= 0.0 {
                return Err(FeralError::Config(
                    "pacing.max_rps must be greater than 0".to_string(),
                ));
            }
        }
        if self.pacing.max_concurrent_per_host == Some(0) {
            return Err(FeralError::Config(
                "pacing.max_concurrent_per_host must be at least 1".to_string(),
            ));
        }
        if self.pacing.max_consecutive_auth_failures == Some(0) {
            return Err(FeralError::Config(
                "pacing.max_consecutive_auth_failures must be at least 1".to_string(),
            ));
        }
        if self.pacing.max_campaign_requests == Some(0) {
            return Err(FeralError::Config(
                "pacing.max_campaign_requests must be at least 1".to_string(),
            ));
        }
        if let Some(header) = self
            .proxy
            .engagement_header
            .as_deref()
            .map(str::trim)
            .filter(|header| !header.is_empty())
        {
            let (name, value) = header.split_once(':').ok_or_else(|| {
                FeralError::Config(
                    "proxy.engagement_header must use the 'Name: value' format".to_string(),
                )
            })?;
            let name = name.trim();
            let valid_name = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
            if !valid_name {
                return Err(FeralError::Config(
                    "proxy.engagement_header has an invalid header name".to_string(),
                ));
            }
            let value = value.trim();
            if value.is_empty() || value.contains(['\r', '\n']) {
                return Err(FeralError::Config(
                    "proxy.engagement_header needs a single-line value".to_string(),
                ));
            }
        }
        for (index, pattern) in self.side_effects.allow_patterns.iter().enumerate() {
            if pattern.trim().is_empty() {
                return Err(FeralError::Config(format!(
                    "side_effects.allow_patterns[{index}] is empty"
                )));
            }
        }
        for (index, domain) in self
            .side_effects
            .allowed_recipient_domains
            .iter()
            .enumerate()
        {
            let domain = domain.trim();
            if domain.is_empty() || domain.contains(['@', '/', ':', ' ']) || !domain.contains('.') {
                return Err(FeralError::Config(format!(
                    "side_effects.allowed_recipient_domains[{index}] is not a plain email domain"
                )));
            }
        }
        let mailbox_provider = self.mailbox.provider.trim().to_ascii_lowercase();
        if !matches!(
            mailbox_provider.as_str(),
            "" | "none" | "disabled" | "mailpit" | "webhook"
        ) {
            return Err(FeralError::Config(format!(
                "mailbox.provider must be \"none\", \"mailpit\" or \"webhook\", not '{}'",
                self.mailbox.provider
            )));
        }
        if mailbox_provider == "webhook"
            && self
                .mailbox
                .webhook_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            && self
                .mailbox
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
        {
            return Err(FeralError::Config(
                "mailbox.webhook_url is required for provider = \"webhook\"".to_string(),
            ));
        }
        if mailbox_provider == "mailpit" {
            if let Some(base) = self.mailbox.base_url.as_deref() {
                let base = base.trim();
                if !base.is_empty() && !base.starts_with("http://") && !base.starts_with("https://")
                {
                    return Err(FeralError::Config(
                        "mailbox.base_url must be an http(s) URL".to_string(),
                    ));
                }
            }
        }
        if !matches!(mailbox_provider.as_str(), "none" | "" | "disabled") {
            let domain = self.mailbox.domain.trim();
            if domain.is_empty() || domain.contains(['@', '/', ':', ' ']) {
                return Err(FeralError::Config(
                    "mailbox.domain must be a plain email domain".to_string(),
                ));
            }
        }
        if self.mailbox.poll_interval_ms == 0 {
            return Err(FeralError::Config(
                "mailbox.poll_interval_ms must be at least 1".to_string(),
            ));
        }
        if self.mailbox.poll_timeout_secs == 0 {
            return Err(FeralError::Config(
                "mailbox.poll_timeout_secs must be at least 1".to_string(),
            ));
        }
        if self
            .mailbox
            .token_env
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err(FeralError::Config(
                "mailbox.token_env is set but empty".to_string(),
            ));
        }
        if let Some(max_cost) = self.budget.max_cost_usd {
            if !max_cost.is_finite() || max_cost < 0.0 {
                return Err(FeralError::Config(
                    "budget.max_cost_usd must be a finite value >= 0".to_string(),
                ));
            }
        }
        if !self.budget.warn_at_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.budget.warn_at_ratio)
        {
            return Err(FeralError::Config(
                "budget.warn_at_ratio must be between 0 and 1".to_string(),
            ));
        }
        for (model, price) in &self.budget.model_prices {
            if model.trim().is_empty() {
                return Err(FeralError::Config(
                    "budget.model_prices contains an empty model name".to_string(),
                ));
            }
            if !price.input_per_mtok.is_finite()
                || price.input_per_mtok < 0.0
                || !price.output_per_mtok.is_finite()
                || price.output_per_mtok < 0.0
            {
                return Err(FeralError::Config(format!(
                    "budget.model_prices.{model} rates must be finite values >= 0"
                )));
            }
            if let Some(cached) = price.cached_input_per_mtok {
                if !cached.is_finite() || cached < 0.0 {
                    return Err(FeralError::Config(format!(
                        "budget.model_prices.{model}.cached_input_per_mtok must be a finite value >= 0"
                    )));
                }
            }
        }
        if self.ledger.path.as_os_str().is_empty() {
            return Err(FeralError::Config("ledger.path is empty".to_string()));
        }
        Ok(())
    }
}

pub fn llm_api_key() -> Result<String, FeralError> {
    llm_api_key_from(LLM_KEY_ENV)
}

pub fn llm_api_key_from(env_var: &str) -> Result<String, FeralError> {
    match std::env::var(env_var) {
        Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(FeralError::MissingSecret(env_var.to_string())),
    }
}
