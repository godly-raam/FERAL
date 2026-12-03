//! Lab benchmark runner: one declarative YAML file describes the scope, tools,
//! budget and the known lab cases to replay, so results are comparable across
//! runs.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Instant;

use serde::Deserialize;

use harness_core::config::{
    AgentsConfig, AuthConfig, BudgetConfig, EngagementConfig, IngestConfig, LedgerConfig,
    McpConfig, PlannerConfig, PlannerKind, ProviderKind, ScopeConfig, SkillsConfig, ToolsConfig,
    VerifyConfig,
};
use harness_core::ledger::{AttemptResult, Ledger, LedgerEntry};
use harness_core::tool::VulnClass;
use harness_core::HarnessError;

use crate::report;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    pub scope: Vec<String>,
    #[serde(default = "default_planner")]
    pub planner: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub replay_file: Option<PathBuf>,
    #[serde(default = "default_max_hypotheses")]
    pub max_hypotheses: usize,
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    #[serde(default)]
    pub task_timeout_secs: Option<u64>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub skills_dir: Option<PathBuf>,
    /// Known lab cases: a path like `/rest/basket/7`, a full URL, or an object
    /// with an explicit `vuln_class`.
    #[serde(default)]
    pub candidates: Vec<BenchmarkCandidate>,
    /// Named roles for authenticated replay, exactly as in an engagement.
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub budget: BudgetSpec,
    #[serde(default = "default_ledger")]
    pub ledger: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum BenchmarkCandidate {
    Simple(String),
    Detailed {
        location: String,
        #[serde(default = "default_vuln_class")]
        vuln_class: String,
    },
}

impl BenchmarkCandidate {
    fn location(&self) -> &str {
        match self {
            BenchmarkCandidate::Simple(location) => location,
            BenchmarkCandidate::Detailed { location, .. } => location,
        }
    }

    fn class(&self) -> VulnClass {
        match self {
            BenchmarkCandidate::Simple(_) => VulnClass::Idor,
            BenchmarkCandidate::Detailed { vuln_class, .. } => {
                VulnClass::from_str(vuln_class).unwrap_or(VulnClass::Idor)
            }
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BudgetSpec {
    pub max_tokens: Option<u64>,
    pub max_tool_invocations: Option<u64>,
}

fn default_planner() -> String {
    "mock".to_string()
}

fn default_max_hypotheses() -> usize {
    5
}

fn default_ledger() -> PathBuf {
    PathBuf::from("state/benchmark.db")
}

fn default_vuln_class() -> String {
    "idor".to_string()
}

impl BenchmarkSpec {
    pub fn to_config(&self) -> Result<EngagementConfig, HarnessError> {
        let backend = match self.planner.as_str() {
            "mock" => PlannerKind::Mock,
            "llm" => PlannerKind::Llm,
            other => {
                return Err(HarnessError::Config(format!(
                    "benchmark planner '{other}' is not implemented (mock, llm)"
                )))
            }
        };
        let provider = match self.provider.as_deref().unwrap_or("anthropic") {
            "anthropic" => ProviderKind::Anthropic,
            "openai_compatible" | "openai-compatible" => ProviderKind::OpenaiCompatible,
            "replay" => ProviderKind::Replay,
            other => {
                return Err(HarnessError::Config(format!(
                    "benchmark provider '{other}' is not implemented"
                )))
            }
        };
        let mut verify = VerifyConfig::default();
        if let Some(image) = &self.image {
            verify.image = image.clone();
        }
        verify.auth = self.auth.clone();

        let config = EngagementConfig {
            name: self.name.clone(),
            scope: ScopeConfig {
                targets: self.scope.clone(),
                ..ScopeConfig::default()
            },
            planner: PlannerConfig {
                backend,
                max_hypotheses: self.max_hypotheses,
                model: None,
                provider,
                base_url: None,
                api_key_env: None,
                replay_file: self.replay_file.clone(),
            },
            agents: AgentsConfig {
                max_concurrency: self.max_concurrency.unwrap_or(8),
                task_timeout_secs: self.task_timeout_secs.unwrap_or(120),
                ..AgentsConfig::default()
            },
            tools: ToolsConfig {
                enabled: if self.tools.is_empty() {
                    vec!["mock".to_string()]
                } else {
                    self.tools.clone()
                },
                discovery_role: None,
            },
            budget: BudgetConfig {
                max_tokens: self.budget.max_tokens,
                max_tool_invocations: self.budget.max_tool_invocations,
            },
            skills: SkillsConfig {
                dir: self.skills_dir.clone(),
                ..SkillsConfig::default()
            },
            verify,
            ingest: IngestConfig::default(),
            mcp: McpConfig::default(),
            ledger: LedgerConfig {
                path: self.ledger.clone(),
            },
        };
        config.validate()?;
        Ok(config)
    }
}

pub async fn run(spec_path: &Path, out: Option<&Path>) -> Result<(), HarnessError> {
    let raw = std::fs::read_to_string(spec_path).map_err(|err| {
        HarnessError::Config(format!("cannot read {}: {err}", spec_path.display()))
    })?;
    let spec: BenchmarkSpec = serde_yaml::from_str(&raw).map_err(|err| {
        HarnessError::Config(format!("invalid benchmark {}: {err}", spec_path.display()))
    })?;
    let config = spec.to_config()?;

    // Benchmarks measure a fresh run; a stale ledger would change every number.
    if config.ledger.path.exists() {
        std::fs::remove_file(&config.ledger.path)?;
    }

    println!("benchmark: {}", config.name);
    if let Some(description) = &spec.description {
        println!("  {description}");
    }

    let started = Instant::now();
    let planner = crate::build_planner_for(&config).await?;
    let (summary, _) = crate::run_engagement(&config, planner.as_ref()).await?;
    summary.report(&config.name, summary.attempted as i64);

    let ledger = Ledger::open(&config.ledger.path).await?;
    let base = config.scope.targets.first().cloned().unwrap_or_default();
    let mut seeded = 0usize;
    for candidate in &spec.candidates {
        let location = candidate.location();
        let target = if location.starts_with("http://") || location.starts_with("https://") {
            location.to_string()
        } else {
            format!(
                "{}{}",
                base.trim_end_matches('/'),
                ensure_leading_slash(location)
            )
        };
        ledger
            .record(&LedgerEntry::new(
                target,
                candidate.class(),
                format!("benchmark seed: known lab case {location}"),
                "benchmark-seed",
                AttemptResult::FoundCandidate,
                0,
            ))
            .await?;
        seeded += 1;
    }

    let stats = crate::verify_config(&config).await?;
    stats.report();
    let elapsed = started.elapsed();

    let entries = ledger.entries().await?;
    let proofs = ledger.proofs().await?;
    let markdown = report::render(&config, &entries, &proofs, Some(elapsed));

    let out_path = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(format!("benchmarks/reports/{}.md", config.name)));
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&out_path, markdown)?;

    println!();
    println!("benchmark seeded candidates: {seeded}");
    println!("wall clock:                  {:.1}s", elapsed.as_secs_f64());
    println!("report:                      {}", out_path.display());
    Ok(())
}

fn ensure_leading_slash(location: &str) -> String {
    if location.starts_with('/') {
        location.to_string()
    } else {
        format!("/{location}")
    }
}
