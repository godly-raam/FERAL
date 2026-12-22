use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use feral_core::config::{
    AgentsConfig, AuthConfig, BudgetConfig, EngagementConfig, IngestConfig, LedgerConfig,
    McpConfig, PlannerConfig, PlannerKind, ProviderKind, ScopeConfig, SkillsConfig, ToolsConfig,
    VerifyConfig,
};
use feral_core::ledger::{tokens_per_confirmed, AttemptResult, Ledger, LedgerEntry};
use feral_core::tool::VulnClass;
use feral_core::FeralError;

use crate::report;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default = "default_hardening")]
    pub hardening: bool,
    pub scope: Vec<String>,
    #[serde(default = "default_planner")]
    pub planner: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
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
    #[serde(default)]
    pub candidates: Vec<BenchmarkCandidate>,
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
        #[serde(default)]
        query: Option<String>,
    },
}

impl BenchmarkCandidate {
    fn location(&self) -> &str {
        match self {
            BenchmarkCandidate::Simple(location) => location,
            BenchmarkCandidate::Detailed { location, .. } => location,
        }
    }

    fn query(&self) -> Option<&str> {
        match self {
            BenchmarkCandidate::Simple(_) => None,
            BenchmarkCandidate::Detailed { query, .. } => query.as_deref(),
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

fn default_hardening() -> bool {
    true
}

fn default_ledger() -> PathBuf {
    PathBuf::from("state/benchmark.db")
}

fn default_vuln_class() -> String {
    "idor".to_string()
}

impl BenchmarkSpec {
    pub fn to_config(&self) -> Result<EngagementConfig, FeralError> {
        let backend = match self.planner.as_str() {
            "mock" => PlannerKind::Mock,
            "llm" => PlannerKind::Llm,
            other => {
                return Err(FeralError::Config(format!(
                    "benchmark planner '{other}' is not implemented (mock, llm)"
                )))
            }
        };
        let provider = match self.provider.as_deref().unwrap_or("anthropic") {
            "anthropic" => ProviderKind::Anthropic,
            "openai_compatible" | "openai-compatible" => ProviderKind::OpenaiCompatible,
            "replay" => ProviderKind::Replay,
            other => {
                return Err(FeralError::Config(format!(
                    "benchmark provider '{other}' is not implemented"
                )))
            }
        };
        let mut verify = VerifyConfig::default();
        if let Some(image) = &self.image {
            verify.image = image.clone();
        }
        verify.auth = self.auth.clone();
        if let Some(port) = self.port {
            verify.port = port;
        }
        verify.sandbox.env = self.env.clone();
        verify.sandbox.network = self.network.clone();
        if !self.hardening {
            verify.sandbox.cap_drop_all = false;
            verify.sandbox.no_new_privileges = false;
        }

        let config = EngagementConfig {
            name: self.name.clone(),
            scope: ScopeConfig {
                targets: self.scope.clone(),
                ..ScopeConfig::default()
            },
            planner: PlannerConfig {
                backend,
                max_hypotheses: self.max_hypotheses,
                model: self.model.clone(),
                provider,
                base_url: self.base_url.clone(),
                api_key_env: self.api_key_env.clone(),
                replay_file: self.replay_file.clone(),
                creativity: Default::default(),
                ..PlannerConfig::default()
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
                custom: Vec::new(),
            },
            budget: BudgetConfig {
                max_tokens: self.budget.max_tokens,
                max_tool_invocations: self.budget.max_tool_invocations,
                ..BudgetConfig::default()
            },
            skills: SkillsConfig {
                dir: self.skills_dir.clone(),
                ..SkillsConfig::default()
            },
            verify,
            ingest: IngestConfig::default(),
            mcp: McpConfig::default(),
            system_clearance: Default::default(),
            side_effects: Default::default(),
            pacing: Default::default(),
            proxy: Default::default(),
            mailbox: Default::default(),
            variants: Default::default(),
            ledger: LedgerConfig {
                path: self.ledger.clone(),
            },
        };
        config.validate()?;
        Ok(config)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Scorecard {
    pub benchmark: String,
    pub provider: String,
    pub model: String,
    pub ground_truth_total: usize,
    pub confirmed_true_positives: usize,
    pub rejected_false_positives: usize,
    pub inconclusive_count: usize,
    pub precision_pct: f64,
    pub recall_pct: f64,
    pub endpoint_coverage_pct: f64,
    pub wall_clock_secs: f64,
    pub total_tokens: u64,
    pub tokens_per_confirmed_finding: Option<u64>,
    pub missed: Vec<String>,
}

fn route_key(location: &str) -> String {
    let location = location.trim();
    let location = match location.split_once(char::is_whitespace) {
        Some((head, tail))
            if matches!(
                head.to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) =>
        {
            tail.trim()
        }
        _ => location,
    };
    let location = location
        .find(" {")
        .map(|index| &location[..index])
        .unwrap_or(location);
    let path = match location.find("://") {
        Some(index) => {
            let rest = &location[index + 3..];
            match rest.find('/') {
                Some(slash) => &rest[slash..],
                None => "/",
            }
        }
        None => location,
    };
    let path = path.split('?').next().unwrap_or(path);
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

fn percent(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 * 10000.0 / total as f64).round() / 100.0
    }
}

fn matches_ground_truth(spec: &BenchmarkSpec, entry: &LedgerEntry) -> bool {
    let key = route_key(&entry.endpoint_or_target);
    spec.candidates.iter().any(|candidate| {
        route_key(candidate.location()) == key && candidate.class() == entry.hypothesis
    })
}

pub fn score(
    spec: &BenchmarkSpec,
    entries: &[LedgerEntry],
    endpoint_coverage_pct: f64,
    wall_clock_secs: f64,
    total_tokens: u64,
) -> Scorecard {
    let confirmed = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Confirmed)
        .collect::<Vec<_>>();
    let true_positives = confirmed
        .iter()
        .filter(|entry| matches_ground_truth(spec, entry))
        .count();
    let false_positives = confirmed.len() - true_positives;
    let rejected_false_positives = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Rejected)
        .filter(|entry| !matches_ground_truth(spec, entry))
        .count();
    let inconclusive_count = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Inconclusive)
        .count();
    let missed = spec
        .candidates
        .iter()
        .filter(|candidate| {
            !confirmed.iter().any(|entry| {
                route_key(candidate.location()) == route_key(&entry.endpoint_or_target)
                    && candidate.class() == entry.hypothesis
            })
        })
        .map(|candidate| candidate.location().to_string())
        .collect();

    Scorecard {
        benchmark: spec.name.clone(),
        provider: spec
            .provider
            .clone()
            .unwrap_or_else(|| "anthropic".to_string()),
        model: spec
            .model
            .clone()
            .unwrap_or_else(|| "(provider default)".to_string()),
        ground_truth_total: spec.candidates.len(),
        confirmed_true_positives: true_positives,
        rejected_false_positives,
        inconclusive_count,
        precision_pct: percent(true_positives, true_positives + false_positives),
        recall_pct: percent(true_positives, spec.candidates.len()),
        endpoint_coverage_pct: (endpoint_coverage_pct * 100.0).round() / 100.0,
        wall_clock_secs: (wall_clock_secs * 10.0).round() / 10.0,
        total_tokens,
        tokens_per_confirmed_finding: tokens_per_confirmed(total_tokens, true_positives),
        missed,
    }
}

impl Scorecard {
    pub fn to_json(&self) -> Result<String, FeralError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| FeralError::Config(format!("scorecard json: {err}")))
    }

    pub fn to_markdown(&self) -> String {
        let tokens = self
            .tokens_per_confirmed_finding
            .map(|value| value.to_string())
            .unwrap_or_else(|| "n/a".to_string());
        let mut out = String::new();
        out.push_str(&format!("## Scorecard — {}\n\n", self.benchmark));
        out.push_str("| metric | value |\n|---|---|\n");
        out.push_str(&format!("| provider | {} |\n", self.provider));
        out.push_str(&format!("| model | {} |\n", self.model));
        out.push_str(&format!(
            "| ground truth total | {} |\n",
            self.ground_truth_total
        ));
        out.push_str(&format!(
            "| confirmed true positives | {} |\n",
            self.confirmed_true_positives
        ));
        out.push_str(&format!(
            "| rejected false positives | {} |\n",
            self.rejected_false_positives
        ));
        out.push_str(&format!("| inconclusive | {} |\n", self.inconclusive_count));
        out.push_str(&format!("| precision | {:.2}% |\n", self.precision_pct));
        out.push_str(&format!("| recall | {:.2}% |\n", self.recall_pct));
        out.push_str(&format!(
            "| endpoint coverage | {:.2}% |\n",
            self.endpoint_coverage_pct
        ));
        out.push_str(&format!("| wall clock | {:.1} s |\n", self.wall_clock_secs));
        out.push_str(&format!("| total tokens | {} |\n", self.total_tokens));
        out.push_str(&format!("| tokens per confirmed finding | {tokens} |\n"));
        if !self.missed.is_empty() {
            out.push_str(&format!(
                "\nMissed ground truth: {}\n",
                self.missed.join(", ")
            ));
        }
        out
    }
}

pub async fn run(
    spec_path: &Path,
    out: Option<&Path>,
    json: bool,
    markdown: bool,
) -> Result<(), FeralError> {
    let raw = std::fs::read_to_string(spec_path)
        .map_err(|err| FeralError::Config(format!("cannot read {}: {err}", spec_path.display())))?;
    let spec: BenchmarkSpec = serde_yaml_ng::from_str(&raw).map_err(|err| {
        FeralError::Config(format!("invalid benchmark {}: {err}", spec_path.display()))
    })?;
    let config = spec.to_config()?;

    if config.ledger.path.exists() {
        std::fs::remove_file(&config.ledger.path)?;
    }

    println!("benchmark: {}", config.name);
    if let Some(description) = &spec.description {
        println!("  {description}");
    }

    let started = Instant::now();
    let (summary, _) = crate::run_engagement(&config, crate::project::Workflow::Full).await?;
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
        let target = match candidate.query() {
            Some(query) => format!("POST {target} {}", serde_json::json!({ "query": query })),
            None => target,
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
    let spend = ledger.llm_spend_summary().await?;
    let coverage = ledger.endpoint_coverage().await?;
    let total_tokens = summary.tokens + entries.iter().map(|entry| entry.cost_tokens).sum::<u64>();
    let card = score(
        &spec,
        &entries,
        coverage.coverage_pct,
        elapsed.as_secs_f64(),
        total_tokens,
    );
    let card_markdown = card.to_markdown();
    let report_markdown = report::render_with_spend(
        &config,
        &entries,
        &proofs,
        Some(elapsed),
        summary.tokens,
        &spend,
    );
    let report_markdown = report_markdown.replacen(
        "## Summary",
        &format!(
            "{}\n{}\n## Summary",
            run_header(&spec, spec_path, elapsed),
            card_markdown
        ),
        1,
    );

    if json {
        println!();
        println!("{}", card.to_json()?);
    }
    if markdown {
        println!();
        print!("{card_markdown}");
    }

    let out_path = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(format!("benchmarks/reports/{}.md", config.name)));
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&out_path, report_markdown)?;

    println!();
    println!("benchmark seeded candidates: {seeded}");
    println!(
        "true positives:              {}",
        card.confirmed_true_positives
    );
    println!("precision:                   {:.2}%", card.precision_pct);
    println!("recall:                      {:.2}%", card.recall_pct);
    println!("planner tokens:              {}", summary.tokens);
    println!("wall clock:                  {:.1}s", elapsed.as_secs_f64());
    println!("report:                      {}", out_path.display());
    Ok(())
}

fn run_header(spec: &BenchmarkSpec, spec_path: &Path, elapsed: std::time::Duration) -> String {
    let model = spec
        .model
        .clone()
        .unwrap_or_else(|| "(provider default)".to_string());
    let base_url = spec
        .base_url
        .clone()
        .unwrap_or_else(|| "(provider default)".to_string());
    let provider = spec
        .provider
        .clone()
        .unwrap_or_else(|| "anthropic".to_string());
    format!(
        "## Run configuration\n\n| field | value |\n|---|---|\n| benchmark | {} |\n| spec | {} |\n| planner | {} |\n| provider | {provider} |\n| model | {model} |\n| base url | {base_url} |\n| wall clock | {:.1} s |\n",
        spec.name,
        spec_path.display(),
        spec.planner,
        elapsed.as_secs_f64()
    )
}

fn ensure_leading_slash(location: &str) -> String {
    if location.starts_with('/') {
        location.to_string()
    } else {
        format!("/{location}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use feral_core::ledger::Endpoint;
    use feral_core::tool::VulnClass;
    use std::str::FromStr;

    fn load(name: &str) -> BenchmarkSpec {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../benchmarks")
            .join(name);
        let raw = std::fs::read_to_string(&path).unwrap();
        serde_yaml_ng::from_str(&raw).unwrap()
    }

    async fn card_for(name: &str, rows: &[(&str, &str, AttemptResult)]) -> Scorecard {
        let spec = load(name);
        let base = spec.scope.first().cloned().unwrap_or_default();
        let ledger = Ledger::in_memory().await.unwrap();
        for candidate in &spec.candidates {
            ledger
                .record_endpoint(&Endpoint {
                    target: base.clone(),
                    method: "GET".to_string(),
                    route: candidate.location().to_string(),
                    parameter: None,
                    technology: None,
                    source: "fixture".to_string(),
                })
                .await
                .unwrap();
        }
        for (location, class, result) in rows {
            let entry = LedgerEntry::new(
                format!("{}{}", base.trim_end_matches('/'), location),
                VulnClass::from_str(class).unwrap(),
                "fixture",
                "agent-1",
                *result,
                100,
            );
            ledger.record(&entry).await.unwrap();
        }
        let entries = ledger.entries().await.unwrap();
        let coverage = ledger.endpoint_coverage().await.unwrap();
        score(&spec, &entries, coverage.coverage_pct, 12.5, 600)
    }

    #[tokio::test]
    async fn juice_shop_scorecard_counts_true_positives() {
        let card = card_for(
            "juice-shop.yaml",
            &[
                ("/rest/basket/7", "idor", AttemptResult::Confirmed),
                ("/api/Users", "auth_bypass", AttemptResult::Confirmed),
                ("/api/Products/1", "idor", AttemptResult::Rejected),
            ],
        )
        .await;
        assert_eq!(card.ground_truth_total, 3);
        assert_eq!(card.confirmed_true_positives, 2);
        assert_eq!(card.rejected_false_positives, 0);
        assert_eq!(card.precision_pct, 100.0);
        assert_eq!(card.recall_pct, 66.67);
        assert_eq!(card.tokens_per_confirmed_finding, Some(300));
        assert_eq!(card.missed, vec!["/api/Products/1".to_string()]);
        assert!(card.endpoint_coverage_pct > 0.0);
    }

    #[tokio::test]
    async fn dvga_scorecard_scores_per_operation() {
        let card = card_for(
            "dvga.yaml",
            &[
                ("/graphql#paste", "idor", AttemptResult::Confirmed),
                ("/graphql#audits", "auth_bypass", AttemptResult::Confirmed),
                (
                    "/graphql#systemDiagnostics",
                    "auth_bypass",
                    AttemptResult::Rejected,
                ),
                ("/graphql#deprecated", "idor", AttemptResult::Confirmed),
            ],
        )
        .await;
        assert_eq!(card.ground_truth_total, 5);
        assert_eq!(card.confirmed_true_positives, 2);
        assert_eq!(card.precision_pct, 66.67);
        assert_eq!(card.recall_pct, 40.0);
        let json = card.to_json().unwrap();
        assert!(json.contains("\"ground_truth_total\": 5"));
        let markdown = card.to_markdown();
        assert!(markdown.contains("| recall | 40.00% |"));
        assert!(markdown.contains("| precision | 66.67% |"));
    }

    #[tokio::test]
    async fn empty_run_scores_zero_without_division_error() {
        let card = card_for("dvga.yaml", &[]).await;
        assert_eq!(card.precision_pct, 0.0);
        assert_eq!(card.recall_pct, 0.0);
        assert_eq!(card.tokens_per_confirmed_finding, None);
    }

    #[tokio::test]
    async fn all_benchmark_manifests_parse_and_build_config() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks");
        let mut count = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
                continue;
            }
            let raw = std::fs::read_to_string(&path).unwrap();
            let spec: BenchmarkSpec = serde_yaml_ng::from_str(&raw)
                .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            spec.to_config().unwrap();
            count += 1;
        }
        assert!(count >= 5);
        let dvga = load("dvga.yaml");
        assert_eq!(dvga.port, Some(5013));
        assert_eq!(dvga.env, vec!["WEB_HOST=0.0.0.0".to_string()]);
        assert!(dvga.candidates.iter().any(
            |candidate| candidate.location() == "/graphql#users" && candidate.query().is_some()
        ));
        let crapi = load("crapi.yaml");
        assert_eq!(crapi.port, Some(80));
        assert_eq!(crapi.network.as_deref(), Some("docker_default"));
        assert!(!crapi.hardening);
        assert!(!crapi.env.is_empty());
    }
}
