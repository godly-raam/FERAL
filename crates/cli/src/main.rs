mod benchmark;
mod report;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use harness_adapters_burp::BurpTool;
use harness_adapters_mock::MockTool;
use harness_adapters_nuclei::NucleiTool;
use harness_adapters_radare2::Radare2Tool;
use harness_adapters_semgrep::SemgrepTool;
use harness_core::chain::{ChainReasoner, ClaudeChainReasoner, RuleChainReasoner};
use harness_core::config::{self, EngagementConfig, PlannerKind};
use harness_core::ledger::{AttemptResult, Ledger, LedgerEntry, ProofRecord};
use harness_core::orchestrator::{
    Budget, EngagementSummary, MockPlanner, Orchestrator, Planner, ToolRegistry,
};
use harness_core::planner::{ClaudePlanner, DEFAULT_CLAUDE_MODEL};
use harness_core::scope::Scope;
use harness_core::tool::{Finding, SecurityTool, ToolTask, VulnClass};
use harness_core::HarnessError;
use harness_rag::{MethodologyPlanner, MethodologyStore};
use harness_verify::{
    AuthBypassVerifier, CallbackVerifier, Candidate, CodeExecVerifier, CodeVulnVerifier,
    CrashVerifier, IdorVerifier, Sandbox, Verdict, VerificationEngine,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "harness", version, about = "AI security harness control plane")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run one engagement from a config file
    Engage {
        #[arg(long, default_value = "configs/engagement.example.toml")]
        config: PathBuf,
        /// Ingest this markdown playbook and plan from retrieved techniques
        #[arg(long)]
        methodology: Option<PathBuf>,
        /// Comma-separated adapter allowlist, overriding tools.enabled
        #[arg(long)]
        tools: Option<String>,
        /// Override budget.max_tokens
        #[arg(long = "budget-tokens")]
        budget_tokens: Option<u64>,
        /// Override budget.max_tool_invocations
        #[arg(long = "budget-invocations")]
        budget_invocations: Option<u64>,
    },
    /// Re-run FoundCandidate ledger rows in an isolated container before confirming
    Verify {
        #[arg(long, default_value = "configs/engagement.example.toml")]
        config: PathBuf,
    },
    /// Scan a source tree with semgrep and queue each hit for code verification
    Code {
        #[arg(long, default_value = "configs/engagement.example.toml")]
        config: PathBuf,
        /// Source tree to scan; defaults to the first scope target
        #[arg(long)]
        target: Option<PathBuf>,
        /// semgrep rule config: "auto" (registry) or a local file/directory
        #[arg(long, default_value = "auto")]
        rules: String,
    },
    /// Second planning pass: propose multi-step chains from confirmed findings
    Chain {
        #[arg(long, default_value = "configs/engagement.example.toml")]
        config: PathBuf,
    },
    /// Serve the live ledger dashboard (read-only, loopback)
    Serve {
        #[arg(long, default_value = "configs/engagement.example.toml")]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8081")]
        bind: String,
    },
    /// Render a markdown report from the ledger and proof artifacts
    Report {
        #[arg(long, default_value = "configs/engagement.example.toml")]
        config: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run a lab benchmark described by a YAML file, then write its report
    Benchmark {
        #[arg(long = "benchmark")]
        benchmark: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Default)]
struct EngageOverrides {
    methodology: Option<PathBuf>,
    tools: Option<String>,
    budget_tokens: Option<u64>,
    budget_invocations: Option<u64>,
}

#[tokio::main]
async fn main() -> ExitCode {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), HarnessError> {
    let cli = Cli::parse();
    match cli.command {
        Command::Engage {
            config,
            methodology,
            tools,
            budget_tokens,
            budget_invocations,
        } => {
            engage(
                &config,
                EngageOverrides {
                    methodology,
                    tools,
                    budget_tokens,
                    budget_invocations,
                },
            )
            .await
        }
        Command::Verify { config } => {
            let stats = run_verification(&config).await?;
            stats.report();
            Ok(())
        }
        Command::Code {
            config,
            target,
            rules,
        } => code_scan(&config, target.as_deref(), &rules).await,
        Command::Chain { config } => chain_pass(&config).await,
        Command::Serve { config, bind } => serve(&config, &bind).await,
        Command::Report { config, out } => write_report(&config, out.as_deref()).await,
        Command::Benchmark { benchmark, out } => benchmark::run(&benchmark, out.as_deref()).await,
    }
}

async fn engage(config_path: &Path, overrides: EngageOverrides) -> Result<(), HarnessError> {
    let mut config = EngagementConfig::load(config_path)?;
    apply_overrides(&mut config, overrides);

    let planner = build_planner_for(&config).await?;
    tracing::info!(engagement = %config.name, "starting engagement");
    let (summary, ledger_entries) = run_engagement(&config, planner.as_ref()).await?;

    println!();
    summary.report(&config.name, ledger_entries);
    Ok(())
}

fn apply_overrides(config: &mut EngagementConfig, overrides: EngageOverrides) {
    if let Some(path) = overrides.methodology {
        config.methodology.file = Some(path);
    }
    if let Some(tools) = overrides.tools {
        config.tools.enabled = tools
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Some(tokens) = overrides.budget_tokens {
        config.budget.max_tokens = Some(tokens);
    }
    if let Some(invocations) = overrides.budget_invocations {
        config.budget.max_tool_invocations = Some(invocations);
    }
}

pub(crate) async fn run_engagement(
    config: &EngagementConfig,
    planner: &dyn Planner,
) -> Result<(EngagementSummary, i64), HarnessError> {
    let registry = build_registry(&config.tools.enabled)?;
    let ledger = Ledger::open(&config.ledger.path).await?;
    let orchestrator = Orchestrator::new(registry, ledger, "agent-1")
        .with_max_concurrency(config.agents.max_concurrency)
        .with_task_timeout(Duration::from_secs(config.agents.task_timeout_secs))
        .with_budget(Budget {
            max_tokens: config.budget.max_tokens,
            max_tool_invocations: config.budget.max_tool_invocations,
        });

    let scope = Scope::new(config.scope.targets.clone());
    let summary = orchestrator
        .run(planner, &scope, &config.tools.enabled)
        .await?;
    let entries = orchestrator.ledger().len().await?;
    Ok((summary, entries))
}

/// Independently replay every FoundCandidate row. A row only becomes confirmed
/// when the verifier produces a proof artifact; otherwise it is discarded with
/// the verifier's reason recorded next to it.
pub(crate) struct VerifyStats {
    pub total: usize,
    pub confirmed: usize,
    pub discarded: usize,
    pub skipped: usize,
    pub errors: usize,
}

impl VerifyStats {
    pub fn report(&self) {
        println!();
        println!("candidates: {}", self.total);
        println!("confirmed:  {}", self.confirmed);
        println!("discarded:  {}", self.discarded);
        println!("skipped:    {}", self.skipped);
        println!("errors:     {}", self.errors);
    }
}

pub(crate) async fn run_verification(config_path: &Path) -> Result<VerifyStats, HarnessError> {
    let config = EngagementConfig::load(config_path)?;
    verify_config(&config).await
}

pub(crate) async fn verify_config(config: &EngagementConfig) -> Result<VerifyStats, HarnessError> {
    let ledger = Ledger::open(&config.ledger.path).await?;

    let candidates = ledger.candidates().await?;
    let total = candidates.len();
    let mut stats = VerifyStats {
        total,
        confirmed: 0,
        discarded: 0,
        skipped: 0,
        errors: 0,
    };
    if candidates.is_empty() {
        println!("no FoundCandidate entries to verify");
        return Ok(stats);
    }

    let sandbox = Sandbox::connect(
        &config.verify.image,
        config.verify.port,
        Duration::from_secs(config.verify.startup_timeout_secs),
    )
    .await
    .map_err(|err| HarnessError::Config(format!("verification sandbox unavailable: {err}")))?;
    // The code-vuln verifier goes first: its candidates carry a semgrep rule id
    // and must not be claimed by another class verifier.
    let engine = match &config.verify.code_image {
        Some(image) => {
            let root = config
                .verify
                .code_root
                .clone()
                .unwrap_or_else(|| ".".to_string());
            VerificationEngine::new(
                sandbox,
                Box::new(CodeVulnVerifier::new(image.clone(), root)),
            )
            .with_verifier(Box::new(IdorVerifier::new()))
        }
        None => VerificationEngine::new(sandbox, Box::new(IdorVerifier::new())),
    };
    let mut engine = engine
        .with_verifier(Box::new(CallbackVerifier::new()))
        .with_verifier(Box::new(AuthBypassVerifier::new()));
    if let Some(image) = &config.verify.crash_image {
        let binary = config
            .verify
            .crash_binary
            .clone()
            .unwrap_or_else(|| "/sample".to_string());
        engine = engine.with_verifier(Box::new(CrashVerifier::new(image.clone(), binary)));
    }
    let engine = engine.with_verifier(Box::new(CodeExecVerifier::new()));

    for entry in candidates {
        let candidate = Candidate {
            target: entry.endpoint_or_target.clone(),
            location: entry.endpoint_or_target.clone(),
            class: entry.hypothesis,
            technique: entry.technique.clone(),
        };

        match engine.verify(&candidate).await {
            Ok(Some(Verdict::Confirmed(artifact))) => {
                // Proof first: a confirmed row must never exist without one.
                ledger
                    .record_proof(&ProofRecord::new(
                        entry.id,
                        AttemptResult::Confirmed,
                        Some(artifact.kind.as_str().to_string()),
                        artifact.evidence.clone(),
                        artifact.reproducible_steps.clone(),
                    ))
                    .await?;
                ledger
                    .set_result(entry.id, AttemptResult::Confirmed)
                    .await?;
                stats.confirmed += 1;
                println!("confirmed: {} -- {}", candidate.location, artifact.evidence);
            }
            Ok(Some(Verdict::Discarded { reason })) => {
                ledger
                    .record_proof(&ProofRecord::new(
                        entry.id,
                        AttemptResult::Discarded,
                        None,
                        reason.clone(),
                        vec!["Independent replay produced no proof artifact".to_string()],
                    ))
                    .await?;
                ledger
                    .set_result(entry.id, AttemptResult::Discarded)
                    .await?;
                stats.discarded += 1;
                println!("discarded: {} -- {reason}", candidate.location);
            }
            Ok(None) => {
                stats.skipped += 1;
                eprintln!(
                    "skipped {}: no verifier or reproduction recipe for class {}",
                    candidate.location, candidate.class
                );
            }
            Err(err) => {
                stats.errors += 1;
                eprintln!("error verifying {}: {err}", candidate.location);
            }
        }
    }
    Ok(stats)
}

/// Static source scan. Each semgrep hit becomes its own ledger row, because
/// verification is per finding (file, line and rule id), not per scan.
async fn code_scan(
    config_path: &Path,
    target: Option<&Path>,
    rules: &str,
) -> Result<(), HarnessError> {
    let config = EngagementConfig::load(config_path)?;
    let target = match target {
        Some(path) => path.to_path_buf(),
        None => config
            .scope
            .targets
            .first()
            .map(PathBuf::from)
            .ok_or_else(|| {
                HarnessError::Config(
                    "scope.targets is empty: pass --target with a source tree".to_string(),
                )
            })?,
    };
    if !target.exists() {
        return Err(HarnessError::Config(format!(
            "code target '{}' does not exist",
            target.display()
        )));
    }

    let tool = SemgrepTool::new().with_config(rules);
    let output = tool
        .invoke(ToolTask::new(
            target.to_string_lossy().to_string(),
            VulnClass::Other,
            "semgrep static source analysis",
        ))
        .await
        .map_err(|err| HarnessError::Config(format!("semgrep scan failed: {err}")))?;

    let ledger = Ledger::open(&config.ledger.path).await?;
    let mut queued = 0usize;
    for finding in &output.findings {
        if ledger
            .already_tried(&finding.location, finding.vuln_class)
            .await?
        {
            println!(
                "skip {} {}: already attempted",
                finding.vuln_class, finding.location
            );
            continue;
        }
        ledger
            .record(
                &LedgerEntry::new(
                    finding.location.clone(),
                    finding.vuln_class,
                    format!("semgrep: {}", finding.evidence),
                    "semgrep",
                    AttemptResult::FoundCandidate,
                    0,
                )
                .with_duration(0),
            )
            .await?;
        queued += 1;
        println!(
            "queued [{}] {} -- {}",
            finding.vuln_class, finding.location, finding.evidence
        );
    }

    println!(
        "\nsemgrep findings queued: {queued} from {}; run `verify` to replay each with a generated reproduction",
        target.display()
    );
    Ok(())
}

/// Second pass over confirmed rows: propose steps that were not reachable
/// before, link them with a shared `chain_id`, and queue them for replay. Each
/// step still has to survive its own verifier when `verify` runs.
async fn chain_pass(config_path: &Path) -> Result<(), HarnessError> {
    let config = EngagementConfig::load(config_path)?;
    let ledger = Ledger::open(&config.ledger.path).await?;
    let confirmed = ledger.confirmed().await?;
    if confirmed.is_empty() {
        println!("no confirmed findings to chain");
        return Ok(());
    }

    let reasoner: Box<dyn ChainReasoner> = match config.planner.backend {
        PlannerKind::Llm => {
            let api_key = config::llm_api_key()?;
            let model = config
                .planner
                .model
                .clone()
                .unwrap_or_else(|| DEFAULT_CLAUDE_MODEL.to_string());
            Box::new(ClaudeChainReasoner::new(api_key, model))
        }
        PlannerKind::Mock => Box::new(RuleChainReasoner),
    };

    let steps = reasoner.propose(&confirmed).await?;
    if steps.is_empty() {
        println!(
            "no chain steps proposed from {} confirmed findings",
            confirmed.len()
        );
        return Ok(());
    }

    let mut queued = 0usize;
    for (index, step) in steps.iter().enumerate() {
        if ledger.already_tried(&step.location, step.class).await? {
            println!("skip {} {}: already attempted", step.class, step.location);
            continue;
        }

        // A step joins its parent's chain, or starts one when the parent was a
        // standalone finding.
        let chain_id = step
            .depends_on
            .iter()
            .find_map(|parent_id| {
                confirmed
                    .iter()
                    .find(|entry| entry.id == *parent_id)
                    .and_then(|entry| entry.chain_id.clone())
            })
            .unwrap_or_else(|| format!("chain-{}-{index}", chrono::Utc::now().timestamp()));

        for parent_id in &step.depends_on {
            ledger.set_chain(*parent_id, &chain_id).await?;
        }
        ledger
            .record(
                &LedgerEntry::new(
                    step.location.clone(),
                    step.class,
                    step.technique.clone(),
                    "chain-reasoner",
                    AttemptResult::FoundCandidate,
                    0,
                )
                .with_chain(&chain_id),
            )
            .await?;
        queued += 1;
        println!(
            "queued [{chain_id}] {} {} -- {}",
            step.class, step.location, step.rationale
        );
    }

    println!("\nchain steps queued: {queued}; run `verify` to replay each one independently");
    Ok(())
}

async fn serve(config_path: &Path, bind: &str) -> Result<(), HarnessError> {
    let config = EngagementConfig::load(config_path)?;
    let ledger = Ledger::open(&config.ledger.path).await?;
    println!(
        "dashboard: http://{bind}  (ledger {}, read-only)",
        config.ledger.path.display()
    );
    harness_api::serve(ledger, bind)
        .await
        .map_err(|err| HarnessError::Config(format!("dashboard failed: {err}")))
}

async fn write_report(config_path: &Path, out: Option<&Path>) -> Result<(), HarnessError> {
    let config = EngagementConfig::load(config_path)?;
    let ledger = Ledger::open(&config.ledger.path).await?;
    let entries = ledger.entries().await?;
    let proofs = ledger.proofs().await?;
    let markdown = report::render(&config, &entries, &proofs, None);

    match out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(path, markdown)?;
            println!("report: {}", path.display());
        }
        None => print!("{markdown}"),
    }
    Ok(())
}

/// Only adapters that exist today are registered; anything else fails loudly
/// rather than silently running with fewer tools than configured.
fn build_registry(enabled: &[String]) -> Result<ToolRegistry, HarnessError> {
    let mut registry = ToolRegistry::new();
    for name in enabled {
        match name.as_str() {
            "mock" => registry.register(Arc::new(MockTool::passive("mock").with_finding(
                Finding::new(
                    VulnClass::Recon,
                    "/",
                    "mock evidence: recon probe observed the root document",
                    0.2,
                ),
            ))),
            // Live CLI scan; active mode keeps it on lab targets (scope guard).
            "nuclei" => registry.register(Arc::new(NucleiTool::new())),
            // Passive proxy-history pull from a loopback reburp bridge.
            "burp" => registry.register(Arc::new(BurpTool::new())),
            // Static binary analysis: reads the sample, never executes it.
            "radare2" => registry.register(Arc::new(Radare2Tool::new())),
            // Static source analysis: `--config auto`, passive, path targets.
            "semgrep" => registry.register(Arc::new(SemgrepTool::new())),
            other => {
                return Err(HarnessError::Config(format!(
                    "tool adapter '{other}' is not implemented yet (ffuf, sqlmap, nmap and ghidra are not wired up)"
                )))
            }
        }
    }
    Ok(registry)
}

pub(crate) async fn build_planner_for(
    config: &EngagementConfig,
) -> Result<Box<dyn Planner>, HarnessError> {
    let Some(file) = &config.methodology.file else {
        return build_planner(config);
    };

    let store = MethodologyStore::open(&config.methodology.path).await?;
    let text = std::fs::read_to_string(file).map_err(|err| {
        HarnessError::Config(format!("cannot read methodology {}: {err}", file.display()))
    })?;
    let chunks = store.ingest(&file.to_string_lossy(), &text).await?;

    // Retrieval context is bounded by top_k and a fixed character cap, so a
    // 5 KB and a 5 MB playbook inject the same size slice.
    let query = config.scope.targets.join(" ");
    let context = store
        .context(&query, config.methodology.top_k, 1200)
        .await?;
    println!(
        "methodology: {chunks} chunks from {} | injected context {} chars (top_k={})",
        file.display(),
        context.len(),
        config.methodology.top_k
    );

    Ok(Box::new(MethodologyPlanner::new(
        store,
        config.planner.max_hypotheses,
        config.methodology.top_k,
    )))
}

fn build_planner(config: &EngagementConfig) -> Result<Box<dyn Planner>, HarnessError> {
    match config.planner.backend {
        PlannerKind::Mock => Ok(Box::new(MockPlanner::new(config.planner.max_hypotheses))),
        PlannerKind::Llm => {
            // Validate the secret now so a missing key fails loudly, not as an
            // empty Authorization header later.
            let api_key = config::llm_api_key()?;
            let model = config
                .planner
                .model
                .clone()
                .unwrap_or_else(|| DEFAULT_CLAUDE_MODEL.to_string());
            Ok(Box::new(ClaudePlanner::new(
                api_key,
                model,
                config.planner.max_hypotheses,
            )))
        }
    }
}
