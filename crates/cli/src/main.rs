mod audit;
mod benchmark;
mod fix;
mod gc;
mod mcp_server;
mod project;
mod proxy;
mod report;
mod retest;
mod update;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use feral_adapters_burp::BurpTool;
use feral_adapters_mcp::{McpServer, McpTool};
use feral_adapters_mock::MockTool;
use feral_adapters_nuclei::NucleiTool;
use feral_adapters_sarif::SarifAdapter;
use feral_adapters_semgrep::SemgrepTool;
use feral_adapters_web::{import, CustomTool, HttpTool, WebImportTool};
use feral_auth::{AuthContext, RequestTemplate};
use feral_core::chain::{ChainReasoner, LlmChainReasoner, RuleChainReasoner};
use feral_core::clearance::DeviceExecutor;
use feral_core::config::{self, EngagementConfig, PlannerKind, ProviderKind};
use feral_core::ledger::{
    AttemptResult, Endpoint, HypothesisRecord, Ledger, LedgerEntry, ProofRecord, VerdictRecord,
};
use feral_core::mailbox::{provider_from_config, MailboxProvider};
use feral_core::orchestrator::{
    route_template, Budget, CandidateVerifier, EngagementSummary, Hypothesis, MockPlanner,
    Orchestrator, Planner, ToolRegistry, VerifiedProof,
};
use feral_core::planner::{
    AnthropicProvider, LlmPlanner, LlmProvider, OpenAiCompatibleProvider, ReplayProvider,
    DEFAULT_CLAUDE_MODEL, DEFAULT_OPENAI_MODEL,
};
use feral_core::scope::{guard_in, Scope};
use feral_core::skills::SkillSet;
use feral_core::spend::{BudgetedProvider, SpendBudget};
use feral_core::tool::{Finding, SecurityTool, ToolTask, VulnClass};
use feral_core::FeralError;
use feral_verify::{
    deterministic_chains, tested_routes, verify_variant, AuthBypassVerifier, CallbackVerifier,
    Candidate, ChainVerifier, CodeExecVerifier, CodeVulnVerifier, IdorVerifier,
    LlmSensitivityTriage, MatrixSweep, ObjectBucket, Sandbox, VariantSweep, Verdict,
    VerificationEngine,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "feral",
    version,
    about = "FERAL: code-assisted web/API exploit verification harness"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run one closed-loop engagement from a config file
    Engage {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        workflow: Option<String>,
        /// Comma-separated adapter allowlist, overriding tools.enabled
        #[arg(long)]
        tools: Option<String>,
        /// Override budget.max_tokens
        #[arg(long = "budget-tokens")]
        budget_tokens: Option<u64>,
        /// Override budget.max_tool_invocations
        #[arg(long = "budget-invocations")]
        budget_invocations: Option<u64>,
        #[arg(
            long = "allow-unpriced-model",
            help = "Allow models missing from prices.json and budget.model_prices (records zero USD)"
        )]
        allow_unpriced_model: bool,
    },
    /// Re-run FoundCandidate ledger rows in isolated containers before confirming
    Verify {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        /// Queue findings from a semgrep SARIF file before replaying
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(
            long = "cdp-url",
            help = "External CDP WebSocket URL for browser proof oracles (requires --features browser)"
        )]
        cdp_url: Option<String>,
        #[arg(
            long = "allow-remote-cdp",
            help = "Allow a non-loopback CDP WebSocket URL"
        )]
        allow_remote_cdp: bool,
        #[arg(
            long = "browser-proxy",
            help = "Route Chromium browser contexts through a FERAL egress proxy URL"
        )]
        browser_proxy: Option<String>,
    },
    #[command(about = "Print the recorded decision trace and rejection deltas from a ledger")]
    Replay {
        #[arg(long)]
        state: Option<PathBuf>,
    },
    #[command(about = "Audit a source tree with verbatim-gated LLM review and council triage")]
    Audit {
        #[arg(value_name = "PATH")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(
            long = "allow-unpriced-model",
            help = "Allow models missing from prices.json and budget.model_prices (records zero USD)"
        )]
        allow_unpriced_model: bool,
    },
    /// Scan a source tree with semgrep and queue each hit for code verification
    Code {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        /// Source tree to scan; defaults to the first scope target
        #[arg(long)]
        target: Option<PathBuf>,
        /// semgrep rule config: "auto" (registry) or a local file/directory
        #[arg(long, default_value = "auto")]
        rules: String,
    },
    /// Import OpenAPI, HAR or Burp XML endpoints into the attack surface
    Ingest {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long = "file", required = true)]
        files: Vec<PathBuf>,
    },
    /// Second planning pass: propose multi-step chains from confirmed findings
    Chain {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(
            long = "allow-unpriced-model",
            help = "Allow models missing from prices.json and budget.model_prices (records zero USD)"
        )]
        allow_unpriced_model: bool,
    },
    #[command(about = "Run an optional scope-enforcing HTTP/HTTPS CONNECT egress proxy")]
    Proxy {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8888")]
        bind: String,
        #[arg(
            long,
            help = "Explicitly allow a non-loopback bind; requires a proxy auth token"
        )]
        allow_remote: bool,
        #[arg(
            long = "auth-token",
            alias = "token",
            help = "Require this token for proxy requests; prefer FERAL_PROXY_TOKEN to avoid shell history"
        )]
        auth_token: Option<String>,
    },
    /// Serve the live ledger dashboard (read-only, loopback)
    Serve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:8081")]
        bind: String,
        #[arg(
            long,
            help = "Explicitly allow a non-loopback bind; requires an auth token"
        )]
        allow_remote: bool,
        #[arg(
            long = "auth-token",
            alias = "token",
            help = "Require this token for dashboard requests; prefer FERAL_DASHBOARD_TOKEN to avoid shell history"
        )]
        auth_token: Option<String>,
    },
    /// Render a report from the ledger and proof artifacts
    Report {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        /// markdown (default), json or sarif
        #[arg(long, default_value = "markdown")]
        format: String,
        #[arg(
            long = "export-poc",
            help = "Export per-proof repro.sh, repro.py and agent-handoff.md bundles"
        )]
        export_poc: Option<PathBuf>,
    },
    /// Import a browser-captured session and mint a role snippet
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    #[command(about = "Replay confirmed proofs and exit non-zero if any still reproduce")]
    Retest {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        proof: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
        proof_id: Option<String>,
    },
    /// Run a lab benchmark described by a YAML file, then write its report
    Benchmark {
        #[arg(long = "benchmark")]
        benchmark: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        markdown: bool,
    },
    #[command(about = "Serve the FERAL verification tools over stdio MCP")]
    Mcp {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        allow_mutations: bool,
    },
    #[command(
        about = "Propose a patch, rebuild, retest the proof, and write the patch on success"
    )]
    Fix {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        proof: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long = "rebuild-cmd")]
        rebuild_cmd: String,
        #[arg(long = "secondary-provider")]
        secondary_provider: Option<String>,
        #[arg(long = "secondary-model")]
        secondary_model: Option<String>,
        #[arg(long = "secondary-api-base")]
        secondary_api_base: Option<String>,
        #[arg(long = "secondary-api-key-env")]
        secondary_api_key_env: Option<String>,
        #[arg(long = "test-cmd")]
        test_cmd: Option<String>,
        #[arg(long = "benign-har")]
        benign_har: Option<PathBuf>,
        #[arg(
            long = "allow-unpriced-model",
            help = "Allow models missing from prices.json and budget.model_prices (records zero USD)"
        )]
        allow_unpriced_model: bool,
    },
    #[command(about = "Generate an Ed25519 signing key pair for receipts")]
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    #[command(
        about = "Check for or install a signed Linux release update (opt-in, never automatic)"
    )]
    Update {
        #[arg(long)]
        check: bool,
        #[arg(long = "manifest-url")]
        manifest_url: Option<String>,
        #[arg(long)]
        pubkey: Option<String>,
    },
    #[command(about = "Write, sign, or verify a tamper-evident engagement attestation")]
    Attest {
        #[command(subcommand)]
        command: Option<AttestCommand>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        verify: Option<PathBuf>,
    },
    #[command(about = "Remove stale FERAL temp directories and old build artifacts")]
    Gc {
        #[arg(long, default_value_t = 7)]
        days: u64,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "Add and list engagement projects")]
    Project {
        #[command(subcommand)]
        command: ProjectCommand,
    },
    #[command(about = "Set the active project for stateful commands")]
    Use { name: String },
    #[command(
        about = "Compare OpenAPI routes with observed HAR traffic; --state tags shadow endpoints"
    )]
    Drift {
        #[arg(long)]
        openapi: PathBuf,
        #[arg(long)]
        har: PathBuf,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(
        about = "Generate shell completion scripts for bash, zsh, fish, powershell, or elvish"
    )]
    Completions { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
enum AttestCommand {
    #[command(about = "Sign a proof or attestation bundle with Ed25519")]
    Sign {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        cosign: bool,
        #[arg(long, help = "Sign the raw input bytes instead of a JSON bundle")]
        raw: bool,
    },
    #[command(about = "Verify a signed proof or attestation bundle offline")]
    Verify {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
    },
}

#[derive(Subcommand)]
enum ProjectCommand {
    #[command(about = "Register a project with its config, state directory, and default workflow")]
    Add {
        name: String,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        workflow: Option<String>,
    },
    #[command(about = "List registered projects and mark the active one")]
    List,
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Import storageState / cookies.txt / DevTools headers as a named role
    Import {
        #[arg(long)]
        role: String,
        /// Playwright `storageState` JSON exported from a logged-in browser
        #[arg(long)]
        playwright: Option<PathBuf>,
        /// localStorage key holding the bearer token
        #[arg(long = "token-key")]
        token_key: Option<String>,
        /// Netscape cookies.txt (browser extension or `curl -c`)
        #[arg(long)]
        cookies: Option<PathBuf>,
        /// Raw header block copied from DevTools or Burp Repeater
        #[arg(long)]
        headers: Option<PathBuf>,
        /// Write the role snippet here instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

struct EngageOverrides {
    tools: Option<String>,
    budget_tokens: Option<u64>,
    budget_invocations: Option<u64>,
    allow_unpriced_model: bool,
    workflow: project::Workflow,
}

#[tokio::main]
async fn main() -> ExitCode {
    dotenvy::dotenv().ok();
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), FeralError> {
    match cli.command {
        Command::Engage {
            config,
            state,
            workflow,
            tools,
            budget_tokens,
            budget_invocations,
            allow_unpriced_model,
        } => {
            let resolved = project::resolve(config, state)?;
            let workflow = match workflow {
                Some(value) => project::Workflow::parse(&value)?,
                None => resolved.workflow,
            };
            engage(
                &resolved.config,
                resolved.state.as_deref(),
                EngageOverrides {
                    tools,
                    budget_tokens,
                    budget_invocations,
                    allow_unpriced_model,
                    workflow,
                },
            )
            .await
        }
        Command::Verify {
            config,
            state,
            sarif,
            cdp_url,
            allow_remote_cdp,
            browser_proxy,
        } => {
            let resolved = project::resolve(config, state)?;
            let mut config = EngagementConfig::load(&resolved.config)?;
            project::apply_state(&mut config, resolved.state.as_deref());
            if let Some(sarif) = sarif.as_deref() {
                seed_sarif(&config, sarif).await?;
            }
            let browser = BrowserCliOptions {
                cdp_url,
                allow_remote_cdp,
                proxy_url: browser_proxy,
            };
            let stats = verify_config_with_browser(&config, browser).await?;
            stats.report();
            Ok(())
        }
        Command::Replay { state } => {
            let state = project::resolve_state(state)?;
            replay(&state).await
        }
        Command::Code {
            config,
            state,
            target,
            rules,
        } => {
            let resolved = project::resolve(config, state)?;
            let mut config = EngagementConfig::load(&resolved.config)?;
            project::apply_state(&mut config, resolved.state.as_deref());
            code_scan(&config, target.as_deref(), &rules).await
        }
        Command::Ingest {
            config,
            state,
            files,
        } => {
            let resolved = project::resolve(config, state)?;
            let mut config = EngagementConfig::load(&resolved.config)?;
            project::apply_state(&mut config, resolved.state.as_deref());
            ingest(&config, &files).await
        }
        Command::Audit {
            path,
            config,
            state,
            allow_unpriced_model,
        } => {
            let resolved = project::resolve(config, state)?;
            audit::run(
                &resolved.config,
                resolved.state.as_deref(),
                &path,
                allow_unpriced_model,
            )
            .await
        }
        Command::Chain {
            config,
            state,
            allow_unpriced_model,
        } => {
            let resolved = project::resolve(config, state)?;
            let mut config = EngagementConfig::load(&resolved.config)?;
            project::apply_state(&mut config, resolved.state.as_deref());
            config.budget.allow_unpriced_model |= allow_unpriced_model;
            chain_pass_config(&config).await
        }
        Command::Proxy {
            config,
            bind,
            allow_remote,
            auth_token,
        } => {
            let token = auth_token.or_else(|| std::env::var("FERAL_PROXY_TOKEN").ok());
            proxy::run(&config, &bind, allow_remote, token.as_deref()).await
        }
        Command::Serve {
            config,
            state,
            bind,
            allow_remote,
            auth_token,
        } => {
            let resolved = project::resolve(config, state)?;
            let token = auth_token.or_else(|| std::env::var("FERAL_DASHBOARD_TOKEN").ok());
            serve(
                &resolved.config,
                resolved.state.as_deref(),
                &bind,
                allow_remote,
                token.as_deref(),
            )
            .await
        }
        Command::Report {
            config,
            state,
            out,
            format,
            export_poc,
        } => {
            let resolved = project::resolve(config, state)?;
            write_report(
                &resolved.config,
                resolved.state.as_deref(),
                out.as_deref(),
                &format,
                export_poc.as_deref(),
            )
            .await
        }
        Command::Auth { command } => match command {
            AuthCommand::Import {
                role,
                playwright,
                token_key,
                cookies,
                headers,
                out,
            } => auth_import(
                &role,
                playwright.as_deref(),
                token_key.as_deref(),
                cookies.as_deref(),
                headers.as_deref(),
                out.as_deref(),
            ),
        },
        Command::Retest {
            config,
            state,
            proof,
            all,
            json,
            proof_id,
        } => {
            let resolved = project::resolve(config, state)?;
            let selected = proof.or(proof_id);
            let clean = retest::run(
                &resolved.config,
                resolved.state.as_deref(),
                selected.as_deref(),
                all,
                json,
            )
            .await?;
            if clean {
                Ok(())
            } else {
                Err(FeralError::Retest(
                    "one or more proofs still reproduce or errored".to_string(),
                ))
            }
        }
        Command::Benchmark {
            benchmark,
            out,
            json,
            markdown,
        } => benchmark::run(&benchmark, out.as_deref(), json, markdown).await,
        Command::Mcp {
            config,
            state,
            allow_mutations,
        } => {
            let resolved = project::resolve(config, state)?;
            let state = resolved.state.ok_or_else(|| {
                FeralError::Config(
                    "--state is required (or select a project with `feral use`)".to_string(),
                )
            })?;
            let mut config = EngagementConfig::load(&resolved.config)?;
            project::apply_state(&mut config, Some(&state));
            let server = mcp_server::FeralServer::new(config, &state, allow_mutations).await?;
            mcp_server::serve(server).await
        }
        Command::Fix {
            config,
            state,
            repo,
            proof,
            out,
            rebuild_cmd,
            secondary_provider,
            secondary_model,
            secondary_api_base,
            secondary_api_key_env,
            test_cmd,
            benign_har,
            allow_unpriced_model,
        } => {
            let resolved = project::resolve(config, state)?;
            let mut config = EngagementConfig::load(&resolved.config)?;
            project::apply_state(&mut config, resolved.state.as_deref());
            config.budget.allow_unpriced_model |= allow_unpriced_model;
            let secondary = build_secondary_provider(
                &config,
                secondary_provider.as_deref(),
                secondary_model.as_deref(),
                secondary_api_base.as_deref(),
                secondary_api_key_env.as_deref(),
            )
            .await?;
            fix::run(
                &resolved.config,
                resolved.state.as_deref(),
                &repo,
                &proof,
                out.as_deref(),
                &rebuild_cmd,
                secondary.as_deref(),
                test_cmd.as_deref(),
                benign_har.as_deref(),
                allow_unpriced_model,
            )
            .await
        }
        Command::Keygen { out } => keygen(&out),
        Command::Update {
            check,
            manifest_url,
            pubkey,
        } => update::run(check, manifest_url.as_deref(), pubkey.as_deref()).await,
        Command::Attest {
            command,
            config,
            state,
            out,
            verify,
        } => match command {
            Some(AttestCommand::Sign {
                input,
                key,
                out: signed_out,
                cosign,
                raw,
            }) => attest_sign(&input, key.as_deref(), &signed_out, cosign, raw),
            Some(AttestCommand::Verify { input, pubkey }) => attest_verify(&input, &pubkey),
            None => match verify.as_deref() {
                Some(path) => attest(Path::new(""), None, None, Some(path)).await,
                None => {
                    let resolved = project::resolve(config, state)?;
                    attest(
                        &resolved.config,
                        resolved.state.as_deref(),
                        out.as_deref(),
                        None,
                    )
                    .await
                }
            },
        },
        Command::Gc { days, dry_run } => gc::run(days, dry_run),
        Command::Project { command } => match command {
            ProjectCommand::Add {
                name,
                config,
                state,
                workflow,
            } => {
                let entry = project::add(&name, &config, &state, workflow.as_deref())?;
                println!(
                    "project added: {name} (config {}, state {}, workflow {})",
                    entry.config_path.display(),
                    entry.state_dir.display(),
                    entry.default_workflow
                );
                Ok(())
            }
            ProjectCommand::List => {
                let registry = project::list()?;
                if registry.projects.is_empty() {
                    println!("no projects configured");
                    return Ok(());
                }
                for (name, entry) in &registry.projects {
                    let marker = if registry.active.as_deref() == Some(name.as_str()) {
                        "*"
                    } else {
                        " "
                    };
                    println!(
                        "{marker} {name}\tconfig={}\tstate={}\tworkflow={}",
                        entry.config_path.display(),
                        entry.state_dir.display(),
                        entry.default_workflow
                    );
                }
                Ok(())
            }
        },
        Command::Use { name } => {
            project::set_active(&name)?;
            println!("active project: {name}");
            Ok(())
        }
        Command::Drift {
            openapi,
            har,
            state,
            json,
        } => drift(&openapi, &har, state.as_deref(), json).await,
        Command::Completions { shell } => {
            let mut command = <Cli as clap::CommandFactory>::command();
            let name = command.get_name().to_string();
            clap_complete::generate(shell, &mut command, name, &mut std::io::stdout());
            Ok(())
        }
    }
}

/// Turn a browser-captured session into a ready-to-paste `[[verify.auth.roles]]`
/// entry. Values are validated for shape but never printed: only their names.
fn auth_import(
    role: &str,
    playwright: Option<&Path>,
    token_key: Option<&str>,
    cookies: Option<&Path>,
    headers: Option<&Path>,
    out: Option<&Path>,
) -> Result<(), FeralError> {
    if role.trim().is_empty() {
        return Err(FeralError::Config("--role is empty".to_string()));
    }
    if role == "anon" {
        return Err(FeralError::Config(
            "'anon' is implicit; import a named role".to_string(),
        ));
    }
    if playwright.is_none() && cookies.is_none() && headers.is_none() {
        return Err(FeralError::Config(
            "pass at least one of --playwright, --cookies or --headers".to_string(),
        ));
    }

    let config = feral_core::config::RoleConfig {
        name: role.to_string(),
        playwright_state: playwright.map(Path::to_path_buf),
        token_key: token_key.map(str::to_string),
        cookies_file: cookies.map(Path::to_path_buf),
        headers_file: headers.map(Path::to_path_buf),
        ..Default::default()
    };
    let session = feral_auth::load_role_session(&config)
        .map_err(|err| FeralError::Config(format!("session import failed: {err}")))?;
    if session.is_empty() {
        return Err(FeralError::Config(
            "imported session has no usable headers".to_string(),
        ));
    }
    if let Some(authorization) = session.headers.get("Authorization") {
        if !authorization.starts_with("Bearer ") {
            return Err(FeralError::Config(
                "Authorization header is not a bearer token".to_string(),
            ));
        }
        let token = authorization.trim_start_matches("Bearer ");
        if !token.contains('.') {
            eprintln!("warning: bearer token is not a JWT; confirm it is not an opaque session id");
        }
    }

    let sources: Vec<String> = [
        playwright.map(|path| format!("playwright:{}", path.display())),
        cookies.map(|path| format!("cookies:{}", path.display())),
        headers.map(|path| format!("headers:{}", path.display())),
    ]
    .into_iter()
    .flatten()
    .collect();

    println!("role:    {role}");
    println!("sources: {}", sources.join(", "));
    for name in session.header_names() {
        let length = session.headers.get(&name).map(String::len).unwrap_or(0);
        println!("header:  {name} (redacted, {length} bytes)");
    }

    let snippet = role_snippet_toml(role, &session.headers);
    match out {
        Some(path) => {
            std::fs::write(path, &snippet)?;
            println!(
                "wrote:   {} (contains live credentials; keep it out of git)",
                path.display()
            );
        }
        None => print!("{snippet}"),
    }
    Ok(())
}

fn role_snippet_toml(role: &str, headers: &BTreeMap<String, String>) -> String {
    let mut header_table = toml::value::Table::new();
    for (name, value) in headers {
        header_table.insert(name.clone(), toml::Value::String(value.clone()));
    }
    let mut entry = toml::value::Table::new();
    entry.insert("name".to_string(), toml::Value::String(role.to_string()));
    entry.insert("headers".to_string(), toml::Value::Table(header_table));

    let mut auth = toml::value::Table::new();
    auth.insert(
        "roles".to_string(),
        toml::Value::Array(vec![toml::Value::Table(entry)]),
    );
    let mut verify = toml::value::Table::new();
    verify.insert("auth".to_string(), toml::Value::Table(auth));
    let mut root = toml::value::Table::new();
    root.insert("verify".to_string(), toml::Value::Table(verify));

    let mut rendered = toml::to_string_pretty(&toml::Value::Table(root)).unwrap_or_default();
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

fn route_rows(routes: &[feral_adapters_web::drift::DriftRoute]) -> serde_json::Value {
    serde_json::Value::Array(
        routes
            .iter()
            .map(|route| {
                serde_json::json!({
                    "method": route.method,
                    "route": route.route,
                    "target": route.target,
                })
            })
            .collect(),
    )
}

fn print_routes(title: &str, routes: &[feral_adapters_web::drift::DriftRoute]) {
    println!("\n## {title} ({})\n", routes.len());
    if routes.is_empty() {
        println!("_none_");
        return;
    }
    println!("| Method | Route | Target |");
    println!("| --- | --- | --- |");
    for route in routes {
        println!(
            "| {} | {} | {} |",
            route.method,
            route.route,
            route.target.as_deref().unwrap_or("-")
        );
    }
}

async fn drift(
    openapi: &Path,
    har: &Path,
    state: Option<&Path>,
    json: bool,
) -> Result<(), FeralError> {
    let spec = read_json(openapi)?;
    let traffic = read_json(har)?;
    let report = feral_adapters_web::drift::drift(&spec, &traffic);

    if let Some(state) = state {
        let ledger = Ledger::open(state.join("ledger.sqlite")).await?;
        for route in &report.shadow_endpoints {
            let endpoint = Endpoint {
                target: route.target.clone().unwrap_or_default(),
                method: route.method.clone(),
                route: route.route.clone(),
                parameter: None,
                technology: None,
                source: "drift:shadow".to_string(),
            };
            ledger.record_endpoint(&endpoint).await?;
            ledger.record_shadow_endpoint(&endpoint).await?;
        }
        println!(
            "tagged: {} shadow endpoints in {}",
            report.shadow_count(),
            state.join("ledger.sqlite").display()
        );
    }

    if json {
        let rendered = serde_json::json!({
            "shadow_endpoints": route_rows(&report.shadow_endpoints),
            "deprecated_or_unexercised": route_rows(&report.deprecated_or_unexercised),
            "documented_and_active": route_rows(&report.documented_and_active),
        });
        let text = serde_json::to_string_pretty(&rendered)
            .map_err(|err| FeralError::Config(format!("drift json: {err}")))?;
        println!("{text}");
        return Ok(());
    }

    print_routes(
        "Shadow endpoints (observed, undocumented)",
        &report.shadow_endpoints,
    );
    print_routes(
        "Declared but unexercised",
        &report.deprecated_or_unexercised,
    );
    print_routes("Documented and active", &report.documented_and_active);
    println!(
        "\nsummary: {} shadow, {} unexercised, {} active",
        report.shadow_count(),
        report.deprecated_or_unexercised.len(),
        report.documented_and_active.len()
    );
    Ok(())
}

fn read_json(path: &Path) -> Result<serde_json::Value, FeralError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| FeralError::Config(format!("cannot read {}: {err}", path.display())))?;
    serde_json::from_str(&raw)
        .map_err(|err| FeralError::Config(format!("invalid {}: {err}", path.display())))
}

async fn attest(
    config_path: &Path,
    state: Option<&Path>,
    out: Option<&Path>,
    verify: Option<&Path>,
) -> Result<(), FeralError> {
    if let Some(path) = verify {
        let attestation = feral_core::attestation::EngagementAttestation::load(path)?;
        if !attestation.verify() {
            return Err(FeralError::Config(format!(
                "attestation {} does not verify: the receipt was modified after generation",
                path.display()
            )));
        }
        println!("verified: {}", path.display());
        println!("attestation_sha256: {}", attestation.attestation_sha256);
        return Ok(());
    }

    let config = EngagementConfig::load(config_path)?;
    let state = state.ok_or_else(|| {
        FeralError::Config("--state is required to generate an attestation".to_string())
    })?;
    let ledger = Ledger::open(state.join("ledger.sqlite")).await?;
    let attestation = feral_core::attestation::generate(&config, &ledger).await?;
    let out = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| feral_core::attestation::default_output(state));
    attestation.write(&out)?;
    println!("wrote: {}", out.display());
    println!("attestation_sha256: {}", attestation.attestation_sha256);
    Ok(())
}

fn keygen(out: &Path) -> Result<(), FeralError> {
    let paths = feral_core::receipt::generate_keypair(out)?;
    println!("wrote: {}", out.display());
    println!("private_key: {}", paths.private_key.display());
    println!("public_key: {}", paths.public_key.display());
    println!("pubkey_sha256: {}", paths.pubkey_sha256);
    Ok(())
}

fn attest_sign(
    input: &Path,
    key: Option<&Path>,
    out: &Path,
    cosign: bool,
    raw: bool,
) -> Result<(), FeralError> {
    let key_path = key
        .map(Path::to_path_buf)
        .or_else(|| {
            std::env::var_os("FERAL_SIGNING_KEY_PATH")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| {
            FeralError::Config(
                "signing key is required: pass --key or set FERAL_SIGNING_KEY_PATH".to_string(),
            )
        })?;
    if raw {
        if cosign {
            return Err(FeralError::Config(
                "--cosign is only supported for JSON bundles".to_string(),
            ));
        }
        let input_bytes = std::fs::read(input)?;
        let signature = feral_core::receipt::sign_raw(&input_bytes, &key_path)?;
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(out, signature)?;
        println!("wrote: {}", out.display());
        println!("signature_len: {}", signature.len());
        return Ok(());
    }
    let bundle = read_json(input)?;
    let mut signed = feral_core::receipt::sign_bundle(&bundle, &key_path)?;
    if cosign {
        let payload = feral_core::receipt::canonical_json(&bundle)?;
        let temp_dir = std::env::temp_dir().join(format!("feral-cosign-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir)?;
        let payload_path = temp_dir.join("payload.json");
        let bundle_path = temp_dir.join("cosign.bundle.json");
        std::fs::write(&payload_path, payload)?;
        let captured = run_cosign(&payload_path, &bundle_path);
        let _ = std::fs::remove_dir_all(&temp_dir);
        let cosign_bundle = captured?;
        feral_core::receipt::set_cosign_bundle(&mut signed, cosign_bundle)?;
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let rendered = serde_json::to_string_pretty(&signed)
        .map_err(|err| FeralError::Config(format!("signed bundle json: {err}")))?;
    std::fs::write(out, format!("{rendered}\n"))?;
    let signature = signed
        .get("signature")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    println!("wrote: {}", out.display());
    println!(
        "canonical_sha256: {}",
        signature["canonical_sha256"].as_str().unwrap_or("")
    );
    println!(
        "pubkey_sha256: {}",
        signature["pubkey_sha256"].as_str().unwrap_or("")
    );
    Ok(())
}

fn attest_verify(input: &Path, pubkey: &Path) -> Result<(), FeralError> {
    let bundle = read_json(input)?;
    let envelope = feral_core::receipt::verify_bundle(&bundle, pubkey)?;
    println!("verified: {}", input.display());
    println!("alg: {}", envelope.alg);
    println!("canonical_sha256: {}", envelope.canonical_sha256);
    println!("pubkey_sha256: {}", envelope.pubkey_sha256);
    Ok(())
}

fn run_cosign(payload_path: &Path, bundle_path: &Path) -> Result<serde_json::Value, FeralError> {
    let output = std::process::Command::new("cosign")
        .args(["sign-blob", "--yes", "--bundle"])
        .arg(bundle_path)
        .arg(payload_path)
        .output()
        .map_err(|err| FeralError::Config(format!("cannot run cosign: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(FeralError::Config(format!(
            "cosign sign-blob failed: {}",
            stderr.trim()
        )));
    }
    let raw = if bundle_path.is_file() {
        std::fs::read_to_string(bundle_path)?
    } else {
        String::from_utf8_lossy(&output.stdout).to_string()
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(serde_json::Value::String(String::new()));
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Object(object)) => Ok(serde_json::Value::Object(object)),
        _ => Ok(serde_json::Value::String(trimmed.to_string())),
    }
}

async fn engage(
    config_path: &Path,
    state: Option<&Path>,
    overrides: EngageOverrides,
) -> Result<(), FeralError> {
    let workflow = overrides.workflow;
    let mut config = EngagementConfig::load(config_path)?;
    project::apply_state(&mut config, state);
    apply_overrides(&mut config, overrides);

    tracing::info!(engagement = %config.name, provider = planner_provider_name(&config), workflow = workflow.as_str(), "starting engagement");
    let (summary, ledger_entries) = run_engagement(&config, workflow).await?;

    println!();
    summary.report(&config.name, ledger_entries);
    if matches!(
        workflow,
        project::Workflow::DeepChain | project::Workflow::Full
    ) {
        chain_pass_config(&config).await?;
    }
    Ok(())
}

fn planner_provider_name(config: &EngagementConfig) -> &'static str {
    match config.planner.backend {
        PlannerKind::Mock => "mock",
        PlannerKind::Llm => match config.planner.provider {
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::OpenaiCompatible => "openai-compatible",
            ProviderKind::Replay => "replay",
        },
    }
}

fn apply_overrides(config: &mut EngagementConfig, overrides: EngageOverrides) {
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
    config.budget.allow_unpriced_model |= overrides.allow_unpriced_model;
}

/// Adapts the verification engine to the core loop's verifier seam.
struct EngineVerifier {
    engine: Arc<VerificationEngine>,
}

#[async_trait]
impl CandidateVerifier for EngineVerifier {
    async fn verify(&self, hypothesis: &Hypothesis) -> Result<Option<VerifiedProof>, FeralError> {
        let location = if hypothesis.location == hypothesis.target {
            format!(
                "{}{}",
                hypothesis.target.trim_end_matches('/'),
                hypothesis.route
            )
        } else {
            hypothesis.location.clone()
        };
        let mut template = RequestTemplate::from_location(&location)
            .map_err(|err| FeralError::Config(format!("candidate request: {err}")))?;
        template.method = hypothesis.method.clone();

        let candidate = Candidate {
            target: hypothesis.target.clone(),
            location,
            class: hypothesis.class,
            technique: hypothesis.technique.clone(),
            request: Some(template),
            setup: hypothesis.setup.clone(),
        };

        match self.engine.verify(&candidate).await {
            Ok(Some(verdict)) => Ok(Some(match verdict {
                Verdict::Confirmed(proof) => VerifiedProof {
                    verdict: AttemptResult::Confirmed,
                    kind: Some(proof.kind.as_str().to_string()),
                    evidence: append_warnings(proof.evidence, &proof.warnings),
                    steps: proof.reproducible_steps,
                    curl: proof.curl,
                },
                Verdict::Likely { reason } => VerifiedProof {
                    verdict: AttemptResult::Likely,
                    kind: None,
                    evidence: reason,
                    steps: vec![
                        "Passive signal only; exploitability needs manual confirmation".to_string(),
                    ],
                    curl: None,
                },
                Verdict::Rejected { reason } => VerifiedProof {
                    verdict: AttemptResult::Rejected,
                    kind: None,
                    evidence: reason,
                    steps: vec!["Independent replay produced no proof artifact".to_string()],
                    curl: None,
                },
                Verdict::Inconclusive { reason } => VerifiedProof {
                    verdict: AttemptResult::Inconclusive,
                    kind: None,
                    evidence: reason,
                    steps: vec!["Verification did not complete reliably".to_string()],
                    curl: None,
                },
            })),
            Ok(None) => Ok(None),
            Err(err) => Err(FeralError::Config(format!("verification failed: {err}"))),
        }
    }
}

fn append_warnings(evidence: String, warnings: &[String]) -> String {
    if warnings.is_empty() {
        evidence
    } else {
        format!("{evidence} [warnings: {}]", warnings.join("; "))
    }
}

/// Build the verification engine (code verifier first, then web verifiers).
fn configure_engine(
    config: &EngagementConfig,
    engine: VerificationEngine,
    ledger: Option<Ledger>,
    browser: &BrowserCliOptions,
) -> Result<VerificationEngine, FeralError> {
    let rate = config
        .scope
        .max_requests_per_sec
        .map(f64::from)
        .or(config.agents.requests_per_second);
    let auth = AuthContext::from_config(&config.verify.auth)
        .map_err(|err| FeralError::Config(format!("auth roles: {err}")))?
        .with_pacing(&config.pacing, rate)
        .with_side_effects(config.side_effects.policy());
    let mut engine = engine;
    let guard_scope = Scope::new(config.scope.targets.clone())
        .with_exclude(config.scope.exclude.clone())
        .with_side_effects(config.side_effects.policy());
    if config.verify.code_image.is_some() {
        let mut chain = ChainVerifier::new().with_scope(guard_scope.clone());
        if let Some(ledger) = &ledger {
            chain = chain.with_ledger(ledger.clone());
        }
        if let Some(mailbox) = mailbox_for(config)? {
            chain = chain.with_mailbox(mailbox);
        }
        chain = chain.with_mailbox_timeout(Duration::from_secs(config.mailbox.poll_timeout_secs));
        engine = engine.with_verifier(Box::new(chain));
    }
    engine = engine.with_verifier(Box::new(
        IdorVerifier::new().with_scope(guard_scope.clone()),
    ));
    let mut callback = CallbackVerifier::new();
    if config.verify.oast.is_interactsh() {
        callback = callback.with_oast(config.verify.oast.clone());
    }
    if let Some(ledger) = &ledger {
        callback = callback.with_ledger(ledger.clone());
    }
    let mut code_exec = CodeExecVerifier::new();
    if let Some(ledger) = &ledger {
        code_exec = code_exec.with_ledger(ledger.clone());
    }
    #[cfg(feature = "browser")]
    let engine = {
        let mut engine = engine.with_verifier(Box::new(callback));
        if let Some(cdp_url) = browser.cdp_url.as_deref() {
            let mut browser_verifier = feral_verify::BrowserVerifier::new(cdp_url)
                .allow_remote_cdp(browser.allow_remote_cdp)
                .with_scope(guard_scope.clone());
            if let Some(proxy_url) = browser.proxy_url.as_deref() {
                browser_verifier = browser_verifier.with_proxy(proxy_url);
            }
            if let Some(ledger) = &ledger {
                browser_verifier = browser_verifier.with_ledger(ledger.clone());
            }
            engine = engine.with_verifier(Box::new(browser_verifier));
        }
        engine
    };
    #[cfg(not(feature = "browser"))]
    let engine = {
        if browser.cdp_url.is_some() || browser.allow_remote_cdp || browser.proxy_url.is_some() {
            return Err(FeralError::Config(
                "browser verification requires rebuilding feral with --features browser"
                    .to_string(),
            ));
        }
        engine.with_verifier(Box::new(callback))
    };
    Ok(engine
        .with_verifier(Box::new(AuthBypassVerifier::new().with_scope(guard_scope)))
        .with_verifier(Box::new(code_exec))
        .with_auth(auth))
}

pub(crate) fn build_engine(
    config: &EngagementConfig,
    sandbox: Sandbox,
    ledger: Option<Ledger>,
) -> Result<VerificationEngine, FeralError> {
    build_engine_with_browser(config, sandbox, ledger, &BrowserCliOptions::default())
}

fn build_engine_with_browser(
    config: &EngagementConfig,
    sandbox: Sandbox,
    ledger: Option<Ledger>,
    browser: &BrowserCliOptions,
) -> Result<VerificationEngine, FeralError> {
    let sandbox = sandbox.with_hardening(config.verify.sandbox.clone());
    let scope = Scope::new(config.scope.targets.clone())
        .with_exclude(config.scope.exclude.clone())
        .with_side_effects(config.side_effects.policy());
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
        }
        None => {
            let mut chain = ChainVerifier::new().with_scope(scope);
            if let Some(mailbox) = mailbox_for(config)? {
                chain = chain.with_mailbox(mailbox);
            }
            chain =
                chain.with_mailbox_timeout(Duration::from_secs(config.mailbox.poll_timeout_secs));
            VerificationEngine::new(sandbox, Box::new(chain))
        }
    };
    configure_engine(config, engine, ledger, browser)
}

fn mailbox_for(config: &EngagementConfig) -> Result<Option<Arc<dyn MailboxProvider>>, FeralError> {
    provider_from_config(&config.mailbox)
}

fn build_engine_direct(
    config: &EngagementConfig,
    base_url: String,
    ledger: Option<Ledger>,
) -> Result<VerificationEngine, FeralError> {
    let scope = Scope::new(config.scope.targets.clone())
        .with_exclude(config.scope.exclude.clone())
        .with_side_effects(config.side_effects.policy());
    let engine = match &config.verify.code_image {
        Some(image) => {
            let root = config
                .verify
                .code_root
                .clone()
                .unwrap_or_else(|| ".".to_string());
            VerificationEngine::direct(
                base_url,
                Box::new(CodeVulnVerifier::new(image.clone(), root)),
            )
        }
        None => {
            let mut chain = ChainVerifier::new().with_scope(scope);
            if let Some(mailbox) = mailbox_for(config)? {
                chain = chain.with_mailbox(mailbox);
            }
            chain =
                chain.with_mailbox_timeout(Duration::from_secs(config.mailbox.poll_timeout_secs));
            VerificationEngine::direct(base_url, Box::new(chain))
        }
    };
    configure_engine(config, engine, ledger, &BrowserCliOptions::default())
}

struct EmptyPlanner;

#[async_trait]
impl Planner for EmptyPlanner {
    async fn decompose(&self, _scope: &Scope) -> Result<Vec<Hypothesis>, FeralError> {
        Ok(Vec::new())
    }
}

pub(crate) async fn run_engagement(
    config: &EngagementConfig,
    workflow: project::Workflow,
) -> Result<(EngagementSummary, i64), FeralError> {
    let registry = build_registry(config)?;
    let ledger = Ledger::open(&config.ledger.path).await?;
    let spend = SpendBudget::new(&config.budget, Some(ledger.clone())).await?;
    ingest_config(config, &ledger).await?;
    let existing_proof_ids = ledger
        .proofs()
        .await?
        .into_iter()
        .map(|proof| proof.id)
        .collect::<BTreeSet<_>>();

    let run_planner = matches!(
        workflow,
        project::Workflow::DeepChain | project::Workflow::Full
    );
    let empty = EmptyPlanner;
    let planner_box: Option<Box<dyn Planner>> = if run_planner {
        match config.planner.backend {
            PlannerKind::Mock => Some(Box::new(MockPlanner::new(config.planner.max_hypotheses))),
            PlannerKind::Llm => Some(Box::new(
                LlmPlanner::new(
                    build_provider_with_spend(config, spend.clone(), "planner").await?,
                    config.planner.max_hypotheses,
                )
                .with_creativity(config.planner.creativity)
                .with_trace(ledger.clone()),
            )),
        }
    } else {
        None
    };
    let planner: &dyn Planner = planner_box.as_deref().unwrap_or(&empty);
    let verifier_engine: Option<Arc<VerificationEngine>> = if run_planner {
        if let Some(base) = &config.verify.direct_base {
            Some(Arc::new(build_engine_direct(
                config,
                base.clone(),
                Some(ledger.clone()),
            )?))
        } else {
            let sandbox = Sandbox::connect(
                &config.verify.image,
                config.verify.port,
                Duration::from_secs(config.verify.startup_timeout_secs),
            )
            .await;
            match sandbox {
                Ok(sandbox) => Some(Arc::new(build_engine(
                    config,
                    sandbox,
                    Some(ledger.clone()),
                )?)),
                Err(err) => {
                    tracing::warn!(%err, "verification sandbox unavailable; candidates stay pending");
                    None
                }
            }
        }
    } else {
        None
    };
    let verifier = verifier_engine.as_ref().map(|engine| {
        Arc::new(EngineVerifier {
            engine: engine.clone(),
        }) as Arc<dyn CandidateVerifier>
    });
    let sweep_ledger = ledger.clone();

    let mut orchestrator = Orchestrator::new(registry, ledger, "agent-1")
        .with_max_concurrency(config.agents.max_concurrency)
        .with_task_timeout(Duration::from_secs(config.agents.task_timeout_secs))
        .with_max_iterations(config.agents.max_iterations)
        .with_rate_limit(
            config
                .pacing
                .rate_per_second(config.agents.requests_per_second),
        )
        .with_skills(skills_for(config))
        .with_discovery_tools({
            let mut tools: Vec<String> = config
                .tools
                .enabled
                .iter()
                .filter(|name| matches!(name.as_str(), "http" | "burp"))
                .cloned()
                .collect();
            for custom in &config.tools.custom {
                if !tools.contains(&custom.name) {
                    tools.push(custom.name.clone());
                }
            }
            tools
        })
        .with_budget(Budget {
            max_tokens: config.budget.max_tokens,
            max_tool_invocations: config.budget.max_tool_invocations,
        });
    if let Some(lease) = config.agents.token_lease {
        orchestrator = orchestrator.with_token_lease(lease);
    }
    if let Some(verifier) = verifier {
        orchestrator = orchestrator.with_verifier(verifier);
    }
    let attach_sweeper = matches!(
        workflow,
        project::Workflow::Matrix | project::Workflow::DeepChain | project::Workflow::Full
    );
    if attach_sweeper && !config.verify.auth.roles.is_empty() {
        let sweep_rate = config
            .scope
            .max_requests_per_sec
            .map(f64::from)
            .or(config.agents.requests_per_second);
        let sweep_auth = AuthContext::from_config(&config.verify.auth)
            .map_err(|err| FeralError::Config(format!("auth roles: {err}")))?
            .with_pacing(&config.pacing, sweep_rate)
            .with_side_effects(config.side_effects.policy());
        let mut sweep = MatrixSweep::new(sweep_auth);
        if let Some(triage) = build_triage_provider_with_spend(config, spend.clone()).await? {
            sweep = sweep.with_triage(Arc::new(LlmSensitivityTriage::new(triage)));
        }
        orchestrator = orchestrator.with_sweeper(Arc::new(sweep));
    }

    let scope = Scope::new(config.scope.targets.clone())
        .with_exclude(config.scope.exclude.clone())
        .with_rate_limit(config.scope.max_requests_per_sec)
        .with_authorization(config.scope.authorization().map_err(FeralError::Config)?)
        .with_destructive(config.scope.allow_destructive)
        .with_side_effects(config.side_effects.policy());
    let mut enabled_tools = config.tools.enabled.clone();
    for custom in &config.tools.custom {
        if !enabled_tools.contains(&custom.name) {
            enabled_tools.push(custom.name.clone());
        }
    }
    let mut summary = orchestrator.run(planner, &scope, &enabled_tools).await?;
    let confirmed_now: Vec<_> = sweep_ledger
        .confirmed_proofs()
        .await?
        .into_iter()
        .filter(|item| !existing_proof_ids.contains(&item.proof.id))
        .collect();
    for item in confirmed_now {
        let endpoints = sweep_ledger.endpoints().await?;
        let existing_routes = tested_routes(&sweep_ledger).await?;
        let task_graph =
            &mut feral_core::task_graph::TaskGraph::from_nodes(sweep_ledger.task_nodes().await?);
        let sweep = VariantSweep::new(&config.variants);
        let plans = sweep
            .enqueue(
                &sweep_ledger,
                task_graph,
                &item.finding,
                &item.proof,
                &endpoints,
                &existing_routes,
                Some(&scope),
            )
            .await?;
        for plan in plans {
            summary.attempted += 1;
            println!(
                "variant: {} {} {} from proof {}",
                plan.method, plan.route, plan.relation, plan.parent_proof_id
            );
            if let Some(engine) = &verifier_engine {
                let outcome = verify_variant(engine, &sweep_ledger, &plan, &scope).await?;
                match outcome {
                    AttemptResult::Confirmed => summary.confirmed += 1,
                    AttemptResult::Likely => summary.likely += 1,
                    AttemptResult::Rejected => summary.rejected += 1,
                    _ => summary.inconclusive += 1,
                }
                println!(
                    "{}: {} {} -- variant of {}",
                    outcome.as_str(),
                    plan.method,
                    plan.location,
                    plan.parent_proof_id
                );
            }
        }
    }
    let spend_summary = sweep_ledger.llm_spend_summary().await?;
    let snapshot = spend.snapshot();
    summary.spent_usd = spend_summary.spent_usd;
    summary.remaining_usd = snapshot.remaining_usd;
    summary.max_cost_usd = config.budget.max_cost_usd;
    summary.spend_by_phase = spend_summary
        .by_phase
        .iter()
        .map(|(phase, item)| (phase.clone(), item.spent_usd))
        .collect();
    summary.budget_exhausted = summary.budget_exhausted || snapshot.budget_exhausted;
    summary.budget_halted = summary.budget_halted || summary.budget_exhausted;
    if summary.budget_exhausted {
        sweep_ledger
            .record_run_status("Partial", "budget_exhausted")
            .await?;
    } else if !sweep_ledger
        .run_status()
        .await?
        .is_some_and(|status| status.status.eq_ignore_ascii_case("partial"))
    {
        sweep_ledger
            .record_run_status("Completed", "engagement finished within budget")
            .await?;
    }
    let entries = orchestrator.ledger().len().await?;
    Ok((summary, entries))
}

fn skills_for(config: &EngagementConfig) -> SkillSet {
    match &config.skills.dir {
        Some(dir) => SkillSet::load(dir, config.skills.notes.as_deref()),
        None => {
            let mut skills = SkillSet::load_default();
            if let Some(notes) = &config.skills.notes {
                if let Ok(text) = std::fs::read_to_string(notes) {
                    skills.notes = Some(text);
                }
            }
            skills
        }
    }
}

async fn ingest_config(config: &EngagementConfig, ledger: &Ledger) -> Result<(), FeralError> {
    let scope = Scope::new(config.scope.targets.clone()).with_exclude(config.scope.exclude.clone());
    let mut files: Vec<PathBuf> = Vec::new();
    files.extend(config.ingest.openapi.iter().cloned());
    files.extend(config.ingest.har.iter().cloned());
    files.extend(config.ingest.burp_xml.iter().cloned());
    files.extend(config.ingest.graphql.iter().cloned());
    let mut recorded = 0usize;
    let mut skipped = 0usize;
    for file in files {
        for endpoint in
            import::import_file(&file).map_err(|err| FeralError::Config(format!("ingest {err}")))?
        {
            let target = endpoint
                .target
                .clone()
                .or_else(|| config.scope.targets.first().cloned())
                .unwrap_or_default();
            if target.is_empty() || guard_in(&target, &scope).is_err() {
                skipped += 1;
                continue;
            }
            ledger
                .record_endpoint(&Endpoint {
                    target,
                    method: endpoint.method,
                    route: endpoint.route,
                    parameter: endpoint.parameter,
                    technology: None,
                    source: endpoint.source,
                })
                .await?;
            recorded += 1;
        }
    }
    if recorded + skipped > 0 {
        println!("ingested endpoints: {recorded} in scope, {skipped} skipped (out of scope)");
    }
    Ok(())
}

/// Independently replay every FoundCandidate row. A row only becomes confirmed
/// when the verifier produces a proof artifact; otherwise it is rejected,
/// marked likely or inconclusive with the verifier's reason next to it.
pub(crate) struct VerifyStats {
    pub total: usize,
    pub confirmed: usize,
    pub likely: usize,
    pub rejected: usize,
    pub inconclusive: usize,
    pub skipped: usize,
    pub errors: usize,
}

impl VerifyStats {
    pub fn report(&self) {
        println!();
        println!("candidates:   {}", self.total);
        println!("confirmed:    {}", self.confirmed);
        println!("likely:       {}", self.likely);
        println!("rejected:     {}", self.rejected);
        println!("inconclusive: {}", self.inconclusive);
        println!("skipped:      {}", self.skipped);
        println!("errors:       {}", self.errors);
    }
}

fn side_effect_reason(
    config: &EngagementConfig,
    setup: &Option<String>,
    location: &str,
    policy: &Scope,
) -> Option<String> {
    if let Some(raw) = setup {
        if let Ok(setup) = serde_json::from_str::<feral_core::chain::ChainSetup>(raw) {
            let target = if setup.location.starts_with("http://")
                || setup.location.starts_with("https://")
            {
                setup.location.clone()
            } else {
                format!(
                    "{}{}",
                    config
                        .scope
                        .targets
                        .first()
                        .map(String::as_str)
                        .unwrap_or("")
                        .trim_end_matches('/'),
                    setup.location
                )
            };
            let body = setup
                .body
                .as_deref()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
            if let Err(err) = policy.check_side_effects(&setup.method, &target, body.as_ref()) {
                return Some(err.to_string());
            }
        }
    }
    let template = RequestTemplate::from_location(location).ok()?;
    let target = if template.path.starts_with("http://") || template.path.starts_with("https://") {
        template.path.clone()
    } else {
        format!(
            "{}{}",
            config
                .scope
                .targets
                .first()
                .map(String::as_str)
                .unwrap_or("")
                .trim_end_matches('/'),
            template.path
        )
    };
    policy
        .check_side_effects(&template.method, &target, template.body.as_ref())
        .err()
        .map(|err| err.to_string())
}

fn matching_hypothesis_key(hypotheses: &[HypothesisRecord], entry: &LedgerEntry) -> Option<String> {
    let template = RequestTemplate::from_location(&entry.endpoint_or_target).ok()?;
    let route = route_template(&template.path);
    hypotheses
        .iter()
        .find(|hypothesis| {
            hypothesis.vuln_class == entry.hypothesis
                && hypothesis.method == template.method
                && hypothesis.route == route
                && entry.endpoint_or_target.contains(&hypothesis.target)
        })
        .map(|hypothesis| hypothesis.dedupe_key.clone())
}

async fn record_graphql_introspection(
    config: &EngagementConfig,
    ledger: &Ledger,
    policy: &Scope,
) -> Result<(), FeralError> {
    let technique = feral_verify::graphql::INTROSPECTION_TECHNIQUE;
    if ledger
        .entries()
        .await?
        .iter()
        .any(|entry| entry.technique == technique)
    {
        return Ok(());
    }
    let Some(base) = config.scope.targets.first() else {
        return Ok(());
    };
    if guard_in(base, policy).is_err() {
        return Ok(());
    }
    match feral_verify::graphql::probe_introspection(&config.verify.auth, base).await {
        Ok(Some(evidence)) => {
            let entry = LedgerEntry::new(
                format!("{}/graphql", base.trim_end_matches('/')),
                VulnClass::InfoDisclosure,
                technique,
                "graphql",
                AttemptResult::Likely,
                0,
            );
            ledger.record(&entry).await?;
            let proof = ProofRecord::new(
                entry.id,
                AttemptResult::Likely,
                Some("config".to_string()),
                evidence.clone(),
                vec![format!(
                    "POST {}/graphql with {} as an anonymous session",
                    base.trim_end_matches('/'),
                    feral_verify::graphql::INTROSPECTION_QUERY
                )],
            );
            ledger.record_proof(&proof).await?;
            println!("config: {evidence}");
        }
        Ok(None) => {}
        Err(err) => eprintln!("graphql introspection probe failed: {err}"),
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
struct BrowserCliOptions {
    cdp_url: Option<String>,
    allow_remote_cdp: bool,
    proxy_url: Option<String>,
}

pub(crate) async fn verify_config(config: &EngagementConfig) -> Result<VerifyStats, FeralError> {
    verify_config_with_browser(config, BrowserCliOptions::default()).await
}

async fn verify_config_with_browser(
    config: &EngagementConfig,
    browser: BrowserCliOptions,
) -> Result<VerifyStats, FeralError> {
    #[cfg(not(feature = "browser"))]
    if browser.cdp_url.is_some() || browser.allow_remote_cdp || browser.proxy_url.is_some() {
        return Err(FeralError::Config(
            "browser verification requires rebuilding feral with --features browser".to_string(),
        ));
    }
    let ledger = Ledger::open(&config.ledger.path).await?;
    let policy = Scope::new(config.scope.targets.clone())
        .with_exclude(config.scope.exclude.clone())
        .with_authorization(config.scope.authorization().map_err(FeralError::Config)?)
        .with_destructive(config.scope.allow_destructive)
        .with_side_effects(config.side_effects.policy());
    if let Some(violation) = policy.time_violation(time::OffsetDateTime::now_utc()) {
        return Err(FeralError::Config(format!(
            "engagement authorization policy: {violation}"
        )));
    }

    let hypotheses = Arc::new(ledger.hypotheses().await?);
    let candidates = ledger.candidates().await?;
    let total = candidates.len();
    let mut stats = VerifyStats {
        total,
        confirmed: 0,
        likely: 0,
        rejected: 0,
        inconclusive: 0,
        skipped: 0,
        errors: 0,
    };
    if candidates.is_empty() {
        println!("no FoundCandidate entries to verify");
        return Ok(stats);
    }

    let existing_proof_ids = ledger
        .proofs()
        .await?
        .into_iter()
        .map(|proof| proof.id)
        .collect::<BTreeSet<_>>();
    let engine = if let Some(base) = &config.verify.direct_base {
        Arc::new(build_engine_direct(
            config,
            base.clone(),
            Some(ledger.clone()),
        )?)
    } else {
        let sandbox = Sandbox::connect(
            &config.verify.image,
            config.verify.port,
            Duration::from_secs(config.verify.startup_timeout_secs),
        )
        .await
        .map_err(|err| FeralError::Config(format!("verification sandbox unavailable: {err}")))?;
        Arc::new(build_engine_with_browser(
            config,
            sandbox,
            Some(ledger.clone()),
            &browser,
        )?)
    };
    let ledger = Arc::new(ledger);
    let has_graphql = !config.ingest.graphql.is_empty()
        || candidates
            .iter()
            .any(|entry| entry.endpoint_or_target.contains('#'));
    if has_graphql {
        record_graphql_introspection(config, &ledger, &policy).await?;
    }
    let permits = Arc::new(tokio::sync::Semaphore::new(
        config.agents.max_concurrency.max(1),
    ));

    enum Outcome {
        Verdict(AttemptResult, String, String),
        Skipped(String, VulnClass),
        Error(String, String),
    }

    let mut tasks = tokio::task::JoinSet::new();
    for entry in candidates {
        if let Some(violation) =
            policy.policy_violation(entry.hypothesis, time::OffsetDateTime::now_utc())
        {
            ledger
                .record_policy_block(violation.as_str(), &entry.endpoint_or_target)
                .await?;
            stats.errors += 1;
            eprintln!(
                "blocked {} [{}]: engagement authorization policy {violation}",
                entry.endpoint_or_target, entry.hypothesis
            );
            continue;
        }
        let blocked = side_effect_reason(config, &entry.setup, &entry.endpoint_or_target, &policy);
        if let Some(reason) = blocked {
            let proof = ProofRecord::new(
                entry.id,
                AttemptResult::Rejected,
                None,
                reason.clone(),
                vec!["Side-effect policy gate blocked the request before replay".to_string()],
            );
            ledger.record_proof(&proof).await?;
            ledger.set_result(entry.id, AttemptResult::Rejected).await?;
            stats.rejected += 1;
            println!("rejected: {} -- {reason}", entry.endpoint_or_target);
            continue;
        }
        let engine = Arc::clone(&engine);
        let ledger = Arc::clone(&ledger);
        let permits = Arc::clone(&permits);
        let hypotheses = Arc::clone(&hypotheses);
        tasks.spawn(async move {
            let Ok(_permit) = permits.acquire_owned().await else {
                return Outcome::Error(entry.endpoint_or_target.clone(), "cancelled".to_string());
            };
            let dedupe_key = matching_hypothesis_key(&hypotheses, &entry);
            let location = entry.endpoint_or_target.clone();
            let candidate = Candidate {
                target: entry.endpoint_or_target.clone(),
                location: location.clone(),
                class: entry.hypothesis,
                technique: entry.technique.clone(),
                request: None,
                setup: entry
                    .setup
                    .as_deref()
                    .and_then(|raw| serde_json::from_str(raw).ok()),
            };
            match engine.verify(&candidate).await {
                Ok(Some(Verdict::Confirmed(artifact))) => {
                    let kind = Some(artifact.kind.as_str().to_string());
                    let evidence = append_warnings(artifact.evidence.clone(), &artifact.warnings);
                    let mut proof = ProofRecord::new(
                        entry.id,
                        AttemptResult::Confirmed,
                        kind.clone(),
                        evidence.clone(),
                        artifact.reproducible_steps.clone(),
                    );
                    if let Some(curl) = artifact.curl.clone() {
                        proof = proof.with_curl(curl);
                    }
                    let outcome = AttemptResult::Confirmed;
                    if let Err(err) = ledger.record_proof(&proof).await {
                        return Outcome::Error(location, err.to_string());
                    }
                    if let Err(err) = ledger.set_result(entry.id, outcome).await {
                        return Outcome::Error(location, err.to_string());
                    }
                    if let Some(key) = &dedupe_key {
                        let verdict = VerdictRecord {
                            dedupe_key: key.clone(),
                            ledger_id: Some(entry.id),
                            outcome: outcome.as_str().to_string(),
                            kind,
                            evidence: evidence.clone(),
                        };
                        if let Err(err) = ledger.record_verdict(&verdict).await {
                            return Outcome::Error(location, err.to_string());
                        }
                        if let Err(err) = ledger.set_hypothesis_status(key, outcome.as_str()).await
                        {
                            return Outcome::Error(location, err.to_string());
                        }
                    }
                    Outcome::Verdict(outcome, location, evidence)
                }
                Ok(Some(other)) => {
                    let (outcome, reason) = match other {
                        Verdict::Likely { reason } => (AttemptResult::Likely, reason),
                        Verdict::Rejected { reason } => (AttemptResult::Rejected, reason),
                        Verdict::Inconclusive { reason } => (AttemptResult::Inconclusive, reason),
                        Verdict::Confirmed(_) => unreachable!(),
                    };
                    let proof = ProofRecord::new(
                        entry.id,
                        outcome,
                        None,
                        reason.clone(),
                        vec!["Independent replay produced no proof artifact".to_string()],
                    );
                    if let Err(err) = ledger.record_proof(&proof).await {
                        return Outcome::Error(location, err.to_string());
                    }
                    if let Err(err) = ledger.set_result(entry.id, outcome).await {
                        return Outcome::Error(location, err.to_string());
                    }
                    if let Some(key) = &dedupe_key {
                        let verdict = VerdictRecord {
                            dedupe_key: key.clone(),
                            ledger_id: Some(entry.id),
                            outcome: outcome.as_str().to_string(),
                            kind: None,
                            evidence: reason.clone(),
                        };
                        if let Err(err) = ledger.record_verdict(&verdict).await {
                            return Outcome::Error(location, err.to_string());
                        }
                        if let Err(err) = ledger.set_hypothesis_status(key, outcome.as_str()).await
                        {
                            return Outcome::Error(location, err.to_string());
                        }
                    }
                    Outcome::Verdict(outcome, location, reason)
                }
                Ok(None) => Outcome::Skipped(location, entry.hypothesis),
                Err(err) => Outcome::Error(location, err.to_string()),
            }
        });
    }

    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Outcome::Verdict(outcome, location, evidence)) => {
                match outcome {
                    AttemptResult::Confirmed => stats.confirmed += 1,
                    AttemptResult::Likely => stats.likely += 1,
                    AttemptResult::Rejected => stats.rejected += 1,
                    _ => stats.inconclusive += 1,
                }
                println!("{}: {location} -- {evidence}", outcome.as_str());
            }
            Ok(Outcome::Skipped(location, class)) => {
                stats.skipped += 1;
                eprintln!(
                    "skipped {location}: no verifier or reproduction recipe for class {class}"
                );
            }
            Ok(Outcome::Error(location, err)) => {
                stats.errors += 1;
                eprintln!("error verifying {location}: {err}");
            }
            Err(err) => {
                stats.errors += 1;
                eprintln!("error verifying candidate: {err}");
            }
        }
    }
    let confirmed_now: Vec<_> = ledger
        .confirmed_proofs()
        .await?
        .into_iter()
        .filter(|item| !existing_proof_ids.contains(&item.proof.id))
        .collect();
    for item in confirmed_now {
        let endpoints = ledger.endpoints().await?;
        let existing_routes = tested_routes(&ledger).await?;
        let task_graph =
            &mut feral_core::task_graph::TaskGraph::from_nodes(ledger.task_nodes().await?);
        let sweep = VariantSweep::new(&config.variants);
        let plans = sweep
            .enqueue(
                &ledger,
                task_graph,
                &item.finding,
                &item.proof,
                &endpoints,
                &existing_routes,
                Some(&policy),
            )
            .await?;
        for plan in plans {
            stats.total += 1;
            println!(
                "variant: {} {} {} from proof {}",
                plan.method, plan.route, plan.relation, plan.parent_proof_id
            );
            let outcome = verify_variant(&engine, &ledger, &plan, &policy).await?;
            match outcome {
                AttemptResult::Confirmed => stats.confirmed += 1,
                AttemptResult::Likely => stats.likely += 1,
                AttemptResult::Rejected => stats.rejected += 1,
                _ => stats.inconclusive += 1,
            }
            println!(
                "{}: {} {} -- variant of {}",
                outcome.as_str(),
                plan.method,
                plan.location,
                plan.parent_proof_id
            );
        }
    }
    Ok(stats)
}

/// Queue SARIF results for code verification. The location carries the rule id
/// so the code verifier can find its reproduction recipe.
async fn seed_sarif(config: &EngagementConfig, path: &Path) -> Result<(), FeralError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| FeralError::Config(format!("cannot read {}: {err}", path.display())))?;
    let document: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|err| FeralError::Config(format!("invalid SARIF {}: {err}", path.display())))?;
    let findings = feral_adapters_sarif::parse_sarif(&document);
    if findings.is_empty() {
        println!("SARIF: no results in {}", path.display());
        return Ok(());
    }

    let ledger = Ledger::open(&config.ledger.path).await?;
    let mut queued = 0usize;
    for finding in findings {
        let location = finding.location;
        if ledger.already_tried(&location, finding.vuln_class).await? {
            continue;
        }
        ledger
            .record(&LedgerEntry::new(
                location.clone(),
                finding.vuln_class,
                format!("sarif: {}", finding.evidence),
                "sarif",
                AttemptResult::FoundCandidate,
                0,
            ))
            .await?;
        queued += 1;
        println!("queued [{}] {location}", finding.vuln_class);
    }
    println!("\nSARIF findings queued: {queued}");
    Ok(())
}

/// Static source scan. Each semgrep hit becomes its own ledger row, because
/// verification is per finding (file, line and rule id), not per scan.
async fn code_scan(
    config: &EngagementConfig,
    target: Option<&Path>,
    rules: &str,
) -> Result<(), FeralError> {
    let target = match target {
        Some(path) => path.to_path_buf(),
        None => config
            .scope
            .targets
            .first()
            .map(PathBuf::from)
            .ok_or_else(|| {
                FeralError::Config(
                    "scope.targets is empty: pass --target with a source tree".to_string(),
                )
            })?,
    };
    if !target.exists() {
        return Err(FeralError::Config(format!(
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
        .map_err(|err| FeralError::Config(format!("semgrep scan failed: {err}")))?;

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

async fn ingest(config: &EngagementConfig, files: &[PathBuf]) -> Result<(), FeralError> {
    let scope = Scope::new(config.scope.targets.clone()).with_exclude(config.scope.exclude.clone());
    let ledger = Ledger::open(&config.ledger.path).await?;
    let mut total = 0usize;
    for file in files {
        let endpoints =
            import::import_file(file).map_err(|err| FeralError::Config(format!("ingest {err}")))?;
        for endpoint in endpoints {
            let target = endpoint
                .target
                .clone()
                .or_else(|| config.scope.targets.first().cloned())
                .unwrap_or_default();
            if target.is_empty() || guard_in(&target, &scope).is_err() {
                println!(
                    "skipped {} {}: out of scope",
                    endpoint.method, endpoint.route
                );
                continue;
            }
            ledger
                .record_endpoint(&Endpoint {
                    target,
                    method: endpoint.method.clone(),
                    route: endpoint.route.clone(),
                    parameter: endpoint.parameter.clone(),
                    technology: None,
                    source: endpoint.source.clone(),
                })
                .await?;
            total += 1;
            println!(
                "{} {} {}{} (from {})",
                endpoint.method,
                endpoint.route,
                endpoint.target.unwrap_or_default(),
                endpoint
                    .parameter
                    .map(|parameter| format!(" ?{parameter}="))
                    .unwrap_or_default(),
                endpoint.source
            );
        }
    }
    println!("\nendpoints imported: {total}");
    Ok(())
}

/// Second pass over confirmed rows: propose steps that were not reachable
/// before, link them with a shared `chain_id`, and queue them for replay. Each
/// step still has to survive its own verifier when `verify` runs.
async fn replay(state: &Path) -> Result<(), FeralError> {
    let ledger = Ledger::open(state.join("ledger.sqlite")).await?;
    let traces = ledger.llm_traces().await?;
    println!("decision trace timeline ({} traces)", traces.len());
    for trace in traces {
        println!(
            "#{} iteration={} subagent={} model={} parsed_ok={} tokens_in={} tokens_out={} latency_ms={} ts={}",
            trace.id,
            trace.iteration,
            trace.subagent,
            trace.model,
            trace.parsed_ok,
            trace.tokens_in,
            trace.tokens_out,
            trace.latency_ms,
            feral_core::ledger::rfc3339(trace.timestamp)
        );
        println!("  prompt: {}", trace.prompt_redacted.replace('\n', " "));
        println!("  response: {}", trace.response_raw.replace('\n', " "));
    }
    let surface = ledger.attack_surface().await?;
    if !surface.rejection_deltas.is_empty() {
        println!("rejection deltas (last 8):");
        for delta in surface.rejection_deltas {
            println!("- {delta}");
        }
    }
    Ok(())
}

async fn chain_pass_config(config: &EngagementConfig) -> Result<(), FeralError> {
    let ledger = Ledger::open(&config.ledger.path).await?;
    let spend = SpendBudget::new(&config.budget, Some(ledger.clone())).await?;
    let confirmed = ledger.confirmed().await?;
    let mut deterministic = Vec::new();
    let records = ledger.resource_objects().await?;
    if !records.is_empty() {
        let bucket = ObjectBucket::from_records(&records);
        let target = config.scope.targets.first().cloned().unwrap_or_default();
        for chain in deterministic_chains(&bucket, &target) {
            deterministic.push(feral_core::chain::ChainStep {
                target: chain.target.clone(),
                class: chain.class,
                location: chain.location.clone(),
                technique: chain.technique,
                rationale: format!(
                    "ObjectBucket emitted {} chain for {} {}",
                    match chain.kind {
                        feral_verify::DeterministicChainKind::CrossRoleBola => "cross-role BOLA",
                        feral_verify::DeterministicChainKind::PostDeleteUaf => "post-delete UAF",
                    },
                    chain.resource_type,
                    chain.object_id
                ),
                depends_on: Vec::new(),
                setup: chain.setup,
            });
        }
    }
    if confirmed.is_empty() && deterministic.is_empty() {
        println!("no confirmed findings to chain");
        return Ok(());
    }

    let reasoner: Box<dyn ChainReasoner> = match config.planner.backend {
        PlannerKind::Llm => Box::new(LlmChainReasoner::new(
            build_provider_with_spend(config, spend.clone(), "chain").await?,
        )),
        PlannerKind::Mock => Box::new(RuleChainReasoner),
    };

    let mut steps = deterministic;
    if !confirmed.is_empty() {
        match reasoner.propose(&confirmed).await {
            Ok(proposed) => steps.extend(proposed),
            Err(FeralError::BudgetExhausted(detail)) => {
                println!("budget_exhausted: {detail}");
                ledger.record_run_status("Partial", &detail).await?;
            }
            Err(err) => return Err(err),
        }
    }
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

        let chain_id = step
            .depends_on
            .iter()
            .find_map(|parent_id| {
                confirmed
                    .iter()
                    .find(|entry| entry.id == *parent_id)
                    .and_then(|entry| entry.chain_id.clone())
            })
            .unwrap_or_else(|| {
                format!(
                    "chain-{}-{index}",
                    time::OffsetDateTime::now_utc().unix_timestamp()
                )
            });

        for parent_id in &step.depends_on {
            ledger.set_chain(*parent_id, &chain_id).await?;
        }
        let mut entry = LedgerEntry::new(
            step.location.clone(),
            step.class,
            step.technique.clone(),
            "chain-reasoner",
            AttemptResult::FoundCandidate,
            0,
        )
        .with_chain(&chain_id);
        if let Some(setup) = &step.setup {
            let raw = serde_json::to_string(setup)
                .map_err(|err| FeralError::Config(format!("chain setup serialization: {err}")))?;
            entry = entry.with_setup(raw);
        }
        ledger.record(&entry).await?;
        queued += 1;
        println!(
            "queued [{chain_id}] {} {} -- {}",
            step.class, step.location, step.rationale
        );
    }

    println!("\nchain steps queued: {queued}; run `verify` to replay each one independently");
    Ok(())
}

async fn serve(
    config_path: &Path,
    state: Option<&Path>,
    bind: &str,
    allow_remote: bool,
    auth_token: Option<&str>,
) -> Result<(), FeralError> {
    let mut config = EngagementConfig::load(config_path)?;
    project::apply_state(&mut config, state);
    let options = feral_api::ServeOptions {
        allow_remote,
        auth_token: auth_token.map(str::to_string),
        max_cost_usd: config.budget.max_cost_usd,
        warn_at_ratio: config.budget.warn_at_ratio,
    };
    feral_api::validate_bind(bind, options.allow_remote, options.auth_token.as_deref())
        .map_err(|err| FeralError::Config(format!("dashboard bind refused: {err}")))?;
    let ledger = Ledger::open(&config.ledger.path).await?;
    println!(
        "dashboard: http://{bind}  (ledger {}, read-only)",
        config.ledger.path.display()
    );
    feral_api::serve_with_options(ledger, bind, options)
        .await
        .map_err(|err| FeralError::Config(format!("dashboard failed: {err}")))
}

async fn write_report(
    config_path: &Path,
    state: Option<&Path>,
    out: Option<&Path>,
    format: &str,
    export_poc: Option<&Path>,
) -> Result<(), FeralError> {
    let mut config = EngagementConfig::load(config_path)?;
    project::apply_state(&mut config, state);
    let ledger = Ledger::open(&config.ledger.path).await?;
    let entries = ledger.entries().await?;
    let proofs = ledger.proofs().await?;
    let spend = ledger.llm_spend_summary().await?;

    let rendered = match format.to_ascii_lowercase().as_str() {
        "markdown" | "md" => report::render_with_spend(&config, &entries, &proofs, None, 0, &spend),
        "json" => report::render_json_with_spend(&config, &entries, &proofs, &spend)
            .map_err(|err| FeralError::Config(format!("json report: {err}")))?,
        "sarif" => report::render_sarif(&config, &entries, &proofs)
            .map_err(|err| FeralError::Config(format!("sarif report: {err}")))?,
        other => {
            return Err(FeralError::Config(format!(
                "unknown report format '{other}' (markdown, json, sarif)"
            )))
        }
    };

    match out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(path, rendered)?;
            println!("report: {}", path.display());
        }
        None => print!("{rendered}"),
    }
    if let Some(dir) = export_poc {
        let confirmed = ledger.confirmed_proofs().await?;
        let written = feral_core::poc::export_confirmed(dir, &confirmed)?;
        println!(
            "poc bundles: {} files for {} confirmed proof(s) in {}",
            written.len(),
            confirmed.len(),
            dir.display()
        );
    }
    Ok(())
}

/// Only adapters that exist today are registered; anything else fails loudly
/// rather than silently running with fewer tools than configured.
fn build_registry(config: &EngagementConfig) -> Result<ToolRegistry, FeralError> {
    let mut registry = ToolRegistry::new();
    for name in &config.tools.enabled {
        if config
            .tools
            .custom
            .iter()
            .any(|custom| custom.name == *name)
        {
            continue;
        }
        match name.as_str() {
            "mock" => registry.register(Arc::new(MockTool::passive("mock").with_finding(
                Finding::new(
                    VulnClass::Recon,
                    "/",
                    "mock evidence: recon probe observed the root document",
                    0.2,
                ),
            ))),
            "nuclei" => registry.register(Arc::new(NucleiTool::new())),
            "burp" => registry.register(Arc::new(BurpTool::new())),
            "semgrep" => registry.register(Arc::new(SemgrepTool::new())),
            "sarif" => registry.register(Arc::new(SarifAdapter::new(config.ingest.sarif.clone()))),
            "openapi" | "har" | "graphql" => {
                let files = match name.as_str() {
                    "openapi" => &config.ingest.openapi,
                    "har" => &config.ingest.har,
                    _ => &config.ingest.graphql,
                };
                registry.register(Arc::new(
                    WebImportTool::from_files(name.clone(), files).map_err(FeralError::Config)?,
                ));
            }
            "http" => {
                let rate = config
                    .scope
                    .max_requests_per_sec
                    .map(f64::from)
                    .or(config.agents.requests_per_second);
                let mut tool = HttpTool::new().with_pacing(&config.pacing, rate);
                if let Some(role) = &config.tools.discovery_role {
                    let auth = AuthContext::from_config(&config.verify.auth)
                        .map_err(|err| FeralError::Config(format!("discovery auth roles: {err}")))?
                        .with_pacing(&config.pacing, rate)
                        .with_side_effects(config.side_effects.policy());
                    tool = tool.with_auth_context(Arc::new(auth), role.clone());
                }
                for role in &config.verify.auth.roles {
                    tool = tool.with_session(feral_adapters_web::Session {
                        name: role.name.clone(),
                        headers: role.headers.clone().into_iter().collect(),
                    });
                }
                registry.register(Arc::new(tool));
            }
            other => {
                if let Some(server) = config
                    .mcp
                    .servers
                    .iter()
                    .find(|server| server.name == other)
                {
                    let mut mcp = McpServer::new(server.name.clone(), server.command.clone())
                        .with_args(server.args.clone());
                    if let Some(tool) = &server.tool {
                        mcp = mcp.with_tool(tool.clone());
                    }
                    registry.register(Arc::new(McpTool::new(mcp)));
                    continue;
                }
                return Err(FeralError::Config(format!(
                    "tool adapter '{other}' is not registered (available: mock, nuclei, burp, semgrep, sarif, openapi, har, http, custom tools, and any mcp.servers[].name)"
                )));
            }
        }
    }
    if !config.tools.custom.is_empty() {
        let scope = Scope::new(config.scope.targets.clone())
            .with_exclude(config.scope.exclude.clone())
            .with_authorization(config.scope.authorization().map_err(FeralError::Config)?)
            .with_destructive(config.scope.allow_destructive)
            .with_side_effects(config.side_effects.policy());
        for custom in &config.tools.custom {
            let executor = DeviceExecutor::new(config.system_clearance.clone(), scope.clone());
            let tool =
                CustomTool::new(custom, executor, config.ledger.path.clone(), scope.clone())?;
            registry.register(Arc::new(tool));
        }
    }
    Ok(registry)
}

async fn build_secondary_provider(
    config: &EngagementConfig,
    provider: Option<&str>,
    model: Option<&str>,
    api_base: Option<&str>,
    api_key_env: Option<&str>,
) -> Result<Option<Arc<dyn LlmProvider>>, FeralError> {
    if provider.is_none() && model.is_none() && api_base.is_none() && api_key_env.is_none() {
        return Ok(None);
    }
    let mut config = config.clone();
    if let Some(provider) = provider {
        config.planner.provider = match provider.trim().to_ascii_lowercase().as_str() {
            "anthropic" => ProviderKind::Anthropic,
            "openai_compatible" | "openai-compatible" | "ollama" => {
                ProviderKind::OpenaiCompatible
            }
            "replay" => ProviderKind::Replay,
            other => {
                return Err(FeralError::Config(format!(
                    "unknown secondary provider '{other}' (anthropic, openai_compatible, ollama, replay)"
                )))
            }
        };
    }
    if let Some(model) = model {
        config.planner.model = Some(model.to_string());
    }
    if let Some(base) = api_base {
        config.planner.base_url = Some(base.to_string());
    }
    if let Some(env_var) = api_key_env {
        config.planner.api_key_env = Some(env_var.to_string());
    } else if provider.is_some_and(|name| name.trim().eq_ignore_ascii_case("ollama"))
        && api_key_env.is_none()
    {
        config.planner.api_key_env = Some(String::new());
    }
    Ok(Some(build_provider(&config).await?))
}

pub(crate) async fn build_provider(
    config: &EngagementConfig,
) -> Result<Arc<dyn LlmProvider>, FeralError> {
    let ledger = Ledger::open(&config.ledger.path).await.ok();
    let spend = SpendBudget::new(&config.budget, ledger).await?;
    build_provider_with_spend(config, spend, "planner").await
}

pub(crate) async fn build_provider_with_spend(
    config: &EngagementConfig,
    spend: Arc<SpendBudget>,
    phase: &str,
) -> Result<Arc<dyn LlmProvider>, FeralError> {
    Ok(Arc::new(BudgetedProvider::new(
        build_raw_provider(config)?,
        spend,
        phase,
    )))
}

fn build_raw_provider(config: &EngagementConfig) -> Result<Arc<dyn LlmProvider>, FeralError> {
    Ok(match config.planner.provider {
        ProviderKind::Anthropic => {
            let env_var = config
                .planner
                .api_key_env
                .clone()
                .unwrap_or_else(|| config::LLM_KEY_ENV.to_string());
            let api_key = config::llm_api_key_from(&env_var)?;
            let model = config
                .planner
                .model
                .clone()
                .unwrap_or_else(|| DEFAULT_CLAUDE_MODEL.to_string());
            Arc::new(AnthropicProvider::new(api_key, model))
        }
        ProviderKind::OpenaiCompatible => {
            let base_url = config.planner.base_url.clone().ok_or_else(|| {
                FeralError::Config(
                    "planner.base_url is required for provider = \"openai_compatible\"".to_string(),
                )
            })?;
            let api_key = config
                .planner
                .api_key_env
                .as_deref()
                .filter(|name| !name.trim().is_empty())
                .and_then(|name| std::env::var(name).ok())
                .filter(|value| !value.trim().is_empty());
            let model = config
                .planner
                .model
                .clone()
                .unwrap_or_else(|| DEFAULT_OPENAI_MODEL.to_string());
            Arc::new(OpenAiCompatibleProvider::new(base_url, model, api_key))
        }
        ProviderKind::Replay => {
            let path = config.planner.replay_file.clone().ok_or_else(|| {
                FeralError::Config(
                    "planner.replay_file is required for provider = \"replay\"".to_string(),
                )
            })?;
            Arc::new(ReplayProvider::from_file(path)?)
        }
    })
}

pub(crate) async fn build_triage_provider_with_spend(
    config: &EngagementConfig,
    spend: Arc<SpendBudget>,
) -> Result<Option<Arc<dyn LlmProvider>>, FeralError> {
    build_triage_provider_with_spend_phase(config, spend, "triage").await
}

pub(crate) async fn build_triage_provider_with_spend_phase(
    config: &EngagementConfig,
    spend: Arc<SpendBudget>,
    phase: &str,
) -> Result<Option<Arc<dyn LlmProvider>>, FeralError> {
    if !config.planner.triage_configured() {
        return Ok(None);
    }
    let kind = config
        .planner
        .triage_provider
        .unwrap_or(config.planner.provider);
    let model = config.planner.triage_model.clone();
    let base_url = config
        .planner
        .triage_api_base
        .clone()
        .or_else(|| config.planner.base_url.clone());
    let key_env = config
        .planner
        .triage_api_key_env
        .clone()
        .or_else(|| config.planner.api_key_env.clone());
    let inner: Arc<dyn LlmProvider> = match kind {
        ProviderKind::Anthropic => {
            let env_var = key_env.unwrap_or_else(|| config::LLM_KEY_ENV.to_string());
            let api_key = config::llm_api_key_from(&env_var)?;
            let model = model.unwrap_or_else(|| DEFAULT_CLAUDE_MODEL.to_string());
            let mut provider = AnthropicProvider::new(api_key, model);
            if let Some(base_url) = base_url {
                provider = provider.with_base_url(base_url);
            }
            Arc::new(provider)
        }
        ProviderKind::OpenaiCompatible => {
            let base_url = base_url.ok_or_else(|| {
                FeralError::Config(
                    "planner.triage_api_base is required for triage provider = \"openai_compatible\""
                        .to_string(),
                )
            })?;
            let api_key = key_env
                .as_deref()
                .filter(|name| !name.trim().is_empty())
                .and_then(|name| std::env::var(name).ok())
                .filter(|value| !value.trim().is_empty());
            let model = model.unwrap_or_else(|| DEFAULT_OPENAI_MODEL.to_string());
            Arc::new(OpenAiCompatibleProvider::new(base_url, model, api_key))
        }
        ProviderKind::Replay => {
            let path = config.planner.replay_file.clone().ok_or_else(|| {
                FeralError::Config(
                    "planner.replay_file is required for provider = \"replay\"".to_string(),
                )
            })?;
            Arc::new(ReplayProvider::from_file(path)?)
        }
    };
    Ok(Some(Arc::new(BudgetedProvider::new(inner, spend, phase))))
}
