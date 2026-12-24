use std::path::Path;

use feral_core::config::EngagementConfig;
use feral_core::ledger::Ledger;
use feral_core::spend::SpendBudget;
use feral_core::FeralError;
use feral_verify::audit::{run_audit, AuditOptions};
use feral_verify::Verdict;

pub async fn run(
    config_path: &Path,
    state: Option<&Path>,
    root: &Path,
    allow_unpriced_model: bool,
) -> Result<(), FeralError> {
    let mut config = EngagementConfig::load(config_path)?;
    crate::project::apply_state(&mut config, state);
    config.budget.allow_unpriced_model |= allow_unpriced_model;
    let ledger = Ledger::open(&config.ledger.path).await?;
    let spend = SpendBudget::new(&config.budget, Some(ledger.clone())).await?;
    let deep = crate::build_provider_with_spend(&config, spend.clone(), "audit").await?;
    let fast = match crate::build_triage_provider_with_spend_phase(&config, spend.clone(), "audit")
        .await?
    {
        Some(provider) => provider,
        None => deep.clone(),
    };
    let options = AuditOptions::new(fast, deep);
    let report = run_audit(root, &ledger, &options).await?;
    println!("snapshot: {}", report.snapshot_id);
    println!("status:   {}", report.status);
    println!(
        "segments: {} total | {} audited | {} skipped | {} failed | {} pending",
        report.segments_total, report.audited, report.skipped, report.failed, report.pending
    );
    println!("rejected candidates: {}", report.rejected_candidates);
    for finding in &report.findings {
        let verdict = match &finding.verdict {
            Verdict::Confirmed(_) => "confirmed",
            Verdict::Likely { .. } => "likely",
            Verdict::Rejected { .. } => "rejected",
            Verdict::Inconclusive { .. } => "inconclusive",
        };
        println!(
            "{verdict}: {}:{}-{} [{}] {} (finding {}, ledger {})",
            finding.file,
            finding.start_line,
            finding.end_line,
            finding.vuln_class,
            finding.title,
            finding.id,
            finding
                .ledger_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "none".to_string())
        );
        if let Verdict::Likely { reason } = &finding.verdict {
            println!("  reason: {reason}");
        }
    }
    let snapshot = spend.snapshot();
    println!("spent usd: ${:.6}", snapshot.spent_usd);
    println!(
        "cost cap usd: {}",
        snapshot
            .max_cost_usd
            .map(|value| format!("${value:.6}"))
            .unwrap_or_else(|| "unlimited".to_string())
    );
    println!(
        "remaining usd: {}",
        snapshot
            .remaining_usd
            .map(|value| format!("${value:.6}"))
            .unwrap_or_else(|| "unbounded".to_string())
    );
    if report.status == "Partial" {
        println!("audit partial: unaudited segments remain in ledger");
    }
    Ok(())
}
