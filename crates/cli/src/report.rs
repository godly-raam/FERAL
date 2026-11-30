//! Markdown reports built from the ledger and its proof artifacts. Every
//! confirmed finding in the report carries the verifier's machine-checkable
//! evidence; agent prose is never used as proof.

use std::fmt::Write;
use std::time::Duration;

use chrono::Utc;
use harness_core::config::EngagementConfig;
use harness_core::ledger::{AttemptResult, LedgerEntry, ProofRecord};

pub fn render(
    config: &EngagementConfig,
    entries: &[LedgerEntry],
    proofs: &[ProofRecord],
    wall_clock: Option<Duration>,
) -> String {
    let confirmed: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Confirmed)
        .collect();
    let discarded: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Discarded)
        .collect();
    let candidates = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::FoundCandidate)
        .count();
    let tokens: u64 = entries.iter().map(|entry| entry.cost_tokens).sum();
    let tool_ms: u64 = entries.iter().map(|entry| entry.duration_ms).sum();
    let verified = confirmed.len() + discarded.len();
    let false_positive_rate =
        (verified > 0).then(|| discarded.len() as f64 * 100.0 / verified as f64);

    let wall = wall_clock.or_else(|| {
        entries.first().zip(entries.last()).map(|(first, last)| {
            (last.timestamp - first.timestamp)
                .to_std()
                .unwrap_or(Duration::ZERO)
        })
    });

    let mut out = String::new();
    let _ = writeln!(out, "# Engagement report — {}\n", config.name);
    let _ = writeln!(out, "- Generated: {}", Utc::now().to_rfc3339());
    let _ = writeln!(out, "- Scope: {}", config.scope.targets.join(", "));
    let _ = writeln!(
        out,
        "- Wall clock: {}",
        wall.map(format_duration)
            .unwrap_or_else(|| "unknown".to_string())
    );
    let _ = writeln!(
        out,
        "- Attempts: {} | candidates: {candidates} | confirmed: {} | discarded: {}",
        entries.len(),
        confirmed.len(),
        discarded.len()
    );
    let _ = writeln!(
        out,
        "- Tool time: {:.1}s | tool-seconds per confirmed: {}",
        tool_ms as f64 / 1000.0,
        if confirmed.is_empty() {
            "n/a".to_string()
        } else {
            format!("{:.1}", tool_ms as f64 / 1000.0 / confirmed.len() as f64)
        }
    );
    let _ = writeln!(
        out,
        "- Tokens: {tokens} | tokens per confirmed: {}",
        if confirmed.is_empty() {
            "n/a".to_string()
        } else {
            format!("{:.1}", tokens as f64 / confirmed.len() as f64)
        }
    );
    let _ = writeln!(
        out,
        "- Verification false-positive rate: {}\n",
        false_positive_rate
            .map(|rate| format!("{rate:.0}%"))
            .unwrap_or_else(|| "no candidates verified".to_string())
    );

    let _ = writeln!(out, "## Techniques tried\n");
    let _ = writeln!(out, "| target | class | technique | result | tokens |");
    let _ = writeln!(out, "|---|---|---|---|---|");
    for entry in entries {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            escape(&entry.endpoint_or_target),
            entry.hypothesis.as_str(),
            escape(&entry.technique),
            entry.result.as_str(),
            entry.cost_tokens
        );
    }

    let _ = writeln!(out, "\n## Confirmed findings\n");
    if confirmed.is_empty() {
        let _ = writeln!(out, "None. No candidate survived independent replay.\n");
    }
    for entry in &confirmed {
        let _ = writeln!(
            out,
            "### {} — {}\n",
            entry.hypothesis.as_str(),
            entry.endpoint_or_target
        );
        let _ = writeln!(out, "- Technique: {}", entry.technique);
        match proof_for(proofs, entry) {
            Some(proof) => {
                let _ = writeln!(
                    out,
                    "- Proof: `{}`",
                    proof.kind.as_deref().unwrap_or("unspecified")
                );
                let _ = writeln!(out, "- Evidence: {}", proof.evidence);
                if !proof.steps.is_empty() {
                    let _ = writeln!(out, "- Reproduce:");
                    for step in &proof.steps {
                        let _ = writeln!(out, "  1. {step}");
                    }
                }
            }
            None => {
                let _ = writeln!(
                    out,
                    "- Proof: MISSING (this row must not be reported as confirmed)"
                );
            }
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Discarded candidates\n");
    if discarded.is_empty() {
        let _ = writeln!(out, "None.\n");
    }
    for entry in &discarded {
        let reason = proof_for(proofs, entry)
            .map(|proof| proof.evidence.clone())
            .unwrap_or_else(|| "no reason recorded".to_string());
        let _ = writeln!(
            out,
            "- {} ({}, {}): {reason}",
            entry.endpoint_or_target,
            entry.hypothesis.as_str(),
            entry.technique
        );
    }

    out
}

fn proof_for<'a>(proofs: &'a [ProofRecord], entry: &LedgerEntry) -> Option<&'a ProofRecord> {
    proofs.iter().find(|proof| proof.ledger_id == entry.id)
}

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    format!("{}m{:02}s", seconds / 60, seconds % 60)
}

fn escape(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}
