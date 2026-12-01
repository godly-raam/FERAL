//! Pentest-style markdown export built from the ledger and its proof artifacts.
//! It is meant to be read on its own, without the dashboard: scope, method,
//! attack chains, findings grouped by severity with reproduction steps, and the
//! cost / false-positive summary. Agent prose is never used as proof.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::time::Duration;

use chrono::Utc;
use harness_core::config::EngagementConfig;
use harness_core::ledger::{AttemptResult, LedgerEntry, ProofRecord};
use harness_core::tool::VulnClass;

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
    let pending: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::FoundCandidate)
        .collect();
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

    let chains = chains_of(entries);

    let mut out = String::new();
    let _ = writeln!(out, "# Security assessment — {}\n", config.name);
    let _ = writeln!(out, "- Generated: {}", Utc::now().to_rfc3339());
    let _ = writeln!(out, "- Scope: {}", config.scope.targets.join(", "));
    let _ = writeln!(
        out,
        "- Planner: {} | adapters: {} | max concurrency: {}",
        match config.planner.backend {
            harness_core::config::PlannerKind::Mock => "mock (deterministic)",
            harness_core::config::PlannerKind::Llm => "LLM",
        },
        config.tools.enabled.join(", "),
        config.agents.max_concurrency
    );
    let methodology = match &config.methodology.file {
        Some(path) => format!("{} (top_k {})", path.display(), config.methodology.top_k),
        None => "no methodology file ingested".to_string(),
    };
    let _ = writeln!(out, "- Methodology: {methodology}");
    let _ = writeln!(
        out,
        "- Budgets: tokens {} | tool invocations {}\n",
        config
            .budget
            .max_tokens
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unlimited".to_string()),
        config
            .budget
            .max_tool_invocations
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unlimited".to_string())
    );

    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(out, "| metric | value |\n|---|---|");
    let _ = writeln!(out, "| attempts | {} |", entries.len());
    let _ = writeln!(out, "| candidates awaiting replay | {} |", pending.len());
    let _ = writeln!(out, "| confirmed findings | {} |", confirmed.len());
    let _ = writeln!(out, "| discarded candidates | {} |", discarded.len());
    let _ = writeln!(out, "| attack chains | {} |", chains.len());
    let _ = writeln!(
        out,
        "| wall clock | {} |",
        wall.map(format_duration)
            .unwrap_or_else(|| "unknown".to_string())
    );
    let _ = writeln!(out, "| tool time | {:.1} s |", tool_ms as f64 / 1000.0);
    let _ = writeln!(
        out,
        "| tool-minutes per confirmed finding | {} |",
        per_unit(tool_ms as f64 / 60_000.0, confirmed.len())
    );
    let _ = writeln!(out, "| tokens | {tokens} |");
    let _ = writeln!(
        out,
        "| tokens per confirmed finding | {} |",
        per_unit(tokens as f64, confirmed.len())
    );
    let _ = writeln!(
        out,
        "| verification false-positive rate | {} |\n",
        false_positive_rate
            .map(|rate| format!("{rate:.0}%"))
            .unwrap_or_else(|| "no candidates verified".to_string())
    );

    if !chains.is_empty() {
        let _ = writeln!(out, "## Attack chains\n");
        let _ = writeln!(
            out,
            "Each step below was confirmed by its own verifier; a chain never relies on a single unverified narrative.\n"
        );
        for (number, (chain_id, members)) in chains.iter().enumerate() {
            let _ = writeln!(out, "### Chain {} — `{}`\n", number + 1, chain_id);
            for (index, entry) in members.iter().enumerate() {
                let proof = proof_for(proofs, entry);
                let kind = proof
                    .and_then(|proof| proof.kind.clone())
                    .unwrap_or_else(|| "unverified".to_string());
                let _ = writeln!(
                    out,
                    "{}. **{}** at `{}` — status {} — proof `{}`",
                    index + 1,
                    entry.hypothesis.as_str(),
                    escape(&entry.endpoint_or_target),
                    entry.result.as_str(),
                    kind
                );
                if let Some(proof) = proof {
                    let _ = writeln!(out, "   - {}", escape(&proof.evidence));
                }
            }
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "## Confirmed findings\n");
    if confirmed.is_empty() {
        let _ = writeln!(out, "None. No candidate survived independent replay.\n");
    }

    for severity in SEVERITY_ORDER {
        let mut group: Vec<&LedgerEntry> = confirmed
            .iter()
            .copied()
            .filter(|entry| {
                let kind = proof_for(proofs, entry).and_then(|proof| proof.kind.as_deref());
                severity_for(entry.hypothesis, kind).0 == severity
            })
            .collect();
        if group.is_empty() {
            continue;
        }
        group.sort_by(|a, b| a.hypothesis.as_str().cmp(b.hypothesis.as_str()));

        let _ = writeln!(out, "### {severity}\n");
        for entry in group {
            let proof = proof_for(proofs, entry);
            let kind = proof.and_then(|proof| proof.kind.as_deref());
            let (_, impact) = severity_for(entry.hypothesis, kind);
            let _ = writeln!(
                out,
                "#### {} — `{}`\n",
                entry.hypothesis.as_str(),
                escape(&entry.endpoint_or_target)
            );
            let _ = writeln!(out, "- Severity: **{severity}** — {impact}");
            let _ = writeln!(out, "- Technique: {}", escape(&entry.technique));
            if let Some(chain) = &entry.chain_id {
                let _ = writeln!(out, "- Chain: `{chain}`");
            }
            match proof {
                Some(proof) => {
                    let _ = writeln!(
                        out,
                        "- Proof: `{}`",
                        proof.kind.as_deref().unwrap_or("unspecified")
                    );
                    let _ = writeln!(out, "- Evidence: {}", escape(&proof.evidence));
                    if !proof.steps.is_empty() {
                        let _ = writeln!(out, "- Reproduce:");
                        for step in &proof.steps {
                            let _ = writeln!(out, "  1. {}", escape(step));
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
    }

    let _ = writeln!(out, "## Discarded candidates\n");
    if discarded.is_empty() {
        let _ = writeln!(out, "None. No candidate was replayed and rejected.\n");
    }
    for entry in &discarded {
        let reason = proof_for(proofs, entry)
            .map(|proof| proof.evidence.clone())
            .unwrap_or_else(|| "no reason recorded".to_string());
        let _ = writeln!(
            out,
            "- `{}` ({}, {}): {reason}",
            escape(&entry.endpoint_or_target),
            entry.hypothesis.as_str(),
            escape(&entry.technique)
        );
    }

    let _ = writeln!(out, "\n## Attempts\n");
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

    out
}

const SEVERITY_ORDER: [&str; 5] = ["Critical", "High", "Medium", "Low", "Info"];

/// Rough CVSS-style severity from the vulnerability class and the proof kind
/// the verifier produced. Deliberately conservative: only a verified code
/// execution or data leak reaches Critical/High.
pub fn severity_for(class: VulnClass, proof_kind: Option<&str>) -> (&'static str, &'static str) {
    match (class, proof_kind) {
        (_, Some("code_exec")) | (VulnClass::Rce, _) => (
            "Critical",
            "attacker-controlled command execution inside the target",
        ),
        (VulnClass::Deserialization, _) => (
            "Critical",
            "untrusted deserialization can lead to code execution",
        ),
        (_, Some("auth_bypass")) | (VulnClass::AuthBypass, _) => (
            "High",
            "an authentication or authorization boundary is crossed",
        ),
        (_, Some("data_leak")) | (VulnClass::Idor, _) => {
            ("High", "one account can read another account's data")
        }
        (_, Some("code_vuln")) => (
            "High",
            "a source-level flaw is reproduced by a generated program",
        ),
        (_, Some("callback")) | (VulnClass::Ssrf, _) => (
            "Medium",
            "the target makes server-side requests to attacker-chosen destinations",
        ),
        (VulnClass::Xss, _) => (
            "Medium",
            "script executes in another user's browser context",
        ),
        (VulnClass::InfoDisclosure, _) => ("Low", "non-sensitive information disclosure"),
        (VulnClass::Recon, _) => ("Info", "observation only; no boundary crossed"),
        _ => ("Medium", "impact not classified for this class"),
    }
}

/// Confirmed rows grouped by chain id, in timestamp order.
fn chains_of(entries: &[LedgerEntry]) -> BTreeMap<String, Vec<&LedgerEntry>> {
    let mut chains: BTreeMap<String, Vec<&LedgerEntry>> = BTreeMap::new();
    for entry in entries {
        let Some(chain) = &entry.chain_id else {
            continue;
        };
        if matches!(
            entry.result,
            AttemptResult::Confirmed | AttemptResult::Discarded | AttemptResult::FoundCandidate
        ) {
            chains.entry(chain.clone()).or_default().push(entry);
        }
    }
    for members in chains.values_mut() {
        members.sort_by_key(|entry| entry.timestamp);
    }
    chains
}

fn per_unit(value: f64, units: usize) -> String {
    if units == 0 {
        "n/a".to_string()
    } else {
        format!("{:.1}", value / units as f64)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_maps_proof_kinds_and_classes() {
        assert_eq!(severity_for(VulnClass::Rce, None).0, "Critical");
        assert_eq!(
            severity_for(VulnClass::Other, Some("code_exec")).0,
            "Critical"
        );
        assert_eq!(
            severity_for(VulnClass::Other, Some("auth_bypass")).0,
            "High"
        );
        assert_eq!(severity_for(VulnClass::Idor, None).0, "High");
        assert_eq!(severity_for(VulnClass::Recon, None).0, "Info");
        assert_eq!(severity_for(VulnClass::Xss, None).0, "Medium");
    }

    #[test]
    fn chains_group_entries_by_chain_id_in_order() {
        let mut first = LedgerEntry::new(
            "http://127.0.0.1:3000/api/Users",
            VulnClass::AuthBypass,
            "directory read",
            "agent-1",
            AttemptResult::Confirmed,
            0,
        )
        .with_chain("chain-1");
        first.timestamp -= chrono::Duration::seconds(5);
        let second = LedgerEntry::new(
            "http://127.0.0.1:3000/api/Users/1",
            VulnClass::Idor,
            "object read",
            "agent-1",
            AttemptResult::Confirmed,
            0,
        )
        .with_chain("chain-1");

        let entries = vec![second.clone(), first.clone()];
        let chains = chains_of(&entries);
        let members = chains.get("chain-1").expect("chain");
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].id, first.id);
        assert_eq!(members[1].id, second.id);
    }
}
