use std::collections::BTreeMap;
use std::fmt::Write;
use std::time::Duration;

use feral_core::config::EngagementConfig;
use feral_core::ledger::{
    tokens_per_confirmed, AttemptResult, LedgerEntry, ProofRecord, SpendSummary,
};
use feral_core::tool::VulnClass;
use time::OffsetDateTime;

#[allow(dead_code)]
pub fn render(
    config: &EngagementConfig,
    entries: &[LedgerEntry],
    proofs: &[ProofRecord],
    wall_clock: Option<Duration>,
) -> String {
    render_with_tokens(config, entries, proofs, wall_clock, 0)
}

#[allow(dead_code)]
pub fn render_with_tokens(
    config: &EngagementConfig,
    entries: &[LedgerEntry],
    proofs: &[ProofRecord],
    wall_clock: Option<Duration>,
    planner_tokens: u64,
) -> String {
    render_with_spend(
        config,
        entries,
        proofs,
        wall_clock,
        planner_tokens,
        &SpendSummary::default(),
    )
}

pub fn render_with_spend(
    config: &EngagementConfig,
    entries: &[LedgerEntry],
    proofs: &[ProofRecord],
    wall_clock: Option<Duration>,
    planner_tokens: u64,
    spend: &SpendSummary,
) -> String {
    let confirmed: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Confirmed)
        .collect();
    let likely: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Likely)
        .collect();
    let rejected: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Rejected)
        .collect();
    let inconclusive: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Inconclusive)
        .collect();
    let pending: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::FoundCandidate)
        .collect();
    let tokens: u64 = entries.iter().map(|entry| entry.cost_tokens).sum::<u64>() + planner_tokens;
    let tool_ms: u64 = entries.iter().map(|entry| entry.duration_ms).sum();
    let per_confirmed = tokens_per_confirmed(tokens, confirmed.len());
    let verified = confirmed.len() + likely.len() + rejected.len();
    let candidate_rejection_rate =
        (verified > 0).then(|| rejected.len() as f64 * 100.0 / verified as f64);

    let wall = wall_clock.or_else(|| {
        entries
            .first()
            .zip(entries.last())
            .map(|(first, last)| (last.timestamp - first.timestamp).unsigned_abs())
    });

    let chains = chains_of(entries);

    let mut out = String::new();
    let _ = writeln!(out, "# Security assessment — {}\n", config.name);
    let _ = writeln!(
        out,
        "- Generated: {}",
        feral_core::ledger::rfc3339(OffsetDateTime::now_utc())
    );
    let _ = writeln!(out, "- Scope: {}", config.scope.targets.join(", "));
    let _ = writeln!(
        out,
        "- Planner: {} | adapters: {} | max concurrency: {}",
        match config.planner.backend {
            feral_core::config::PlannerKind::Mock => "mock (deterministic)",
            feral_core::config::PlannerKind::Llm => "LLM",
        },
        config.tools.enabled.join(", "),
        config.agents.max_concurrency
    );
    let skills = match &config.skills.dir {
        Some(dir) => format!(
            "{} (progressive, max {})",
            dir.display(),
            config.skills.max_chars
        ),
        None => "~/.feral/skills + ./.feral/skills (progressive)".to_string(),
    };
    let _ = writeln!(out, "- Skills: {skills}");
    let remaining_usd = config
        .budget
        .max_cost_usd
        .map(|max| (max - spend.spent_usd).max(0.0));
    let _ = writeln!(
        out,
        "- Budgets: tokens {} | tool invocations {} | max cost USD {}\n",
        config
            .budget
            .max_tokens
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unlimited".to_string()),
        config
            .budget
            .max_tool_invocations
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unlimited".to_string()),
        config
            .budget
            .max_cost_usd
            .map(|value| format!("${value:.6}"))
            .unwrap_or_else(|| "unlimited".to_string())
    );

    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(out, "| metric | value |\n|---|---|");
    let _ = writeln!(out, "| attempts | {} |", entries.len());
    let _ = writeln!(out, "| candidates awaiting replay | {} |", pending.len());
    let _ = writeln!(out, "| confirmed findings | {} |", confirmed.len());
    let _ = writeln!(out, "| likely findings | {} |", likely.len());
    let _ = writeln!(out, "| rejected candidates | {} |", rejected.len());
    let _ = writeln!(
        out,
        "| inconclusive verifications | {} |",
        inconclusive.len()
    );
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
    let _ = writeln!(out, "| total tokens | {tokens} |");
    let _ = writeln!(
        out,
        "| tokens per confirmed finding | {} |",
        per_confirmed
            .map(|value| value.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    );
    let _ = writeln!(out, "| LLM spend USD | ${:.6} |", spend.spent_usd);
    let _ = writeln!(
        out,
        "| LLM remaining USD | {} |",
        remaining_usd
            .map(|value| format!("${value:.6}"))
            .unwrap_or_else(|| "unbounded".to_string())
    );
    let _ = writeln!(
        out,
        "| budget exhausted | {} |",
        config
            .budget
            .max_cost_usd
            .is_some_and(|max| spend.spent_usd >= max - 1e-9)
    );
    let _ = writeln!(
        out,
        "| candidate rejection rate | {} |\n",
        candidate_rejection_rate
            .map(|rate| format!("{rate:.0}%"))
            .unwrap_or_else(|| "no candidates verified".to_string())
    );

    if !spend.by_phase.is_empty() {
        let _ = writeln!(out, "## LLM spend\n");
        let _ = writeln!(
            out,
            "| phase | calls | input tokens | output tokens | cached input tokens | spent USD |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|");
        for (phase, item) in &spend.by_phase {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | ${:.6} |",
                escape(phase),
                item.calls,
                item.input_tokens,
                item.output_tokens,
                item.cached_input_tokens,
                item.spent_usd
            );
        }
        let _ = writeln!(out);
    }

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
                    if let Some(parent) = proof.parent_proof_id {
                        let _ = writeln!(out, "- Parent proof: `{parent}`");
                    }
                    if let Some(variant_of) = &proof.variant_of {
                        let _ = writeln!(out, "- Variant of: {}", escape(variant_of));
                    }
                    if let Some(curl) = &proof.curl {
                        let _ = writeln!(out, "- Reproduce with:\n\n```bash\n{curl}\n```\n");
                    }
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

    let _ = writeln!(out, "## Likely findings\n");
    if likely.is_empty() {
        let _ = writeln!(out, "None. No candidate produced an unconfirmed signal.\n");
    }
    let _ = writeln!(
        out,
        "These items have a signal but no proof artifact. Treat them as leads, not findings.\n"
    );
    for entry in &likely {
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

    let _ = writeln!(out, "\n## Inconclusive verifications\n");
    if inconclusive.is_empty() {
        let _ = writeln!(out, "None. Verification completed for every candidate.\n");
    }
    for entry in &inconclusive {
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

    let _ = writeln!(out, "\n## Rejected candidates\n");
    if rejected.is_empty() {
        let _ = writeln!(out, "None. No candidate was replayed and rejected.\n");
    }
    for entry in &rejected {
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
        (_, Some("auth_bypass") | Some("browser_spa_auth")) | (VulnClass::AuthBypass, _) => (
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
        (_, Some("browser_xss")) | (VulnClass::Xss, _) => (
            "Medium",
            "script executes in another user's browser context",
        ),
        (VulnClass::InfoDisclosure, _) => ("Low", "non-sensitive information disclosure"),
        (VulnClass::Recon, _) => ("Info", "observation only; no boundary crossed"),
        _ => ("Medium", "impact not classified for this class"),
    }
}

fn chains_of(entries: &[LedgerEntry]) -> BTreeMap<String, Vec<&LedgerEntry>> {
    let mut chains: BTreeMap<String, Vec<&LedgerEntry>> = BTreeMap::new();
    for entry in entries {
        let Some(chain) = &entry.chain_id else {
            continue;
        };
        if matches!(
            entry.result,
            AttemptResult::Confirmed
                | AttemptResult::Likely
                | AttemptResult::Rejected
                | AttemptResult::FoundCandidate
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

#[allow(dead_code)]
pub fn render_json(
    config: &EngagementConfig,
    entries: &[LedgerEntry],
    proofs: &[ProofRecord],
) -> Result<String, serde_json::Error> {
    render_json_with_spend(config, entries, proofs, &SpendSummary::default())
}

pub fn render_json_with_spend(
    config: &EngagementConfig,
    entries: &[LedgerEntry],
    proofs: &[ProofRecord],
    spend: &SpendSummary,
) -> Result<String, serde_json::Error> {
    let confirmed: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Confirmed)
        .collect();
    let likely: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Likely)
        .collect();
    let rejected: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Rejected)
        .collect();
    let inconclusive: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Inconclusive)
        .collect();
    let total_tokens: u64 = entries.iter().map(|entry| entry.cost_tokens).sum();

    let findings: Vec<serde_json::Value> = confirmed
        .iter()
        .map(|entry| {
            let proof = proof_for(proofs, entry);
            let kind = proof.and_then(|proof| proof.kind.as_deref());
            let (severity, impact) = severity_for(entry.hypothesis, kind);
            serde_json::json!({
                "title": format!("{} at {}", entry.hypothesis.as_str(), entry.endpoint_or_target),
                "severity": severity,
                "impact": impact,
                "vuln_class": entry.hypothesis.as_str(),
                "endpoint": entry.endpoint_or_target,
                "technique": entry.technique,
                "chain_id": entry.chain_id,
                "proof": proof.map(|proof| serde_json::json!({
                    "id": proof.id,
                    "kind": proof.kind,
                    "evidence": proof.evidence,
                    "steps": proof.steps,
                    "curl": proof.curl,
                    "parent_proof_id": proof.parent_proof_id,
                    "variant_of": proof.variant_of,
                })),
            })
        })
        .collect();

    let rejected_rows: Vec<serde_json::Value> = rejected
        .iter()
        .map(|entry| {
            serde_json::json!({
                "endpoint": entry.endpoint_or_target,
                "vuln_class": entry.hypothesis.as_str(),
                "technique": entry.technique,
                "reason": proof_for(proofs, entry).map(|proof| proof.evidence.clone()),
            })
        })
        .collect();

    let remaining_usd = config
        .budget
        .max_cost_usd
        .map(|max| (max - spend.spent_usd).max(0.0));
    let cost_by_phase: BTreeMap<&String, f64> = spend
        .by_phase
        .iter()
        .map(|(phase, item)| (phase, item.spent_usd))
        .collect();
    let budget_exhausted = config
        .budget
        .max_cost_usd
        .is_some_and(|max| spend.spent_usd >= max - 1e-9);
    serde_json::to_string_pretty(&serde_json::json!({
        "tool": "feral",
        "engagement": config.name,
        "generated": feral_core::ledger::rfc3339(OffsetDateTime::now_utc()),
        "scope": config.scope.targets,
        "summary": {
            "attempts": entries.len(),
            "confirmed": confirmed.len(),
            "likely": likely.len(),
            "rejected": rejected.len(),
            "inconclusive": inconclusive.len(),
            "total_tokens": total_tokens,
            "tokens_per_confirmed_finding": tokens_per_confirmed(total_tokens, confirmed.len()),
            "candidate_rejection_rate": (confirmed.len() + likely.len() + rejected.len() > 0).then(|| {
                rejected.len() as f64 * 100.0
                    / (confirmed.len() + likely.len() + rejected.len()) as f64
            }),
            "spent_usd": spend.spent_usd,
            "cost_usd": spend.spent_usd,
            "remaining_usd": remaining_usd,
            "max_cost_usd": config.budget.max_cost_usd,
            "budget_exhausted": budget_exhausted,
            "cost_by_phase": cost_by_phase,
            "spend": {
                "spent_usd": spend.spent_usd,
                "remaining_usd": remaining_usd,
                "max_cost_usd": config.budget.max_cost_usd,
                "warn_at_ratio": config.budget.warn_at_ratio,
                "budget_exhausted": budget_exhausted,
                "calls": spend.calls,
                "input_tokens": spend.input_tokens,
                "output_tokens": spend.output_tokens,
                "cached_input_tokens": spend.cached_input_tokens,
                "by_phase": spend.by_phase,
            },
        },
        "findings": findings,
        "rejected_candidates": rejected_rows,
    }))
}

pub fn render_sarif(
    config: &EngagementConfig,
    entries: &[LedgerEntry],
    proofs: &[ProofRecord],
) -> Result<String, serde_json::Error> {
    let confirmed: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|entry| entry.result == AttemptResult::Confirmed)
        .collect();

    let mut rules = Vec::new();
    for class in VulnClass::ALL {
        if !confirmed.iter().any(|entry| entry.hypothesis == class) {
            continue;
        }
        rules.push(serde_json::json!({
            "id": format!("feral/{}", class.as_str()),
            "name": class.as_str(),
            "shortDescription": { "text": format!("Verified {} finding", class.as_str()) },
            "defaultConfiguration": { "level": "error" },
            "properties": { "tags": ["security", "feral"] },
        }));
    }

    let mut results = Vec::new();
    for entry in confirmed {
        let proof = proof_for(proofs, entry);
        let kind = proof.and_then(|proof| proof.kind.as_deref());
        let (severity, impact) = severity_for(entry.hypothesis, kind);
        let mut properties = serde_json::json!({
            "vuln_class": entry.hypothesis.as_str(),
            "severity": severity,
            "impact": impact,
            "proof_kind": kind,
            "proof_id": proof.map(|proof| proof.id.to_string()),
            "technique": entry.technique,
            "chain_id": entry.chain_id,
        });
        if let Some(proof) = proof {
            properties["evidence"] = serde_json::json!(proof.evidence);
            properties["evidence_hash"] = serde_json::json!(sha256_hex(&proof.evidence));
            properties["reproduction"] = serde_json::json!({
                "curl": proof.curl,
                "steps": proof.steps,
            });
        }
        results.push(serde_json::json!({
            "ruleId": format!("feral/{}", entry.hypothesis.as_str()),
            "level": "error",
            "message": {
                "text": proof
                    .map(|proof| proof.evidence.clone())
                    .unwrap_or_else(|| entry.technique.clone())
            },
            "locations": [sarif_location(&entry.endpoint_or_target)],
            "properties": properties,
        }));
    }

    serde_json::to_string_pretty(&serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "feral",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/godly-raam/feral",
                    "rules": rules
                }
            },
            "originalUriBaseIds": {
                "ENGAGEMENT": { "uri": format!("file://{}/", config.name) }
            },
            "results": results
        }]
    }))
}

fn sarif_location(location: &str) -> serde_json::Value {
    match code_location(location) {
        Some((path, line)) => serde_json::json!({
            "physicalLocation": {
                "artifactLocation": { "uri": path },
                "region": { "startLine": line }
            }
        }),
        None => serde_json::json!({
            "logicalLocations": [{ "fullyQualifiedName": location, "kind": "resource" }]
        }),
    }
}

fn code_location(location: &str) -> Option<(&str, u64)> {
    let (path_line, _rule) = location.split_once("#semgrep:")?;
    match path_line.rsplit_once(':') {
        Some((path, line)) => Some((path, line.parse().ok()?)),
        None => Some((path_line, 1)),
    }
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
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

    fn config() -> EngagementConfig {
        EngagementConfig {
            name: "test-engagement".to_string(),
            scope: feral_core::config::ScopeConfig {
                targets: vec!["http://127.0.0.1:3000".to_string()],
                ..Default::default()
            },
            planner: feral_core::config::PlannerConfig::default(),
            agents: feral_core::config::AgentsConfig::default(),
            tools: feral_core::config::ToolsConfig {
                enabled: vec!["mock".to_string()],
                discovery_role: None,
                custom: Vec::new(),
            },
            budget: feral_core::config::BudgetConfig::default(),
            skills: feral_core::config::SkillsConfig::default(),
            verify: feral_core::config::VerifyConfig::default(),
            ingest: feral_core::config::IngestConfig::default(),
            mcp: feral_core::config::McpConfig::default(),
            system_clearance: Default::default(),
            side_effects: Default::default(),
            pacing: Default::default(),
            proxy: Default::default(),
            mailbox: Default::default(),
            variants: Default::default(),
            ledger: feral_core::config::LedgerConfig {
                path: "ledger.db".into(),
            },
        }
    }

    fn entry(result: AttemptResult, class: VulnClass) -> LedgerEntry {
        LedgerEntry::new(
            "http://127.0.0.1:3000/api/Users/7",
            class,
            "verified technique",
            "agent-1",
            result,
            0,
        )
    }

    #[test]
    fn json_report_exposes_summary_and_candidate_rejection_rate() {
        let entries = vec![
            entry(AttemptResult::Confirmed, VulnClass::Idor),
            entry(AttemptResult::Rejected, VulnClass::Idor),
        ];
        let rendered = render_json(&config(), &entries, &[]).expect("json");
        let document: serde_json::Value = serde_json::from_str(&rendered).expect("parse");
        assert_eq!(document["tool"], "feral");
        assert_eq!(document["engagement"], "test-engagement");
        assert_eq!(document["summary"]["attempts"], 2);
        assert_eq!(document["summary"]["confirmed"], 1);
        assert_eq!(document["summary"]["likely"], 0);
        assert_eq!(document["summary"]["rejected"], 1);
        assert_eq!(document["summary"]["inconclusive"], 0);
        assert_eq!(document["summary"]["candidate_rejection_rate"], 50.0);
        assert_eq!(document["summary"]["total_tokens"], 0);
        assert_eq!(document["summary"]["tokens_per_confirmed_finding"], 0);
        assert_eq!(document["findings"][0]["vuln_class"], "idor");
        assert!(document["findings"][0]["severity"].is_string());
    }

    #[test]
    fn markdown_report_lists_all_four_verdict_states_separately() {
        let entries = vec![
            entry(AttemptResult::Confirmed, VulnClass::Idor),
            entry(AttemptResult::Likely, VulnClass::Rce),
            entry(AttemptResult::Rejected, VulnClass::Xss),
            entry(AttemptResult::Inconclusive, VulnClass::Ssrf),
        ];
        let rendered = render(&config(), &entries, &[], None);
        assert!(rendered.contains("| confirmed findings | 1 |"));
        assert!(rendered.contains("| likely findings | 1 |"));
        assert!(rendered.contains("| rejected candidates | 1 |"));
        assert!(rendered.contains("| inconclusive verifications | 1 |"));
        assert!(rendered.contains("## Confirmed findings"));
        assert!(rendered.contains("## Likely findings"));
        assert!(rendered.contains("## Inconclusive verifications"));
        assert!(rendered.contains("## Rejected candidates"));
        assert!(rendered.contains("Treat them as leads, not findings"));
        assert!(rendered.contains("| tokens per confirmed finding | 0 |"));

        let no_confirmed = render(
            &config(),
            &[entry(AttemptResult::Rejected, VulnClass::Xss)],
            &[],
            None,
        );
        assert!(no_confirmed.contains("| tokens per confirmed finding | n/a |"));
    }

    fn proof(entry: &LedgerEntry, kind: &str, evidence: &str) -> ProofRecord {
        ProofRecord::new(
            entry.id,
            AttemptResult::Confirmed,
            Some(kind.to_string()),
            evidence,
            vec!["step one".to_string()],
        )
    }

    #[test]
    fn sarif_report_dedupes_rules_and_locates_routes_and_files() {
        let http = entry(AttemptResult::Confirmed, VulnClass::Idor);
        let code = LedgerEntry::new(
            "vuln_app.py:9#semgrep:feral.python.command-injection-shell-true",
            VulnClass::Rce,
            "generated reproduction",
            "agent-1",
            AttemptResult::Confirmed,
            0,
        );
        let duplicate = entry(AttemptResult::Confirmed, VulnClass::Idor);
        let proofs = vec![
            proof(&http, "data_leak", "user_a read user_b's basket"),
            proof(&code, "code_vuln", "reproduction fired then cleared"),
            proof(&duplicate, "data_leak", "second idor proof"),
        ];
        let entries = vec![http.clone(), code.clone(), duplicate];

        let rendered = render_sarif(&config(), &entries, &proofs).expect("sarif");
        let document: serde_json::Value = serde_json::from_str(&rendered).expect("parse");
        assert_eq!(
            document["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );

        let run = &document["runs"][0];
        assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));
        let rules = run["tool"]["driver"]["rules"].as_array().expect("rules");
        assert_eq!(rules.len(), 2);
        let ids: Vec<&str> = rules
            .iter()
            .filter_map(|rule| rule["id"].as_str())
            .collect();
        assert!(ids.contains(&"feral/idor"));
        assert!(ids.contains(&"feral/rce"));

        let results = run["results"].as_array().expect("results");
        assert_eq!(results.len(), 3);
        assert_eq!(
            results[0]["properties"]["proof_id"],
            proofs[0].id.to_string()
        );
        assert_eq!(
            results[0]["properties"]["evidence_hash"]
                .as_str()
                .map(str::len),
            Some(64)
        );
        assert_eq!(results[0]["properties"]["proof_kind"], "data_leak");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
            http.endpoint_or_target
        );
        assert_eq!(results[1]["ruleId"], "feral/rce");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "vuln_app.py"
        );
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["region"]["startLine"],
            9
        );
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
        first.timestamp -= time::Duration::seconds(5);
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
