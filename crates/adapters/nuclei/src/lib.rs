//! Adapter for the `nuclei` CLI. It runs the scanner as a subprocess and turns
//! its JSONL output into structured [`Finding`]s; raw template output never
//! reaches the planner.
//!
//! Safety: interactsh (out-of-band callbacks) is disabled and the update check
//! is disabled, so a run only touches the target it was given.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use async_trait::async_trait;
use serde_json::Value;
use tokio::process::Command;

use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

/// Bound on findings kept from one scan so a single target cannot flood memory.
const MAX_FINDINGS: usize = 200;
/// Evidence is metadata only, and short.
const MAX_EVIDENCE: usize = 300;

#[derive(Debug, Clone)]
pub struct NucleiTool {
    name: String,
    binary: PathBuf,
    severity: Vec<String>,
    tags: Vec<String>,
    rate_limit: u32,
}

impl Default for NucleiTool {
    fn default() -> Self {
        Self::new()
    }
}

impl NucleiTool {
    pub fn new() -> Self {
        Self {
            name: "nuclei".to_string(),
            binary: PathBuf::from("nuclei"),
            severity: Vec::new(),
            tags: Vec::new(),
            rate_limit: 150,
        }
    }

    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.binary = binary.into();
        self
    }

    pub fn with_severity(mut self, severity: &[&str]) -> Self {
        self.severity = severity.iter().map(|value| value.to_string()).collect();
        self
    }

    pub fn with_tags(mut self, tags: &[&str]) -> Self {
        self.tags = tags.iter().map(|value| value.to_string()).collect();
        self
    }

    pub fn with_rate_limit(mut self, requests_per_second: u32) -> Self {
        self.rate_limit = requests_per_second.max(1);
        self
    }

    /// Exact argument vector, kept separate so the command line is testable.
    fn arguments(&self, target: &str) -> Vec<String> {
        let mut args = vec![
            "-u".to_string(),
            target.to_string(),
            "-jsonl".to_string(),
            "-silent".to_string(),
            "-nc".to_string(),
            // No out-of-band callback traffic during an engagement.
            "-ni".to_string(),
            // Never mutate the template install mid-run.
            "-duc".to_string(),
            "-timeout".to_string(),
            "10".to_string(),
            "-rl".to_string(),
            self.rate_limit.to_string(),
        ];
        if !self.severity.is_empty() {
            args.push("-severity".to_string());
            args.push(self.severity.join(","));
        }
        if !self.tags.is_empty() {
            args.push("-tags".to_string());
            args.push(self.tags.join(","));
        }
        args
    }
}

#[async_trait]
impl SecurityTool for NucleiTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: vec![
                VulnClass::Recon,
                VulnClass::InfoDisclosure,
                VulnClass::Xss,
                VulnClass::Ssrf,
                VulnClass::AuthBypass,
                VulnClass::Deserialization,
                VulnClass::Rce,
                VulnClass::Other,
            ],
            // Nuclei sends attack templates, so it is intrusive by design and
            // the scope guard keeps it on localhost/Docker targets.
            mode: ToolMode::Active,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        let mut command = Command::new(&self.binary);
        command
            .args(self.arguments(&task.target))
            .kill_on_drop(true);

        let output = command.output().await.map_err(|err| {
            ToolError::Unavailable(format!(
                "could not run nuclei at '{}': {err} (install nuclei or build the adapter with an explicit binary)",
                self.binary.display()
            ))
        })?;

        if !output.status.success() && output.stdout.iter().all(u8::is_ascii_whitespace) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ToolError::Execution(format!(
                "nuclei exited with {}: {}",
                output.status.code().unwrap_or(-1),
                truncate(stderr.trim(), MAX_EVIDENCE)
            )));
        }
        if !output.status.success() {
            tracing::warn!(
                code = output.status.code().unwrap_or(-1),
                "nuclei exited non-zero but produced findings; keeping them"
            );
        }

        let findings = parse_jsonl(&output.stdout, &task.target)?;
        Ok(ToolOutput::new(self.name.clone(), task.target, findings))
    }
}

/// Parse nuclei `-jsonl` output. Malformed lines are skipped (a noisy scan
/// should still yield its valid findings), but output that is entirely
/// malformed is an error rather than an empty success.
fn parse_jsonl(stdout: &[u8], target: &str) -> Result<Vec<Finding>, ToolError> {
    let mut findings = Vec::new();
    let mut seen = 0usize;
    let mut malformed = 0usize;

    for line in stdout.split(|byte| *byte == b'\n') {
        let raw = String::from_utf8_lossy(line);
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        seen += 1;

        match serde_json::from_str::<Value>(raw) {
            Ok(value) => {
                if let Some(finding) = finding_from(&value, target) {
                    findings.push(finding);
                }
            }
            Err(err) => {
                malformed += 1;
                tracing::warn!(%err, "skipping malformed nuclei JSONL line");
            }
        }
    }

    if seen > 0 && findings.is_empty() && malformed == seen {
        return Err(ToolError::Parse(format!(
            "all {seen} nuclei output lines were malformed JSON"
        )));
    }

    findings.truncate(MAX_FINDINGS);
    Ok(findings)
}

fn finding_from(value: &Value, target: &str) -> Option<Finding> {
    let template_id = value.get("template-id").and_then(Value::as_str)?;
    let info = value.get("info");
    let name = info
        .and_then(|info| info.get("name"))
        .and_then(Value::as_str)
        .unwrap_or(template_id);
    let severity = info
        .and_then(|info| info.get("severity"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let tags = info
        .and_then(|info| info.get("tags"))
        .map(tags_of)
        .unwrap_or_default();
    let classification = info.and_then(|info| info.get("classification"));
    let cve = classification
        .and_then(|classification| classification.get("cve-id"))
        .map(id_list)
        .unwrap_or_default();
    let cwe = classification
        .and_then(|classification| classification.get("cwe-id"))
        .map(id_list)
        .unwrap_or_default();
    let matcher = value
        .get("matcher-name")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let location = value
        .get("matched-at")
        .and_then(Value::as_str)
        .or_else(|| value.get("host").and_then(Value::as_str))
        .unwrap_or(target);

    let mut evidence =
        format!("nuclei {template_id} '{name}' severity={severity} matcher={matcher}");
    if !cve.is_empty() {
        evidence.push_str(&format!(" cve={cve}"));
    }
    if !cwe.is_empty() {
        evidence.push_str(&format!(" cwe={cwe}"));
    }

    Some(Finding::new(
        classify(&tags, severity),
        location,
        truncate(&evidence, MAX_EVIDENCE),
        confidence_for(severity),
    ))
}

/// Template tags are the only stable class signal nuclei exposes.
fn classify(tags: &[String], severity: &str) -> VulnClass {
    let has = |needle: &str| tags.iter().any(|tag| tag.eq_ignore_ascii_case(needle));

    if has("xss") {
        VulnClass::Xss
    } else if has("ssrf") {
        VulnClass::Ssrf
    } else if has("idor") {
        VulnClass::Idor
    } else if has("auth-bypass") || has("default-login") || has("auth") {
        VulnClass::AuthBypass
    } else if has("deserialization") {
        VulnClass::Deserialization
    } else if has("rce") || has("code-execution") {
        VulnClass::Rce
    } else if has("lfi")
        || has("exposure")
        || has("misconfig")
        || has("disclosure")
        || has("config")
    {
        VulnClass::InfoDisclosure
    } else if matches!(severity, "info" | "unknown")
        || has("tech")
        || has("detect")
        || has("discovery")
    {
        VulnClass::Recon
    } else {
        VulnClass::Other
    }
}

fn confidence_for(severity: &str) -> f32 {
    match severity {
        "critical" => 0.9,
        "high" => 0.8,
        "medium" => 0.6,
        "low" => 0.3,
        "info" => 0.15,
        _ => 0.2,
    }
}

fn tags_of(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_ascii_lowercase)
            .collect(),
        Value::String(text) => text
            .split(',')
            .map(|tag| tag.trim().to_ascii_lowercase())
            .filter(|tag| !tag.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn id_list(value: &Value) -> String {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(","),
        Value::String(text) => text.clone(),
        _ => String::new(),
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = br#"{"template-id":"prometheus-metrics","info":{"name":"Prometheus Metrics - Detect","severity":"medium","tags":["exposure","prometheus","config"],"classification":{"cve-id":null,"cwe-id":["cwe-200"]}},"matched-at":"http://127.0.0.1:3000/metrics","host":"127.0.0.1","matcher-name":"word"}
{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","severity":"info","tags":["tech"]},"matched-at":"http://127.0.0.1:3000","host":"127.0.0.1"}
not json at all
"#;

    #[test]
    fn parses_findings_and_skips_bad_lines() {
        let findings = parse_jsonl(FIXTURE, "http://127.0.0.1:3000").expect("parse");

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].vuln_class, VulnClass::InfoDisclosure);
        assert_eq!(findings[0].location, "http://127.0.0.1:3000/metrics");
        assert_eq!(findings[0].confidence, 0.6);
        assert!(findings[0].evidence.contains("prometheus-metrics"));
        assert!(findings[0].evidence.contains("cwe-200"));

        assert_eq!(findings[1].vuln_class, VulnClass::Recon);
        assert_eq!(findings[1].confidence, 0.15);
    }

    #[test]
    fn entirely_malformed_output_is_an_error() {
        let err = parse_jsonl(b"nope\nstill nope\n", "http://127.0.0.1:3000").expect_err("error");
        assert!(matches!(err, ToolError::Parse(_)));
    }

    #[test]
    fn empty_output_is_a_tried_attempt_not_an_error() {
        let findings = parse_jsonl(b"", "http://127.0.0.1:3000").expect("parse");
        assert!(findings.is_empty());
    }

    #[test]
    fn arguments_disable_network_side_effects() {
        let tool = NucleiTool::new()
            .with_severity(&["medium", "high"])
            .with_tags(&["exposure"])
            .with_rate_limit(50);
        let args = tool.arguments("http://127.0.0.1:3000");

        assert!(args
            .windows(2)
            .any(|pair| pair == ["-u", "http://127.0.0.1:3000"]));
        assert!(args.iter().any(|arg| arg == "-jsonl"));
        assert!(args.iter().any(|arg| arg == "-ni"));
        assert!(args.iter().any(|arg| arg == "-duc"));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["-severity", "medium,high"]));
        assert!(args.windows(2).any(|pair| pair == ["-tags", "exposure"]));
        assert!(args.windows(2).any(|pair| pair == ["-rl", "50"]));
    }
}
