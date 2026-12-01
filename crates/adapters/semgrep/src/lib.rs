//! Adapter for the `semgrep` static source analyser.
//!
//! It runs semgrep as a subprocess and turns each result into one *candidate*.
//! A pattern match is not a finding: `crates/verify` has to reproduce the flaw
//! with a generated program before anything is confirmed.
//!
//! The finding location carries the rule id, because verification needs it:
//! `<path>:<line>#semgrep:<check_id>`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use async_trait::async_trait;
use serde_json::Value;
use tokio::process::Command;

use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

/// Separator between the source location and the semgrep rule id.
pub const RULE_MARKER: &str = "#semgrep:";

const MAX_FINDINGS: usize = 200;
const MAX_EVIDENCE: usize = 300;

#[derive(Debug, Clone)]
pub struct SemgrepTool {
    name: String,
    binary: PathBuf,
    /// `auto` (registry rules) or a path to a local rule file/directory.
    config: String,
}

impl Default for SemgrepTool {
    fn default() -> Self {
        Self::new()
    }
}

impl SemgrepTool {
    pub fn new() -> Self {
        Self {
            name: "semgrep".to_string(),
            binary: PathBuf::from("semgrep"),
            config: "auto".to_string(),
        }
    }

    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.binary = binary.into();
        self
    }

    /// Use a local rule file or directory instead of the registry's `auto` set.
    pub fn with_config(mut self, config: impl Into<String>) -> Self {
        self.config = config.into();
        self
    }

    /// Exact argument vector, kept separate so the command line is testable.
    fn arguments(&self, target: &str) -> Vec<String> {
        vec![
            "scan".to_string(),
            "--config".to_string(),
            self.config.clone(),
            "--json".to_string(),
            "--quiet".to_string(),
            // No telemetry and no version-check traffic during an engagement.
            "--metrics".to_string(),
            "off".to_string(),
            "--disable-version-check".to_string(),
            // Bound the run: a huge generated file must not stall a scan.
            "--timeout".to_string(),
            "30".to_string(),
            "--max-target-bytes".to_string(),
            "2000000".to_string(),
            target.to_string(),
        ]
    }
}

#[async_trait]
impl SecurityTool for SemgrepTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: vec![
                VulnClass::Recon,
                VulnClass::InfoDisclosure,
                VulnClass::Rce,
                VulnClass::Xss,
                VulnClass::Ssrf,
                VulnClass::Deserialization,
                VulnClass::Idor,
                VulnClass::Other,
            ],
            // Source is parsed, never executed: passive by construction.
            mode: ToolMode::Passive,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        let target = task.target.trim();
        if target.is_empty() {
            return Err(ToolError::Execution(
                "semgrep needs a path to a source tree or file".to_string(),
            ));
        }
        if !std::path::Path::new(target).exists() {
            return Err(ToolError::Execution(format!(
                "target '{target}' does not exist (semgrep analysis is file-based)"
            )));
        }

        let output = Command::new(&self.binary)
            .args(self.arguments(target))
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|err| {
                ToolError::Unavailable(format!(
                    "could not run semgrep at '{}': {err} (install it with `pipx install semgrep`)",
                    self.binary.display()
                ))
            })?;

        // semgrep exits 1 when it reports findings; only an empty stdout with a
        // failed exit means the run itself failed.
        if !output.status.success() && output.stdout.iter().all(u8::is_ascii_whitespace) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ToolError::Execution(format!(
                "semgrep exited with {}: {}",
                output.status.code().unwrap_or(-1),
                truncate(stderr.trim(), MAX_EVIDENCE)
            )));
        }

        let parsed = parse_results(&output.stdout)?;
        // Semgrep's default .semgrepignore excludes test/vendor directories. A
        // run that read no file must not look like a clean scan.
        if parsed.scanned == Some(0) && parsed.findings.is_empty() {
            return Err(ToolError::Execution(format!(
                "semgrep scanned no files under '{target}': the default .semgrepignore excludes test/, vendor/ and similar directories; scan the source root instead"
            )));
        }
        Ok(ToolOutput::new(self.name.clone(), target, parsed.findings))
    }
}

struct Parsed {
    findings: Vec<Finding>,
    /// Number of files semgrep actually read; `None` when the tool omitted it.
    scanned: Option<usize>,
}

/// Parse semgrep's `--json` document. `results[].extra.metadata` carries the
/// rule category, CWE and vulnerability class we classify on.
fn parse_results(stdout: &[u8]) -> Result<Parsed, ToolError> {
    if stdout.iter().all(u8::is_ascii_whitespace) {
        return Ok(Parsed {
            findings: Vec::new(),
            scanned: None,
        });
    }

    let document: Value = serde_json::from_slice(stdout).map_err(|err| {
        ToolError::Parse(format!(
            "semgrep output is not JSON: {err}: {}",
            truncate(&String::from_utf8_lossy(stdout), MAX_EVIDENCE)
        ))
    })?;

    let results = document
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| ToolError::Parse("semgrep JSON has no 'results' array".to_string()))?;

    let mut findings = Vec::new();
    for result in results {
        let Some(check_id) = result.get("check_id").and_then(Value::as_str) else {
            continue;
        };
        let path = result
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        let line = result
            .get("start")
            .and_then(|start| start.get("line"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let extra = result.get("extra");
        let message = extra
            .and_then(|extra| extra.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let severity = extra
            .and_then(|extra| extra.get("severity"))
            .and_then(Value::as_str)
            .unwrap_or("INFO");
        let metadata = extra.and_then(|extra| extra.get("metadata"));

        let mut evidence = format!(
            "semgrep {check_id} severity={} category={}",
            severity.to_ascii_uppercase(),
            metadata_field(metadata, "category")
                .as_deref()
                .unwrap_or("-")
        );
        if let Some(cwe) = metadata.map(cwe_list).filter(|cwe| !cwe.is_empty()) {
            evidence.push_str(&format!(" cwe={cwe}"));
        }
        if !message.is_empty() {
            evidence.push_str(&format!(": {message}"));
        }

        findings.push(Finding::new(
            classify(check_id, metadata),
            format!("{path}:{line}{RULE_MARKER}{check_id}"),
            truncate(&evidence, MAX_EVIDENCE),
            confidence_for(severity),
        ));
    }

    findings.truncate(MAX_FINDINGS);
    Ok(Parsed {
        findings,
        scanned: document
            .get("paths")
            .and_then(|paths| paths.get("scanned"))
            .and_then(Value::as_array)
            .map(Vec::len),
    })
}

/// Map a semgrep rule to the harness's class vocabulary. Rule metadata is the
/// primary signal (vulnerability class, CWE, category); the rule id is the
/// fallback, so `--config auto` results classify without a local rule file.
fn classify(check_id: &str, metadata: Option<&Value>) -> VulnClass {
    let mut signals = check_id.to_ascii_lowercase();
    if let Some(metadata) = metadata {
        if let Some(values) = metadata.get("vulnerability_class") {
            for value in string_values(values) {
                signals.push(' ');
                signals.push_str(&value.to_ascii_lowercase());
            }
        }
        let cwes = cwe_list(metadata);
        signals.push(' ');
        signals.push_str(&cwes.to_ascii_lowercase());
    }

    let has = |needles: &[&str]| needles.iter().any(|needle| signals.contains(needle));

    if has(&[
        "deserial",
        "unsafe-yaml",
        "yaml-load",
        "pickle",
        "marshal",
        "cwe-502",
        "object-injection",
    ]) {
        VulnClass::Deserialization
    } else if has(&[
        "command-injection",
        "command_injection",
        "subprocess",
        "os-system",
        "shell-true",
        "code-injection",
        "sql-injection",
        "sqli",
        "cwe-78",
        "cwe-77",
        "cwe-94",
        "cwe-89",
    ]) {
        VulnClass::Rce
    } else if has(&["xss", "cross-site-scripting", "cwe-79:"]) {
        VulnClass::Xss
    } else if has(&["ssrf", "cwe-918"]) {
        VulnClass::Ssrf
    } else if has(&["idor", "insecure-direct-object", "cwe-639", "cwe-284"]) {
        VulnClass::Idor
    } else if has(&[
        "hardcoded",
        "hard-coded",
        "secret",
        "credential",
        "api-key",
        "access-token",
        "cwe-798",
        "cwe-259",
        "path-traversal",
        "file-disclosure",
        "information-leak",
        "sensitive-data",
        "cwe-22",
        "cwe-200",
    ]) {
        VulnClass::InfoDisclosure
    } else if metadata
        .and_then(|metadata| metadata_field(Some(metadata), "category"))
        .is_some_and(|category| {
            category.eq_ignore_ascii_case("correctness")
                || category.eq_ignore_ascii_case("best-practice")
        })
    {
        VulnClass::Recon
    } else {
        VulnClass::Other
    }
}

fn metadata_field(metadata: Option<&Value>, key: &str) -> Option<String> {
    metadata
        .and_then(|metadata| metadata.get(key))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn string_values(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Value::String(text) => vec![text.clone()],
        _ => Vec::new(),
    }
}

fn cwe_list(metadata: &Value) -> String {
    metadata
        .get("cwe")
        .map(string_values)
        .unwrap_or_default()
        .join(",")
}

fn confidence_for(severity: &str) -> f32 {
    match severity.to_ascii_uppercase().as_str() {
        "ERROR" => 0.7,
        "WARNING" => 0.5,
        "INFO" => 0.2,
        _ => 0.3,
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

    const RESULTS: &[u8] = br#"{"results":[
{"check_id":"harness.python.command-injection-shell-true","path":"vuln_app.py","start":{"line":9,"col":5},"end":{"line":9,"col":45},"extra":{"message":"User-controlled string passed to subprocess with shell=True.","severity":"ERROR","metadata":{"category":"security","vulnerability_class":["Command Injection"],"cwe":["CWE-78: Improper Neutralization of Special Elements used in an OS Command"],"confidence":"HIGH"}}},
{"check_id":"python.lang.security.audit.hardcoded-password","path":"vuln_app.py","start":{"line":5,"col":1},"extra":{"message":"Hardcoded credential.","severity":"WARNING","metadata":{"category":"security","cwe":["CWE-798: Use of Hard-coded Credentials"]}}},
{"check_id":"harness.python.unsafe-pickle-load","path":"loader.py","start":{"line":3,"col":1},"extra":{"message":"Untrusted pickle.","severity":"ERROR","metadata":{"category":"security","cwe":["CWE-502: Deserialization of Untrusted Data"]}}},
{"check_id":"python.lang.best-practice.unused-import","path":"clean_app.py","start":{"line":2,"col":1},"extra":{"message":"unused import","severity":"INFO","metadata":{"category":"best-practice"}}}
],"errors":[]}"#;

    #[test]
    fn parses_results_and_classifies_by_metadata() {
        let findings = parse_results(RESULTS).expect("parse").findings;
        assert_eq!(findings.len(), 4);

        assert_eq!(findings[0].vuln_class, VulnClass::Rce);
        assert_eq!(
            findings[0].location,
            "vuln_app.py:9#semgrep:harness.python.command-injection-shell-true"
        );
        assert!(findings[0].evidence.contains("cwe=CWE-78"));
        assert_eq!(findings[0].confidence, 0.7);

        assert_eq!(findings[1].vuln_class, VulnClass::InfoDisclosure);
        assert_eq!(findings[2].vuln_class, VulnClass::Deserialization);
        assert_eq!(findings[3].vuln_class, VulnClass::Recon);
        assert_eq!(findings[3].confidence, 0.2);
    }

    #[test]
    fn arguments_disable_telemetry_and_bound_the_scan() {
        let args = SemgrepTool::new().with_config("/rules").arguments("/src");
        assert_eq!(args[0], "scan");
        assert!(args.windows(2).any(|pair| pair == ["--config", "/rules"]));
        assert!(args.windows(2).any(|pair| pair == ["--metrics", "off"]));
        assert!(args.iter().any(|arg| arg == "--disable-version-check"));
        assert_eq!(args.last().map(String::as_str), Some("/src"));
    }

    #[test]
    fn non_json_output_is_a_parse_error() {
        assert!(matches!(
            parse_results(b"semgrep: failed to load rules\n"),
            Err(ToolError::Parse(_))
        ));
    }

    #[test]
    fn empty_output_is_a_tried_attempt() {
        let empty = parse_results(b"").expect("parse");
        assert!(empty.findings.is_empty());
        assert_eq!(empty.scanned, None);
    }
}
