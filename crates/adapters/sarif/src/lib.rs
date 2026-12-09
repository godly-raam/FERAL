#![forbid(unsafe_code)]

use std::path::PathBuf;

use async_trait::async_trait;
use serde_json::Value;

use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

pub const RULE_MARKER: &str = "#semgrep:";

const MAX_FINDINGS: usize = 500;
const MAX_MESSAGE: usize = 300;

#[derive(Debug, Clone)]
pub struct SarifAdapter {
    name: String,
    files: Vec<PathBuf>,
}

impl SarifAdapter {
    pub fn new(files: Vec<PathBuf>) -> Self {
        Self {
            name: "sarif".to_string(),
            files,
        }
    }

    pub fn with_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.files.push(file.into());
        self
    }

    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }
}

#[async_trait]
impl SecurityTool for SarifAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: VulnClass::ALL.to_vec(),
            mode: ToolMode::Passive,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        if self.files.is_empty() {
            return Err(ToolError::Execution(
                "no SARIF files configured: set ingest.sarif = [\"results.sarif\"]".to_string(),
            ));
        }

        let mut findings = Vec::new();
        for file in &self.files {
            let raw = std::fs::read_to_string(file).map_err(|err| {
                ToolError::Execution(format!("cannot read {}: {err}", file.display()))
            })?;
            let document: Value = serde_json::from_str(&raw).map_err(|err| {
                ToolError::Parse(format!("{} is not JSON SARIF: {err}", file.display()))
            })?;
            findings.extend(parse_sarif(&document));
        }
        findings.truncate(MAX_FINDINGS);
        Ok(ToolOutput::new(self.name.clone(), task.target, findings))
    }
}

pub fn parse_sarif(document: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(runs) = document.get("runs").and_then(Value::as_array) else {
        return findings;
    };

    for run in runs {
        let rules = run
            .pointer("/tool/driver/rules")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let tool = run
            .pointer("/tool/driver/name")
            .and_then(Value::as_str)
            .unwrap_or("sarif");
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };

        for result in results {
            let rule = result
                .get("ruleIndex")
                .and_then(Value::as_u64)
                .and_then(|index| rules.get(index as usize));
            let rule_id = result
                .get("ruleId")
                .and_then(Value::as_str)
                .or_else(|| rule.and_then(|rule| rule.get("id")).and_then(Value::as_str));
            let Some(rule_id) = rule_id else {
                continue;
            };

            let message = result
                .pointer("/message/text")
                .and_then(Value::as_str)
                .or_else(|| result.pointer("/message/markdown").and_then(Value::as_str))
                .unwrap_or_default();
            let level = result
                .get("level")
                .and_then(Value::as_str)
                .or_else(|| {
                    rule.and_then(|rule| rule.pointer("/defaultConfiguration/level"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("warning");
            let location = result
                .pointer("/locations/0/physicalLocation")
                .and_then(sarif_path)
                .unwrap_or_else(|| "<unknown>".to_string());

            let mut evidence = format!(
                "sarif {tool} rule={rule_id} level={}: {message}",
                level.to_ascii_uppercase()
            );
            evidence = truncate(&evidence, MAX_MESSAGE);

            findings.push(Finding::new(
                classify(rule_id, message, rule),
                format!("{location}{RULE_MARKER}{rule_id}"),
                evidence,
                confidence_for(level),
            ));
        }
    }

    findings
}

fn sarif_path(physical: &Value) -> Option<String> {
    let path = physical
        .pointer("/artifactLocation/uri")
        .and_then(Value::as_str)?;
    Some(
        match physical
            .pointer("/region/startLine")
            .and_then(Value::as_u64)
        {
            Some(line) => format!("{path}:{line}"),
            None => path.to_string(),
        },
    )
}

fn classify(rule_id: &str, message: &str, rule: Option<&Value>) -> VulnClass {
    let mut signals = format!("{rule_id} {message}").to_ascii_lowercase();
    if let Some(tags) = rule
        .and_then(|rule| rule.get("properties"))
        .and_then(|properties| properties.get("tags"))
        .and_then(Value::as_array)
    {
        for tag in tags.iter().filter_map(Value::as_str) {
            signals.push(' ');
            signals.push_str(&tag.to_ascii_lowercase());
        }
    }
    let has = |needles: &[&str]| needles.iter().any(|needle| signals.contains(needle));

    if has(&["deserial", "pickle", "yaml-load", "unsafe-yaml", "cwe-502"]) {
        VulnClass::Deserialization
    } else if has(&[
        "command-injection",
        "command_injection",
        "code-injection",
        "code_exec",
        "code-exec",
        "code-execution",
        "remote-code",
        "shell-injection",
        "shell-true",
        "sqli",
        "sql-injection",
        "cwe-78",
        "cwe-77",
        "cwe-94",
        "cwe-89",
    ]) {
        VulnClass::Rce
    } else if has(&["xss", "cross-site", "cwe-79"]) {
        VulnClass::Xss
    } else if has(&[
        "ssrf",
        "request-forgery",
        "server-side-request",
        "server-side request",
        "cwe-918",
    ]) {
        VulnClass::Ssrf
    } else if has(&["idor", "insecure-direct-object", "cwe-639", "cwe-284"]) {
        VulnClass::Idor
    } else if has(&[
        "auth-bypass",
        "auth_bypass",
        "authentication",
        "authorization",
        "access-control",
        "bypass",
        "cwe-287",
        "cwe-306",
        "cwe-862",
        "cwe-863",
    ]) {
        VulnClass::AuthBypass
    } else if has(&[
        "hardcoded",
        "hard-coded",
        "secret",
        "credential",
        "api-key",
        "password",
        "token",
        "cwe-798",
        "cwe-259",
        "cwe-522",
        "path-traversal",
        "cwe-22",
        "cwe-200",
    ]) {
        VulnClass::InfoDisclosure
    } else {
        VulnClass::Other
    }
}

fn confidence_for(level: &str) -> f32 {
    match level.to_ascii_lowercase().as_str() {
        "error" => 0.7,
        "warning" => 0.5,
        "note" => 0.2,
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
    use serde_json::json;

    const MULTI_RUN: &[u8] = br#"{
      "version": "2.1.0",
      "runs": [
        {
          "tool": { "driver": { "name": "Semgrep", "rules": [
            { "id": "python.lang.security.audit.subprocess-shell-true",
              "properties": { "tags": ["security", "external/cwe/cwe-78"] } },
            { "id": "python.lang.security.audit.hardcoded-password",
              "defaultConfiguration": { "level": "note" } }
          ] } },
          "results": [
            { "ruleId": "python.lang.security.audit.subprocess-shell-true",
              "level": "error",
              "message": { "text": "User input reaches subprocess with shell=True." },
              "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": "app/runner.py" },
                "region": { "startLine": 42 } } }] },
            { "ruleIndex": 1,
              "message": { "text": "Hardcoded credential in source." },
              "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": "app/settings.py" } } }] }
          ]
        },
        {
          "tool": { "driver": { "name": "CodeQL", "rules": [
            { "id": "py/request-forgery" },
            { "id": "py/clear-text-logging-sensitive-data" }
          ] } },
          "results": [
            { "ruleIndex": 0,
              "level": "warning",
              "message": { "text": "Server-side request forgery from user URL." },
              "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": "app/fetch.py" },
                "region": { "startLine": 7 } } }] },
            { "ruleId": "py/clear-text-logging-sensitive-data",
              "level": "note",
              "message": { "text": "Sensitive data written to the log." } }
          ]
        }
      ]
    }"#;

    fn fixture() -> Vec<Finding> {
        let document: Value = serde_json::from_slice(MULTI_RUN).expect("json");
        parse_sarif(&document)
    }

    #[test]
    fn reads_every_run_result_rule_id_and_location() {
        let findings = fixture();
        assert_eq!(findings.len(), 4);
        assert_eq!(
            findings[0].location,
            "app/runner.py:42#semgrep:python.lang.security.audit.subprocess-shell-true"
        );
        assert_eq!(findings[0].vuln_class, VulnClass::Rce);
        assert_eq!(findings[0].confidence, 0.7);
        assert!(findings[0].evidence.contains("rule="));
        assert!(findings[0].evidence.contains("level=ERROR"));
    }

    #[test]
    fn falls_back_to_rule_index_and_rule_level() {
        let findings = fixture();
        assert_eq!(
            findings[1].location,
            "app/settings.py#semgrep:python.lang.security.audit.hardcoded-password"
        );
        assert_eq!(findings[1].vuln_class, VulnClass::InfoDisclosure);
        assert_eq!(findings[1].confidence, 0.2);
    }

    #[test]
    fn classifies_across_runs_and_keeps_unknown_kinds_static() {
        let findings = fixture();
        assert_eq!(findings[2].vuln_class, VulnClass::Ssrf);
        assert_eq!(
            findings[2].location,
            "app/fetch.py:7#semgrep:py/request-forgery"
        );
        assert_eq!(findings[3].vuln_class, VulnClass::Other);
        assert_eq!(
            findings[3].location,
            "<unknown>#semgrep:py/clear-text-logging-sensitive-data"
        );
    }

    #[test]
    fn message_markdown_is_used_when_text_is_absent() {
        let document = json!({ "runs": [{ "results": [{
            "ruleId": "rule/x",
            "message": { "markdown": "**Markdown** body" },
            "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "a.py" }, "region": { "startLine": 3 } } }]
        }] }] });
        let findings = parse_sarif(&document);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].evidence.contains("Markdown"));
    }

    #[test]
    fn a_document_without_runs_yields_nothing() {
        assert!(parse_sarif(&json!({ "version": "2.1.0" })).is_empty());
    }

    #[tokio::test]
    async fn an_adapter_without_files_fails_loudly() {
        let adapter = SarifAdapter::new(Vec::new());
        let error = adapter
            .invoke(ToolTask::new("", VulnClass::Other, "sarif import"))
            .await
            .expect_err("no files");
        assert!(matches!(error, ToolError::Execution(_)));
        assert!(adapter.files().is_empty());
    }
}
