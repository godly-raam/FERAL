//! Adapter for `radare2` static analysis of a target binary.
//!
//! It extracts imports, strings and functions from the binary and turns them
//! into *candidates*: a risky import is a reason to run the crash verifier, not
//! a finding. Nothing here is confirmed; `crates/verify` re-crashes the sample
//! under a sanitizer before a memory-safety result can be reported.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use async_trait::async_trait;
use serde_json::Value;
use tokio::process::Command;

use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

const MAX_FINDINGS: usize = 100;
const MAX_EVIDENCE: usize = 300;

/// Imports that turn into a memory-safety or command-execution candidate.
const RISKY_IMPORTS: &[(&str, &str)] = &[
    ("system", "command execution primitive imported"),
    ("popen", "command execution primitive imported"),
    ("execl", "process execution primitive imported"),
    ("execle", "process execution primitive imported"),
    ("execlp", "process execution primitive imported"),
    ("execv", "process execution primitive imported"),
    ("execvp", "process execution primitive imported"),
    ("strcpy", "unbounded string copy into a caller buffer"),
    ("strcat", "unbounded string concatenation"),
    ("sprintf", "unbounded formatted write"),
    ("gets", "unbounded line read into a caller buffer"),
    ("scanf", "unbounded formatted read"),
    ("memcpy", "length-trusted memory copy"),
    ("alloca", "stack allocation with a runtime length"),
];

#[derive(Debug, Clone)]
pub struct Radare2Tool {
    name: String,
    binary: PathBuf,
}

impl Default for Radare2Tool {
    fn default() -> Self {
        Self::new()
    }
}

impl Radare2Tool {
    pub fn new() -> Self {
        Self {
            name: "radare2".to_string(),
            binary: PathBuf::from("r2"),
        }
    }

    pub fn with_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.binary = binary.into();
        self
    }

    /// Exact argument vector. `-q` keeps the output JSON-only and one `-c`
    /// script runs all three analyses so the binary is parsed once.
    fn arguments(&self, target_binary: &str) -> Vec<String> {
        vec![
            "-q".to_string(),
            "-e".to_string(),
            "bin.relocs.apply=true".to_string(),
            "-c".to_string(),
            "iij; izzj; aflj".to_string(),
            target_binary.to_string(),
        ]
    }
}

#[async_trait]
impl SecurityTool for Radare2Tool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: vec![VulnClass::Recon, VulnClass::Rce, VulnClass::InfoDisclosure],
            // Static analysis: the binary is read, never executed.
            mode: ToolMode::Passive,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        let target = task.target.trim();
        if target.is_empty() {
            return Err(ToolError::Execution(
                "radare2 needs a path to a target binary".to_string(),
            ));
        }
        if !std::path::Path::new(target).exists() {
            return Err(ToolError::Execution(format!(
                "target binary '{target}' does not exist (analysis is file-based)"
            )));
        }

        let output = Command::new(&self.binary)
            .args(self.arguments(target))
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|err| {
                ToolError::Unavailable(format!(
                    "could not run radare2 at '{}': {err}",
                    self.binary.display()
                ))
            })?;

        if !output.status.success() && output.stdout.iter().all(u8::is_ascii_whitespace) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ToolError::Execution(format!(
                "radare2 exited with {}: {}",
                output.status.code().unwrap_or(-1),
                truncate(stderr.trim(), MAX_EVIDENCE)
            )));
        }

        let findings = parse_analysis(&output.stdout, target)?;
        Ok(ToolOutput::new(self.name.clone(), target, findings))
    }
}

/// radare2 prints one JSON array per command. Each line is classified by the
/// keys of its first element, so an extra command never corrupts parsing.
fn parse_analysis(stdout: &[u8], binary: &str) -> Result<Vec<Finding>, ToolError> {
    let mut findings = Vec::new();
    let mut seen_lines = 0usize;
    let mut malformed = 0usize;
    let mut imports = 0usize;
    let mut strings = 0usize;
    let mut functions = 0usize;

    for line in stdout.split(|byte| *byte == b'\n') {
        let raw = String::from_utf8_lossy(line);
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        seen_lines += 1;
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            malformed += 1;
            continue;
        };
        let Some(items) = value.as_array() else {
            continue;
        };
        let Some(first) = items.first() else {
            continue;
        };

        if first.get("name").is_some() && first.get("plt").is_some() {
            imports += items.len();
            for item in items {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let import = name.trim_start_matches("sym.imp.").to_ascii_lowercase();
                let Some((_, reason)) = RISKY_IMPORTS
                    .iter()
                    .find(|(risky, _)| import == *risky || import.ends_with(risky))
                else {
                    continue;
                };
                findings.push(Finding::new(
                    VulnClass::Rce,
                    format!("{binary}:import/{import}"),
                    truncate(
                        &format!("radare2: binary imports {import} ({reason}); crash verifier should replay the sample"),
                        MAX_EVIDENCE,
                    ),
                    0.55,
                ));
            }
        } else if first.get("string").is_some() {
            strings += items.len();
            for item in items {
                let Some(text) = item.get("string").and_then(Value::as_str) else {
                    continue;
                };
                if !(text.starts_with("http://") || text.starts_with("https://")) {
                    continue;
                }
                findings.push(Finding::new(
                    VulnClass::InfoDisclosure,
                    format!("{binary}:string"),
                    truncate(
                        &format!(
                            "radare2: embedded URL {text} (internal endpoint worth reviewing)"
                        ),
                        MAX_EVIDENCE,
                    ),
                    0.3,
                ));
            }
        } else if first.get("name").is_some() && first.get("size").is_some() {
            functions += items.len();
        }
    }

    if seen_lines > 0 && malformed == seen_lines {
        return Err(ToolError::Parse(
            "all radare2 output lines were malformed JSON".to_string(),
        ));
    }

    findings.push(Finding::new(
        VulnClass::Recon,
        format!("{binary}:static"),
        truncate(
            &format!(
                "radare2 static summary: {imports} imports, {strings} strings, {functions} functions"
            ),
            MAX_EVIDENCE,
        ),
        0.2,
    ));

    findings.truncate(MAX_FINDINGS);
    Ok(findings)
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

    const ANALYSIS: &[u8] = br#"[{"ordinal":1,"bind":"GLOBAL","type":"FUNC","name":"sym.imp.strcpy","plt":4096},{"name":"sym.imp.system","plt":4128},{"name":"sym.imp.free","plt":4160}]
[{"vaddr":8192,"string":"http://127.0.0.1:9000/admin","type":"ascii"},{"vaddr":8200,"string":"usage: %s","type":"ascii"}]
[{"name":"main","size":120},{"name":"copy_name","size":64}]
"#;

    #[test]
    fn flags_risky_imports_and_urls_but_not_safe_ones() {
        let findings = parse_analysis(ANALYSIS, "sample").expect("parse");

        let risky: Vec<&str> = findings
            .iter()
            .filter(|finding| finding.vuln_class == VulnClass::Rce)
            .map(|finding| finding.location.as_str())
            .collect();
        assert_eq!(risky, vec!["sample:import/strcpy", "sample:import/system"]);

        assert!(findings
            .iter()
            .any(|finding| finding.vuln_class == VulnClass::InfoDisclosure
                && finding.evidence.contains("/admin")));

        let summary = findings
            .iter()
            .find(|finding| finding.vuln_class == VulnClass::Recon)
            .expect("summary");
        assert!(summary
            .evidence
            .contains("3 imports, 2 strings, 2 functions"));
    }

    #[test]
    fn arguments_are_a_single_headless_analysis_pass() {
        let args = Radare2Tool::new().arguments("/tmp/sample");
        assert_eq!(args[0], "-q");
        assert!(args.iter().any(|arg| arg == "iij; izzj; aflj"));
        assert_eq!(args.last().map(String::as_str), Some("/tmp/sample"));
    }

    #[test]
    fn entirely_malformed_output_is_an_error() {
        assert!(matches!(
            parse_analysis(b"not json\nstill not json\n", "sample"),
            Err(ToolError::Parse(_))
        ));
    }
}
