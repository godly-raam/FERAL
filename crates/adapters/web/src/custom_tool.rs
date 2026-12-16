use std::path::PathBuf;
use std::str::FromStr;

use async_trait::async_trait;
use regex::Regex;
use serde_json::Value;
use url::Url;

use harness_core::clearance::DeviceExecutor;
use harness_core::config::CustomToolConfig;
use harness_core::ledger::{Endpoint, Ledger};
use harness_core::scope::{self, Scope};
use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};
use harness_core::HarnessError;

enum Parser {
    JsonlUrl,
    LineUrl,
    Regex(Regex),
}

pub struct CustomTool {
    name: String,
    binary: String,
    args: Vec<String>,
    parser: Parser,
    default_class: VulnClass,
    executor: DeviceExecutor,
    ledger_path: PathBuf,
    scope: Scope,
}

impl CustomTool {
    pub fn new(
        spec: &CustomToolConfig,
        executor: DeviceExecutor,
        ledger_path: PathBuf,
        scope: Scope,
    ) -> Result<Self, HarnessError> {
        let parser = if spec.parser == "jsonl_url" {
            Parser::JsonlUrl
        } else if spec.parser == "line_url" {
            Parser::LineUrl
        } else if let Some(pattern) = spec.parser.strip_prefix("regex:") {
            Parser::Regex(Regex::new(pattern).map_err(|err| {
                HarnessError::Config(format!("custom tool '{}' parser regex: {err}", spec.name))
            })?)
        } else {
            return Err(HarnessError::Config(format!(
                "custom tool '{}' has unknown parser '{}'",
                spec.name, spec.parser
            )));
        };
        let default_class = VulnClass::from_str(&spec.default_class).map_err(|_| {
            HarnessError::Config(format!(
                "custom tool '{}' has unknown default_class '{}'",
                spec.name, spec.default_class
            ))
        })?;
        Ok(Self {
            name: spec.name.clone(),
            binary: spec.binary.clone(),
            args: spec.args.clone(),
            parser,
            default_class,
            executor,
            ledger_path,
            scope,
        })
    }

    fn parse(&self, stdout: &str) -> Result<Vec<(String, String)>, ToolError> {
        let mut parsed = Vec::new();
        match &self.parser {
            Parser::JsonlUrl => {
                for line in stdout
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                {
                    let value: Value = serde_json::from_str(line)
                        .map_err(|err| ToolError::Parse(format!("jsonl_url: {err}")))?;
                    let url = ["url", "endpoint", "target", "path", "location"]
                        .iter()
                        .find_map(|key| value.get(*key).and_then(Value::as_str))
                        .or_else(|| value.get("input").and_then(Value::as_str))
                        .or_else(|| value.get("host").and_then(Value::as_str));
                    if let Some(url) = url.filter(|url| !url.trim().is_empty()) {
                        let method = value
                            .get("method")
                            .and_then(Value::as_str)
                            .unwrap_or("GET")
                            .to_ascii_uppercase();
                        parsed.push((method, url.trim().to_string()));
                    }
                }
            }
            Parser::LineUrl => {
                for line in stdout
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                {
                    parsed.push(("GET".to_string(), line.to_string()));
                }
            }
            Parser::Regex(pattern) => {
                for captures in pattern.captures_iter(stdout) {
                    if let Some(value) = captures.get(1).or_else(|| captures.get(0)) {
                        let url = value.as_str().trim();
                        if !url.is_empty() {
                            parsed.push(("GET".to_string(), url.to_string()));
                        }
                    }
                }
            }
        }
        Ok(parsed)
    }

    fn normalize_location(&self, base: &str, raw: &str) -> Result<String, ToolError> {
        if raw.starts_with("http://") || raw.starts_with("https://") {
            scope::guard_in(raw, &self.scope)?;
            let url = Url::parse(raw)
                .map_err(|err| ToolError::Parse(format!("invalid url '{raw}': {err}")))?;
            let base_url = Url::parse(base)
                .map_err(|err| ToolError::Parse(format!("invalid target '{base}': {err}")))?;
            if url.origin() == base_url.origin() {
                let mut location = url.path().to_string();
                if let Some(query) = url.query() {
                    location.push('?');
                    location.push_str(query);
                }
                return Ok(location);
            }
            return Ok(raw.to_string());
        }
        if raw.starts_with('/') {
            Ok(raw.to_string())
        } else {
            Ok(format!("/{raw}"))
        }
    }
}

fn route_and_parameter(location: &str) -> (String, Option<String>) {
    match location.split_once('?') {
        Some((route, query)) => (
            route.to_string(),
            (!query.is_empty()).then(|| query.to_string()),
        ),
        None => (location.to_string(), None),
    }
}

#[async_trait]
impl SecurityTool for CustomTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        let mut categories = vec![self.default_class];
        if !categories.contains(&VulnClass::Recon) {
            categories.push(VulnClass::Recon);
        }
        ToolCapabilities {
            categories,
            mode: ToolMode::Active,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        scope::guard_in(&task.target, &self.scope)?;
        let args: Vec<String> = self
            .args
            .iter()
            .map(|arg| arg.replace("{{target}}", &task.target))
            .collect();
        let ledger = Ledger::open(&self.ledger_path)
            .await
            .map_err(|err| ToolError::Execution(format!("ledger open failed: {err}")))?;
        let output = self
            .executor
            .execute(&self.binary, &args, &ledger)
            .await
            .map_err(|err| ToolError::Execution(err.to_string()))?;
        let status = if output.exit_status == Some(0) {
            "success"
        } else {
            "error"
        };
        let _ =
            harness_core::subagent::record_device_action(&ledger, &self.name, &task.target, status)
                .await;
        let parsed = self.parse(&output.stdout)?;
        let mut findings = Vec::new();
        for (method, raw) in parsed {
            let location = self.normalize_location(&task.target, &raw)?;
            let (route, parameter) = route_and_parameter(&location);
            ledger
                .record_endpoint(&Endpoint {
                    target: task.target.clone(),
                    method: method.clone(),
                    route: harness_core::orchestrator::route_template(&route),
                    parameter,
                    technology: None,
                    source: format!("custom:{}", self.name),
                })
                .await
                .map_err(|err| ToolError::Execution(format!("ledger endpoint failed: {err}")))?;
            findings.push(Finding::new(
                self.default_class,
                location.clone(),
                format!(
                    "{} {} parsed by custom tool {}",
                    method, location, self.name
                ),
                0.6,
            ));
        }
        Ok(ToolOutput::new(self.name.clone(), task.target, findings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_core::clearance::{ClearanceLevel, SystemClearanceConfig};
    use harness_core::config::CustomToolConfig;

    fn spec(level: ClearanceLevel) -> (CustomToolConfig, DeviceExecutor, Scope, PathBuf) {
        let root = std::env::temp_dir().join(format!("feral-custom-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("temp");
        let scope = Scope::new(vec!["http://127.0.0.1:3000".to_string()]);
        let clearance = SystemClearanceConfig {
            level,
            allowed_binaries: vec!["sh".to_string()],
            working_dir: None,
            max_runtime_secs: 10,
        };
        let executor = DeviceExecutor::new(clearance, scope.clone());
        let config = CustomToolConfig {
            name: "echo-probe".to_string(),
            binary: "sh".to_string(),
            args: vec![
                "-c".to_string(),
                "printf 'http://127.0.0.1:3000/api/users\\n'".to_string(),
            ],
            parser: "line_url".to_string(),
            default_class: "auth_bypass".to_string(),
        };
        (config, executor, scope, root.join("ledger.sqlite"))
    }

    #[tokio::test]
    async fn none_level_refuses_custom_tool_fail_closed() {
        let (config, executor, scope, ledger_path) = spec(ClearanceLevel::None);
        let tool = CustomTool::new(&config, executor, ledger_path.clone(), scope).expect("tool");
        let error = tool
            .invoke(ToolTask::new(
                "http://127.0.0.1:3000",
                VulnClass::AuthBypass,
                "probe",
            ))
            .await
            .expect_err("none must refuse");
        assert!(error.to_string().contains("level is none"));
        let ledger = Ledger::open(&ledger_path).await.expect("ledger");
        assert_eq!(ledger.device_action_count().await.expect("count"), 0);
    }

    #[tokio::test]
    async fn allowlist_parses_output_into_endpoints_and_device_actions() {
        let (config, executor, scope, ledger_path) = spec(ClearanceLevel::Allowlist);
        let tool = CustomTool::new(&config, executor, ledger_path.clone(), scope).expect("tool");
        let output = tool
            .invoke(ToolTask::new(
                "http://127.0.0.1:3000",
                VulnClass::AuthBypass,
                "probe",
            ))
            .await
            .expect("allowlisted probe");
        assert_eq!(output.findings.len(), 1);
        assert_eq!(output.findings[0].location, "/api/users");
        assert_eq!(output.findings[0].vuln_class, VulnClass::AuthBypass);
        let ledger = Ledger::open(&ledger_path).await.expect("ledger");
        assert_eq!(ledger.device_action_count().await.expect("count"), 1);
        let endpoints = ledger.endpoints().await.expect("endpoints");
        assert!(endpoints.iter().any(
            |endpoint| endpoint.route == "/api/users" && endpoint.source == "custom:echo-probe"
        ));
    }

    #[tokio::test]
    async fn allowlist_rejects_out_of_scope_target() {
        let (config, executor, scope, ledger_path) = spec(ClearanceLevel::Allowlist);
        let tool = CustomTool::new(&config, executor, ledger_path.clone(), scope).expect("tool");
        let error = tool
            .invoke(ToolTask::new(
                "http://example.com",
                VulnClass::AuthBypass,
                "probe",
            ))
            .await
            .expect_err("out of scope target must fail");
        assert!(error.to_string().contains("scope guard"));
    }
}
