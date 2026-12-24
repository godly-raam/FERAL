use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::attestation::sha256_hex;
use crate::ledger::{redact_secrets, Ledger};
use crate::scope::{self, Scope};
use crate::FeralError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClearanceLevel {
    #[default]
    None,
    Allowlist,
    Interactive,
    FullDevice,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SystemClearanceConfig {
    pub level: ClearanceLevel,
    pub allowed_binaries: Vec<String>,
    pub working_dir: Option<PathBuf>,
    pub max_runtime_secs: u64,
}

impl Default for SystemClearanceConfig {
    fn default() -> Self {
        Self {
            level: ClearanceLevel::None,
            allowed_binaries: Vec::new(),
            working_dir: None,
            max_runtime_secs: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOutput {
    pub exit_status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub output_sha256: String,
}

#[derive(Debug, Clone)]
pub struct DeviceExecutor {
    clearance: SystemClearanceConfig,
    scope: Scope,
}

impl DeviceExecutor {
    pub fn new(clearance: SystemClearanceConfig, scope: Scope) -> Self {
        Self { clearance, scope }
    }

    pub fn clearance(&self) -> &SystemClearanceConfig {
        &self.clearance
    }

    pub fn validate_args(&self, args: &[String]) -> Result<(), FeralError> {
        for target in extract_targets(args) {
            scope::guard_in(&target, &self.scope).map_err(|err| {
                FeralError::Config(format!(
                    "system clearance scope guard refused '{target}': {err}"
                ))
            })?;
        }
        Ok(())
    }

    pub async fn execute(
        &self,
        binary: &str,
        args: &[String],
        ledger: &Ledger,
    ) -> Result<DeviceOutput, FeralError> {
        let now = OffsetDateTime::now_utc();
        if let Some(violation) = self.scope.time_violation(now) {
            return Err(FeralError::Config(format!(
                "system clearance authorization policy: {violation}"
            )));
        }
        match self.clearance.level {
            ClearanceLevel::None => {
                return Err(FeralError::Config(
                    "system.clearance level is none: host execution refused".to_string(),
                ))
            }
            ClearanceLevel::Allowlist => {
                let allowed = self
                    .clearance
                    .allowed_binaries
                    .iter()
                    .any(|candidate| candidate == binary);
                if !allowed {
                    return Err(FeralError::Config(format!(
                        "binary '{binary}' is not in system_clearance.allowed_binaries"
                    )));
                }
            }
            ClearanceLevel::Interactive | ClearanceLevel::FullDevice => {}
        }
        self.validate_args(args)?;
        let sanitized = sanitize_args(args);
        if self.clearance.level == ClearanceLevel::Interactive {
            eprint!(
                "allow device command '{} {}'? [y/N] ",
                binary,
                sanitized.join(" ")
            );
            std::io::stderr().flush().ok();
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|err| FeralError::Config(format!("clearance prompt failed: {err}")))?;
            let answer = line.trim().to_ascii_lowercase();
            if answer != "y" && answer != "yes" {
                return Err(FeralError::Config(
                    "interactive clearance refused by operator".to_string(),
                ));
            }
        }
        let working_dir = self.clearance.working_dir.clone().unwrap_or_else(|| {
            std::env::temp_dir().join(format!("feral-device-{}", Uuid::new_v4()))
        });
        std::fs::create_dir_all(&working_dir)?;
        let mut command = tokio::process::Command::new(binary);
        command
            .args(args)
            .current_dir(&working_dir)
            .kill_on_drop(true);
        let output = match tokio::time::timeout(
            Duration::from_secs(self.clearance.max_runtime_secs.max(1)),
            command.output(),
        )
        .await
        {
            Ok(Ok(output)) => output,
            Ok(Err(err)) => {
                return Err(FeralError::Config(format!(
                    "device command '{binary}' failed to start: {err}"
                )))
            }
            Err(_) => {
                ledger
                    .record_device_action(binary, &sanitized, None, "")
                    .await?;
                return Err(FeralError::Config(format!(
                    "device command '{binary}' timed out after {}s",
                    self.clearance.max_runtime_secs
                )));
            }
        };
        let exit_status = output.status.code();
        let output_sha256 = sha256_hex(&output.stdout);
        ledger
            .record_device_action(binary, &sanitized, exit_status, &output_sha256)
            .await?;
        Ok(DeviceOutput {
            exit_status,
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            output_sha256,
        })
    }
}

fn is_host_candidate(token: &str) -> bool {
    let host = token.split(':').next().unwrap_or(token);
    if host.is_empty() || host.starts_with('-') {
        return false;
    }
    if host == "localhost" {
        return true;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let Some((name, tld)) = host.rsplit_once('.') else {
        return false;
    };
    const FILE_EXTENSIONS: &[&str] = &[
        "py", "sh", "js", "ts", "txt", "json", "toml", "yaml", "yml", "md", "html", "rs", "so",
        "rlib", "d", "exe", "bin", "log", "out", "csv",
    ];
    !name.is_empty()
        && tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && !FILE_EXTENSIONS.contains(&tld.to_ascii_lowercase().as_str())
}

pub fn extract_targets(args: &[String]) -> Vec<String> {
    let mut targets = Vec::new();
    for arg in args {
        for raw in arg.split(|c: char| {
            c.is_whitespace() || matches!(c, '\'' | '"' | '(' | ')' | ',' | ';' | '<' | '>' | '`')
        }) {
            let token = raw.trim_matches(|c: char| matches!(c, '\'' | '"' | ',' | ';'));
            if token.is_empty() || token.starts_with('-') {
                continue;
            }
            let candidate = token
                .split_once('=')
                .map(|(_, value)| value)
                .unwrap_or(token);
            if candidate.starts_with("http://") || candidate.starts_with("https://") {
                if !targets.iter().any(|existing| existing == candidate) {
                    targets.push(candidate.to_string());
                }
                continue;
            }
            if let Some((prefix, _)) = candidate.split_once('/') {
                if !candidate.starts_with(['/', '.', '~']) {
                    let host = prefix
                        .rsplit_once('@')
                        .map(|(_, host)| host)
                        .unwrap_or(prefix);
                    if is_host_candidate(host) && !targets.iter().any(|existing| existing == host) {
                        targets.push(host.to_string());
                    }
                }
                continue;
            }
            if is_host_candidate(candidate) && !targets.iter().any(|existing| existing == candidate)
            {
                targets.push(candidate.to_string());
            }
        }
    }
    targets
}

fn is_sensitive_flag(arg: &str) -> bool {
    if !arg.starts_with('-') {
        return false;
    }
    let flag = arg.trim_start_matches('-').to_ascii_lowercase();
    [
        "token",
        "key",
        "secret",
        "password",
        "passwd",
        "authorization",
        "auth",
    ]
    .iter()
    .any(|name| flag.contains(name))
}

fn is_sensitive_name(name: &str) -> bool {
    let name = name.trim_start_matches('-').to_ascii_lowercase();
    [
        "token",
        "key",
        "secret",
        "password",
        "passwd",
        "authorization",
        "auth",
    ]
    .iter()
    .any(|sensitive| name.contains(sensitive))
}

fn redact_value(text: &str, key: &str) -> String {
    let mut out = text.to_string();
    let needle = format!("{key}=");
    let mut search_from = 0usize;
    while let Some(found) = out[search_from..].to_ascii_lowercase().find(&needle) {
        let value_start = search_from + found + needle.len();
        let value_end = out[value_start..]
            .find(['&', ' ', '"', '\'', ';'])
            .map(|offset| value_start + offset)
            .unwrap_or(out.len());
        out.replace_range(value_start..value_end, "<redacted>");
        search_from = value_start + "<redacted>".len();
    }
    out
}

pub fn sanitize_args(args: &[String]) -> Vec<String> {
    let mut sanitized = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            sanitized.push("<redacted>".to_string());
            redact_next = false;
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if lower.contains("authorization:") || lower.contains("bearer ") {
            sanitized.push("<redacted>".to_string());
            continue;
        }
        if is_sensitive_flag(arg) {
            sanitized.push(arg.clone());
            redact_next = true;
            continue;
        }
        if let Some((name, _)) = arg.split_once('=') {
            if is_sensitive_name(name) {
                sanitized.push(format!("{name}=<redacted>"));
                continue;
            }
        }
        let mut value = arg.clone();
        for key in [
            "token",
            "key",
            "secret",
            "password",
            "passwd",
            "authorization",
        ] {
            value = redact_value(&value, key);
            value = redact_value(&value, &key.to_ascii_uppercase());
        }
        sanitized.push(redact_secrets(&value));
    }
    sanitized
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EngagementConfig;

    fn scope() -> Scope {
        Scope::new(vec!["http://127.0.0.1:3000".to_string()])
    }

    fn allow_sh() -> SystemClearanceConfig {
        SystemClearanceConfig {
            level: ClearanceLevel::Allowlist,
            allowed_binaries: vec!["sh".to_string()],
            working_dir: None,
            max_runtime_secs: 10,
        }
    }

    fn sh(command: &str) -> Vec<String> {
        vec!["-c".to_string(), command.to_string()]
    }

    #[tokio::test]
    async fn none_level_refuses_device_execution() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let executor = DeviceExecutor::new(SystemClearanceConfig::default(), scope());
        let error = executor
            .execute("sh", &sh("printf ok"), &ledger)
            .await
            .expect_err("none level must refuse");
        assert!(error.to_string().contains("level is none"));
        assert_eq!(ledger.device_action_count().await.expect("count"), 0);
    }

    #[tokio::test]
    async fn allowlist_permits_in_scope_script_and_logs_action() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let executor = DeviceExecutor::new(allow_sh(), scope());
        let output = executor
            .execute(
                "sh",
                &sh("printf 'http://127.0.0.1:3000/api/users token=secret-value'"),
                &ledger,
            )
            .await
            .expect("allowlisted in-scope command");
        assert_eq!(output.exit_status, Some(0));
        assert!(output.stdout.contains("/api/users"));
        let actions = ledger.device_actions().await.expect("actions");
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].binary, "sh");
        assert!(actions[0].args.iter().any(|arg| arg.contains("<redacted>")));
        assert!(!actions[0]
            .args
            .iter()
            .any(|arg| arg.contains("secret-value")));
        assert_eq!(actions[0].output_sha256, output.output_sha256);
    }

    #[tokio::test]
    async fn allowlist_rejects_unlisted_binary_and_out_of_scope_host() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let executor = DeviceExecutor::new(allow_sh(), scope());
        let binary = executor
            .execute("curl", &["http://127.0.0.1:3000/".to_string()], &ledger)
            .await
            .expect_err("unlisted binary must fail");
        assert!(binary.to_string().contains("not in system_clearance"));
        let host = executor
            .execute("sh", &sh("printf http://example.com/private"), &ledger)
            .await
            .expect_err("out-of-scope host must fail");
        assert!(host.to_string().contains("scope guard refused"));
        assert_eq!(ledger.device_action_count().await.expect("count"), 0);
    }

    #[tokio::test]
    async fn device_actions_are_reflected_in_attestation() {
        let root = std::env::temp_dir().join(format!("feral-clearance-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("temp dir");
        let config_path = root.join("engagement.toml");
        std::fs::write(
            &config_path,
            "name = \"clearance\"\n\n[scope]\ntargets = [\"http://127.0.0.1:3000\"]\n\n[planner]\nbackend = \"mock\"\n\n[tools]\nenabled = [\"mock\"]\n\n[ledger]\npath = \"ledger.sqlite\"\n",
        )
        .expect("config");
        let config = EngagementConfig::load(&config_path).expect("load");
        let ledger = Ledger::open(root.join("ledger.sqlite"))
            .await
            .expect("ledger");
        let executor = DeviceExecutor::new(allow_sh(), scope());
        executor
            .execute("sh", &sh("printf ok"), &ledger)
            .await
            .expect("allowed");
        let receipt = crate::attestation::generate(&config, &ledger)
            .await
            .expect("attestation");
        assert_eq!(receipt.device_action_count, 1);
        assert!(receipt.verify());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expired_scope_refuses_before_command() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let base = scope().with_authorization(
            scope::Authorization::parse(Some("2020-01-01T00:00:00Z"), None, &[])
                .expect("authorization"),
        );
        let ledger = runtime.block_on(Ledger::in_memory()).expect("ledger");
        let executor = DeviceExecutor::new(allow_sh(), base);
        let error = runtime
            .block_on(executor.execute("sh", &sh("printf ok"), &ledger))
            .expect_err("expired scope must refuse");
        assert!(error.to_string().contains("authorization policy"));
    }

    #[tokio::test]
    async fn extract_targets_finds_embedded_urls_and_hosts() {
        let targets = extract_targets(&[
            "-u".to_string(),
            "http://127.0.0.1:3000/api".to_string(),
            "example.com".to_string(),
            "script.py".to_string(),
        ]);
        assert!(targets.contains(&"http://127.0.0.1:3000/api".to_string()));
        assert!(targets.contains(&"example.com".to_string()));
        assert!(!targets.contains(&"script.py".to_string()));
    }

    #[test]
    fn extract_targets_catches_schemeless_host_paths_without_relative_false_positives() {
        let targets = extract_targets(&[
            "src/main.rs".to_string(),
            "./script.sh".to_string(),
            "/etc/hosts".to_string(),
            "169.254.169.254/latest/meta-data".to_string(),
            "evil.com/admin".to_string(),
            "user@evil.com/admin".to_string(),
        ]);
        assert!(!targets.contains(&"src".to_string()));
        assert!(!targets.contains(&"src/main.rs".to_string()));
        assert!(!targets.contains(&"./script.sh".to_string()));
        assert!(!targets.contains(&"/etc/hosts".to_string()));
        assert!(targets.contains(&"169.254.169.254".to_string()));
        assert!(targets.contains(&"evil.com".to_string()));
        let executor = DeviceExecutor::new(allow_sh(), scope());
        assert!(executor
            .validate_args(&["169.254.169.254/latest/meta-data".to_string()])
            .is_err());
        assert!(executor
            .validate_args(&["evil.com/admin".to_string()])
            .is_err());
        assert!(executor
            .validate_args(&[
                "src/main.rs".to_string(),
                "./script.sh".to_string(),
                "/etc/hosts".to_string()
            ])
            .is_ok());
    }
}
