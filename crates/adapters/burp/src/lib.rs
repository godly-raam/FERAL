//! Burp adapter for the Community-edition workflow: Burp has no active scanner
//! without Professional, so this adapter reads proxy history from a loopback
//! REST bridge (reburp, `127.0.0.1:9090`) and reports what Burp observed for the
//! target host. It never drives Burp's UI and never scans.
//!
//! The bridge is unauthenticated but bound to loopback; the base URL is
//! overridable with `HARNESS_BURP_URL` and must stay a loopback address.

#![forbid(unsafe_code)]

use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;

use harness_core::scope;
use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

pub const DEFAULT_BURP_REST_URL: &str = "http://127.0.0.1:9090";
pub const BURP_URL_ENV: &str = "HARNESS_BURP_URL";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_LIMIT: usize = 200;

pub struct BurpTool {
    name: String,
    base_url: String,
    limit: usize,
    client: reqwest::Client,
}

impl Default for BurpTool {
    fn default() -> Self {
        Self::new()
    }
}

impl BurpTool {
    pub fn new() -> Self {
        Self {
            name: "burp".to_string(),
            base_url: std::env::var(BURP_URL_ENV)
                .unwrap_or_else(|_| DEFAULT_BURP_REST_URL.to_string()),
            limit: DEFAULT_LIMIT,
            client: reqwest::Client::new(),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit.max(1);
        self
    }

    async fn proxy_history(&self, host: &str) -> Result<Value, ToolError> {
        let url = format!("{}/api/proxy/history", self.base_url.trim_end_matches('/'));
        let limit = self.limit.to_string();

        let response = self
            .client
            .get(url)
            .timeout(REQUEST_TIMEOUT)
            .query(&[("host", host), ("limit", limit.as_str()), ("include_body", "false")])
            .send()
            .await
            .map_err(|err| {
                ToolError::Unavailable(format!(
                    "Burp REST bridge unreachable at {}: {err} (start Burp and load the reburp extension)",
                    self.base_url
                ))
            })?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let snippet: String = body.chars().take(300).collect();
            return Err(ToolError::Execution(format!(
                "Burp REST bridge returned HTTP {}: {snippet}",
                status.as_u16()
            )));
        }

        response
            .json()
            .await
            .map_err(|err| ToolError::Parse(format!("Burp proxy history was not JSON: {err}")))
    }
}

#[async_trait]
impl SecurityTool for BurpTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            // Reading Burp's own history is observation, never attack traffic.
            categories: vec![VulnClass::Recon],
            mode: ToolMode::Passive,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        let address = scope::inspect(&task.target)?;
        let payload = self.proxy_history(&address.host).await?;
        let findings = parse_history(&payload, &address.host, self.limit)?;
        Ok(ToolOutput::new(self.name.clone(), task.target, findings))
    }
}

/// Convert reburp `ProxyEntryDto` entries into recon findings for one host.
/// Entries from other hosts are dropped even if the bridge ignored the filter.
fn parse_history(payload: &Value, host: &str, limit: usize) -> Result<Vec<Finding>, ToolError> {
    let entries = payload
        .as_array()
        .ok_or_else(|| ToolError::Parse("Burp proxy history was not a JSON array".to_string()))?;

    let mut findings = Vec::new();
    for entry in entries.iter().take(limit) {
        let raw_url = entry.get("url").and_then(Value::as_str).unwrap_or_default();
        let same_host = url::Url::parse(raw_url)
            .ok()
            .and_then(|url| {
                url.host_str()
                    .map(|entry_host| entry_host.eq_ignore_ascii_case(host))
            })
            .unwrap_or(false);
        if !same_host {
            continue;
        }

        let method = entry.get("method").and_then(Value::as_str).unwrap_or("GET");
        let status = entry
            .get("status")
            .and_then(Value::as_i64)
            .map(|code| code.to_string())
            .unwrap_or_else(|| "-".to_string());
        let mime = entry
            .get("mime_type")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let response_length = entry
            .get("response_length")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let has_response = entry
            .get("has_response")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let evidence = if has_response {
            format!(
                "Burp proxy history: {method} -> {status} {mime} ({response_length} B captured)"
            )
        } else {
            format!("Burp proxy history: {method} (no response captured)")
        };

        findings.push(Finding::new(VulnClass::Recon, raw_url, evidence, 0.1));
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_only_entries_for_the_target_host() {
        let payload = json!([
            {
                "url": "http://127.0.0.1:3000/api/orders/1",
                "method": "GET",
                "status": 200,
                "mime_type": "JSON",
                "response_length": 512,
                "has_response": true
            },
            {
                "url": "https://example.com/elsewhere",
                "method": "GET",
                "status": 200,
                "mime_type": "HTML",
                "response_length": 100,
                "has_response": true
            }
        ]);

        let findings = parse_history(&payload, "127.0.0.1", 200).expect("parse");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location, "http://127.0.0.1:3000/api/orders/1");
        assert_eq!(findings[0].vuln_class, VulnClass::Recon);
        assert!(findings[0].evidence.contains("GET -> 200 JSON"));
        assert!(findings[0].evidence.contains("512 B"));
    }

    #[test]
    fn non_array_payload_is_a_parse_error() {
        let err = parse_history(&json!({"error": "boom"}), "127.0.0.1", 200).expect_err("error");
        assert!(matches!(err, ToolError::Parse(_)));
    }
}
