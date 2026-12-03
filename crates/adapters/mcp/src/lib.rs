//! MCP (Model Context Protocol) client adapter.
//!
//! A security engineer can point the harness at any MCP server — Burp, Caido,
//! Semgrep, Playwright, or a custom script — purely through configuration.
//! The adapter speaks newline-delimited JSON-RPC 2.0 over the server's stdio,
//! lists its tools, and turns a tool result into structured findings.
//!
//! No external tool is special-cased in Rust.

#![forbid(unsafe_code)]

use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

const PROTOCOL_VERSION: &str = "2025-06-18";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// Static description of one configured MCP server.
#[derive(Debug, Clone)]
pub struct McpServer {
    /// Adapter name exposed to `tools.enabled` in the engagement.
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    /// Remote tool to call. Empty means "the first tool the server advertises".
    pub tool: Option<String>,
}

impl McpServer {
    pub fn new(name: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            command: command.into(),
            args: Vec::new(),
            tool: None,
        }
    }

    pub fn with_args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    pub fn with_tool(mut self, tool: impl Into<String>) -> Self {
        self.tool = Some(tool.into());
        self
    }
}

pub struct McpTool {
    server: McpServer,
    mode: ToolMode,
    timeout: Duration,
}

impl McpTool {
    pub fn new(server: McpServer) -> Self {
        Self {
            server,
            mode: ToolMode::Active,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn with_mode(mut self, mode: ToolMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn session(&self, task: &ToolTask) -> Result<Vec<Finding>, ToolError> {
        let mut child = Command::new(&self.server.command)
            .args(&self.server.args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| {
                ToolError::Unavailable(format!(
                    "cannot start MCP server '{}': {err}",
                    self.server.command
                ))
            })?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| ToolError::Execution("MCP server has no stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ToolError::Execution("MCP server has no stdout".to_string()))?;
        let mut lines = BufReader::new(stdout).lines();

        // initialize
        send(
            &mut stdin,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": { "name": "feral", "version": env!("CARGO_PKG_VERSION") }
                }
            }),
        )
        .await?;
        let init = await_response(&mut lines, 1, self.timeout).await?;
        if init.get("error").is_some() {
            return Err(ToolError::Execution(format!(
                "MCP initialize failed: {}",
                init["error"]
            )));
        }

        send(
            &mut stdin,
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await?;

        let tool_name = match &self.server.tool {
            Some(tool) => tool.clone(),
            None => first_tool(&mut stdin, &mut lines, self.timeout).await?,
        };

        let arguments = task.params.get("arguments").cloned().unwrap_or_else(|| {
            json!({
                "target": task.target,
                "technique": task.technique,
                "vuln_class": task.vuln_class.as_str(),
            })
        });

        send(
            &mut stdin,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": arguments }
            }),
        )
        .await?;
        let response = await_response(&mut lines, 2, self.timeout).await?;
        let _ = child.kill().await;

        if let Some(error) = response.get("error") {
            return Err(ToolError::Execution(format!("MCP tool error: {error}")));
        }
        let result = response
            .get("result")
            .cloned()
            .ok_or_else(|| ToolError::Parse("MCP response has no result".to_string()))?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err(ToolError::Execution(format!(
                "MCP tool reported an error: {}",
                summarize(&result)
            )));
        }

        Ok(findings_from(&result, task.vuln_class, &task.target))
    }
}

async fn send(stdin: &mut tokio::process::ChildStdin, message: Value) -> Result<(), ToolError> {
    let mut line = message.to_string();
    line.push('\n');
    stdin
        .write_all(line.as_bytes())
        .await
        .map_err(|err| ToolError::Execution(format!("cannot write to MCP server: {err}")))?;
    stdin
        .flush()
        .await
        .map_err(|err| ToolError::Execution(format!("cannot flush MCP server: {err}")))
}

async fn await_response(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    id: i64,
    timeout: Duration,
) -> Result<Value, ToolError> {
    loop {
        let line = tokio::time::timeout(timeout, lines.next_line())
            .await
            .map_err(|_| ToolError::Timeout(timeout))?
            .map_err(|err| ToolError::Execution(format!("cannot read from MCP server: {err}")))?
            .ok_or_else(|| {
                ToolError::Execution("MCP server closed its stdout before answering".to_string())
            })?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            tracing::debug!(%line, "ignoring non-JSON MCP output");
            continue;
        };
        if message.get("id").and_then(Value::as_i64) == Some(id) {
            return Ok(message);
        }
        // Server-initiated notifications are allowed and ignored.
    }
}

async fn first_tool(
    stdin: &mut tokio::process::ChildStdin,
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    timeout: Duration,
) -> Result<String, ToolError> {
    send(
        stdin,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    )
    .await?;
    let response = await_response(lines, 3, timeout).await?;
    response
        .pointer("/result/tools/0/name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ToolError::Parse("MCP server advertises no tools".to_string()))
}

/// Turn MCP content blocks into structured findings. JSON text blocks are
/// preferred (a scanner's own schema); plain text becomes one finding.
fn findings_from(result: &Value, class: VulnClass, target: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(contents) = result.get("content").and_then(Value::as_array) else {
        return findings;
    };

    for content in contents {
        let text = content
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if text.trim().is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            if let Some(items) = parsed.get("findings").and_then(Value::as_array) {
                for item in items {
                    let location = item
                        .get("location")
                        .and_then(Value::as_str)
                        .unwrap_or(target);
                    let evidence = item.get("evidence").and_then(Value::as_str).unwrap_or(text);
                    findings.push(Finding::new(
                        item.get("vuln_class")
                            .and_then(Value::as_str)
                            .and_then(|raw| raw.parse().ok())
                            .unwrap_or(class),
                        location,
                        evidence,
                        item.get("confidence")
                            .and_then(Value::as_f64)
                            .unwrap_or(0.4) as f32,
                    ));
                }
                continue;
            }
        }
        findings.push(Finding::new(class, target, text, 0.4));
    }
    findings
}

fn summarize(result: &Value) -> String {
    result.to_string().chars().take(300).collect::<String>()
}

#[async_trait]
impl SecurityTool for McpTool {
    fn name(&self) -> &str {
        &self.server.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: VulnClass::ALL.to_vec(),
            mode: self.mode,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        let findings = self.session(&task).await?;
        Ok(ToolOutput::new(
            self.server.name.clone(),
            task.target,
            findings,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_structured_and_plain_content_blocks() {
        let result = json!({
            "content": [
                { "type": "text", "text": "{\"findings\":[{\"location\":\"/x\",\"evidence\":\"leak\",\"confidence\":0.9}]}" },
                { "type": "text", "text": "plain observation" }
            ]
        });
        let findings = findings_from(&result, VulnClass::Idor, "http://127.0.0.1");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].location, "/x");
        assert_eq!(findings[0].confidence, 0.9);
        assert_eq!(findings[1].location, "http://127.0.0.1");
    }

    #[tokio::test]
    async fn speaks_json_rpc_to_a_server_process() {
        // A tiny Python MCP server: answers initialize and tools/call.
        let script = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"x","capabilities":{},"serverInfo":{"name":"t","version":"1"}}}), flush=True)
    elif method == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":[{"name":"scan"}]}}), flush=True)
    elif method == "tools/call":
        payload = json.dumps({"findings":[{"location":"/probe","evidence":"from mcp"}]})
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"content":[{"type":"text","text":payload}]}}), flush=True)
"#;
        let tool = McpTool::new(
            McpServer::new("mcp-test", "python3")
                .with_args(vec!["-c".to_string(), script.to_string()]),
        );
        let output = tool
            .invoke(ToolTask::new(
                "http://127.0.0.1:3000",
                VulnClass::Idor,
                "call the remote scanner",
            ))
            .await
            .expect("mcp call");
        assert_eq!(output.findings.len(), 1);
        assert_eq!(output.findings[0].location, "/probe");
    }
}
