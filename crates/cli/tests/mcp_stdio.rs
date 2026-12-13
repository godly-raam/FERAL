use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{json, Value};

fn initialize_request() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "feral-test", "version": "1.0" }
        }
    })
}

#[test]
fn mcp_stdio_advertises_tools_and_guards_scope() {
    let root = std::env::temp_dir().join(format!("feral-mcp-{}", std::process::id()));
    let state = root.join("state");
    std::fs::create_dir_all(&state).expect("state dir");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        "name = \"mcp-test\"\n\n[scope]\ntargets = [\"http://127.0.0.1:3000\"]\n\n[planner]\nbackend = \"mock\"\n\n[tools]\nenabled = [\"mock\"]\n\n[ledger]\npath = \"ledger.sqlite\"\n",
    )
    .expect("config");

    let mut child = Command::new(env!("CARGO_BIN_EXE_harness"))
        .arg("mcp")
        .args(["--config", config.to_str().expect("config path")])
        .args(["--state", state.to_str().expect("state path")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn harness mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let requests = [
        initialize_request(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "feral_endpoint_coverage", "arguments": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "feral_verify_candidate",
                "arguments": {
                    "target": "https://not-in-scope.example/orders/1",
                    "method": "GET",
                    "class": "idor"
                }
            }
        }),
    ];
    for request in requests {
        writeln!(stdin, "{request}").expect("write request");
    }
    stdin.flush().expect("flush");

    let stdout = child.stdout.take().expect("stdout");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    let mut responses = std::collections::BTreeMap::new();
    while responses.len() < 4 {
        let Ok(line) = receiver.recv_timeout(Duration::from_secs(30)) else {
            break;
        };
        let Ok(value) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(id) = value.get("id").and_then(Value::as_u64) {
            responses.insert(id, value);
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);

    let init = responses.get(&1).expect("initialize response");
    assert_eq!(init["result"]["serverInfo"]["name"], "feral");

    let tools = responses.get(&2).expect("tools/list response")["result"]["tools"]
        .as_array()
        .expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "feral_verify_candidate",
        "feral_retest_proof",
        "feral_endpoint_coverage",
        "feral_ingest_sarif",
    ] {
        assert!(
            names.contains(&expected),
            "missing tool {expected}: {names:?}"
        );
    }
    for tool in tools {
        assert!(
            tool["inputSchema"].is_object(),
            "tool {} has no JSON schema",
            tool["name"]
        );
    }

    let coverage = &responses.get(&3).expect("coverage response")["result"];
    assert_eq!(coverage["isError"], false);
    assert_eq!(coverage["structuredContent"]["discovered_endpoints"], 0);
    assert_eq!(coverage["structuredContent"]["coverage_pct"], 0.0);

    let denied = &responses.get(&4).expect("out-of-scope response")["result"];
    assert_eq!(denied["isError"], true);
    let message = denied["content"][0]["text"].as_str().expect("error text");
    assert!(
        message.contains("out_of_scope") || message.contains("does not name"),
        "unexpected rejection: {message}"
    );
}
