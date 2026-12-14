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
fn mcp_stdio_refuses_mutating_candidates_without_elicitation() {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let accept_hits = Arc::clone(&hits);
    let accept_stop = Arc::clone(&stop);
    let accept = std::thread::spawn(move || {
        while !accept_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    accept_hits.fetch_add(1, Ordering::SeqCst);
                    drop(stream);
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let root = std::env::temp_dir().join(format!("feral-mcp-gate-{}", std::process::id()));
    let state = root.join("state");
    std::fs::create_dir_all(&state).expect("state dir");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        format!(
            "name = \"mcp-gate\"\n\n[scope]\ntargets = [\"http://127.0.0.1:{port}\"]\n\n[planner]\nbackend = \"mock\"\n\n[tools]\nenabled = [\"mock\"]\n\n[ledger]\npath = \"ledger.sqlite\"\n"
        ),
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
    let target = format!("http://127.0.0.1:{port}");
    let requests = [
        initialize_request(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "feral_verify_candidate",
                "arguments": {
                    "target": target,
                    "method": "DELETE",
                    "class": "idor",
                    "location": "/api/orders/1"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "feral_verify_candidate",
                "arguments": {
                    "target": target,
                    "method": "GET",
                    "class": "idor",
                    "location": "/api/orders/1"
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
    while responses.len() < 3 {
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
    stop.store(true, Ordering::SeqCst);
    let _ = accept.join();
    let hit_count = hits.load(Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&root);

    let delete = &responses.get(&2).expect("delete response")["result"];
    assert_eq!(delete["isError"], true);
    let delete_text = delete["content"][0]["text"].as_str().unwrap_or_default();
    assert!(
        delete_text.contains("mutation_not_approved")
            || delete_text.contains("operator_declined_mutation"),
        "DELETE must be refused by the approval gate: {delete_text}"
    );

    let get = &responses.get(&3).expect("get response")["result"];
    let get_text = get["content"][0]["text"].as_str().unwrap_or_default();
    assert!(
        !get_text.contains("mutation_not_approved")
            && !get_text.contains("operator_declined_mutation"),
        "GET must pass the approval gate: {get_text}"
    );
    assert_eq!(hit_count, 0, "no HTTP packet may reach the target");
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
