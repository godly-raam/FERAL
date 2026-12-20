use harness_core::ledger::{AttemptResult, Endpoint, Ledger, LedgerEntry, ProofRecord};
use harness_core::task_graph::{TaskNode, TaskStatus};
use harness_core::tool::VulnClass;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn fetch(url: impl AsRef<str>) -> Result<reqwest::Response, reqwest::Error> {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
        .get(url.as_ref())
        .send()
        .await
}

#[tokio::test]
async fn serves_the_dashboard_and_summary() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let entry = LedgerEntry::new(
        "http://127.0.0.1:3000/rest/basket/7",
        VulnClass::Idor,
        "cross-account basket read",
        "agent-1",
        AttemptResult::Confirmed,
        120,
    );
    ledger.record(&entry).await.expect("record");
    ledger
        .record_proof(&ProofRecord::new(
            entry.id,
            AttemptResult::Confirmed,
            Some("data_leak".to_string()),
            "cross-account read",
            vec!["GET /rest/basket/7".to_string()],
        ))
        .await
        .expect("proof");

    let noisy = LedgerEntry::new(
        "http://127.0.0.1:3000/api/Products/1",
        VulnClass::Idor,
        "public catalog",
        "agent-1",
        AttemptResult::Rejected,
        0,
    );
    ledger.record(&noisy).await.expect("record noisy");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let app = harness_api::router(ledger);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let base = format!("http://{address}");
    let summary: serde_json::Value = fetch(format!("{base}/api/summary"))
        .await
        .expect("summary")
        .json()
        .await
        .expect("json");
    assert_eq!(summary["confirmed"], 1);
    assert_eq!(summary["likely"], 0);
    assert_eq!(summary["rejected"], 1);
    assert_eq!(summary["inconclusive"], 0);
    assert_eq!(summary["tokens"], 120);
    assert_eq!(summary["total_tokens"], 120);
    assert_eq!(summary["tokens_per_confirmed_finding"], 120);
    assert_eq!(summary["proofs"], 1);
    assert_eq!(summary["verified"], 2);
    assert_eq!(summary["candidate_rejection_rate"], 50.0);
    assert_eq!(summary["pending"], 0);

    let proofs: serde_json::Value = fetch(format!("{base}/api/proofs"))
        .await
        .expect("proofs")
        .json()
        .await
        .expect("json");
    assert_eq!(proofs[0]["kind"], "data_leak");

    let page = fetch(format!("{base}/"))
        .await
        .expect("page")
        .text()
        .await
        .expect("html");
    assert!(page.contains("EventSource"));
    assert!(page.contains("/api/graph"));
    assert!(page.contains("/api/events"));
    assert!(page.contains("Endpoint coverage"));
    assert!(!page.contains("http://"));
    assert!(!page.contains("https://"));
    assert!(!page.contains("cdn."));

    let graph: serde_json::Value = fetch(format!("{base}/api/graph"))
        .await
        .expect("graph")
        .json()
        .await
        .expect("graph json");
    let nodes = graph["nodes"].as_array().expect("nodes");
    let edges = graph["edges"].as_array().expect("edges");
    assert!(!nodes.is_empty());
    assert!(!edges.is_empty());
    let labels: Vec<&str> = nodes
        .iter()
        .filter_map(|node| node["label"].as_str())
        .collect();
    for label in [
        "Manifest & Scope Guard",
        "Ingestion & Drift",
        "MatrixSweep",
        "Subagent Chain",
        "Confirmed Proof",
        "Retest & Attestation",
    ] {
        assert!(labels.contains(&label), "missing node label {label}");
    }
    let confirmed = nodes
        .iter()
        .find(|node| node["id"] == "confirmed")
        .expect("confirmed node");
    assert_eq!(confirmed["metrics"]["count"], 1);
    assert_eq!(graph["metrics"]["confirmed"], 1);
    assert_eq!(graph["metrics"]["total_tokens"], 120);
    let body = graph.to_string();
    assert!(body.contains("/rest/basket/{id}"));
    assert!(body.contains("data_leak"));

    assert_eq!(summary["coverage"]["discovered_endpoints"], 2);
    assert_eq!(summary["coverage"]["tested_endpoints"], 2);
    assert_eq!(summary["coverage"]["confirmed_endpoints"], 1);
    assert_eq!(summary["coverage"]["untested_endpoints"], 0);
    assert_eq!(summary["coverage"]["coverage_pct"], 100.0);

    let coverage: serde_json::Value = fetch(format!("{base}/api/coverage"))
        .await
        .expect("coverage")
        .json()
        .await
        .expect("json");
    assert_eq!(coverage["discovered_endpoints"], 2);
    assert_eq!(coverage["endpoints"][0]["route"], "/api/Products/{id}");
    assert_eq!(coverage["endpoints"][0]["status"], "tested");
    assert_eq!(coverage["endpoints"][1]["route"], "/rest/basket/{id}");
    assert_eq!(coverage["endpoints"][1]["status"], "confirmed");
    assert_eq!(coverage["endpoints"][1]["confirmed_count"], 1);

    server.abort();
}

async fn serve(ledger: Ledger) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let app = harness_api::router(ledger);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (format!("http://{address}"), server)
}

#[tokio::test]
async fn empty_ledger_renders_zero_coverage_without_panicking() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let (base, server) = serve(ledger).await;

    let coverage: serde_json::Value = fetch(format!("{base}/api/coverage"))
        .await
        .expect("coverage")
        .json()
        .await
        .expect("json");
    assert_eq!(coverage["discovered_endpoints"], 0);
    assert_eq!(coverage["tested_endpoints"], 0);
    assert_eq!(coverage["confirmed_endpoints"], 0);
    assert_eq!(coverage["untested_endpoints"], 0);
    assert_eq!(coverage["coverage_pct"], 0.0);
    assert_eq!(coverage["endpoints"], serde_json::json!([]));

    let summary: serde_json::Value = fetch(format!("{base}/api/summary"))
        .await
        .expect("summary")
        .json()
        .await
        .expect("json");
    assert_eq!(summary["coverage"]["discovered_endpoints"], 0);
    assert_eq!(summary["confirmed"], 0);
    assert!(summary["tokens_per_confirmed_finding"].is_null());

    let page = fetch(format!("{base}/"))
        .await
        .expect("page")
        .text()
        .await
        .expect("html");
    assert!(page.contains("no endpoints in the ledger yet"));
    assert!(!page.contains("{{COVERAGE_CARDS}}"));
    assert!(!page.contains("{{COVERAGE_ROWS}}"));

    let graph: serde_json::Value = fetch(format!("{base}/api/graph"))
        .await
        .expect("graph")
        .json()
        .await
        .expect("json");
    assert!(!graph["nodes"].as_array().expect("nodes").is_empty());
    assert_eq!(graph["metrics"]["confirmed"], 0);
    assert!(graph["metrics"]["tokens_per_confirmed"].is_null());

    server.abort();
}

#[tokio::test]
async fn graph_exposes_persisted_ptg_branch_state() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let setup = TaskNode::new(
        "task-setup",
        "setup POST /api/orders",
        "http://127.0.0.1:3000",
        "POST",
        "/api/orders",
        "setup",
    )
    .with_status(TaskStatus::Failed);
    let attack = TaskNode::new(
        "task-attack",
        "GET /api/orders/{id} idor",
        "http://127.0.0.1:3000",
        "GET",
        "/api/orders/{id}",
        "idor",
    )
    .with_parents(vec!["task-setup".to_string()])
    .with_status(TaskStatus::Pending);
    let verified = TaskNode::new(
        "task-verified",
        "GET /api/profile auth_bypass",
        "http://127.0.0.1:3000",
        "GET",
        "/api/profile",
        "auth_bypass",
    )
    .with_status(TaskStatus::Verified);
    for task in [&setup, &attack, &verified] {
        ledger.record_task_node(task).await.expect("task");
    }
    let (base, server) = serve(ledger).await;

    let graph: serde_json::Value = fetch(format!("{base}/api/graph"))
        .await
        .expect("graph")
        .json()
        .await
        .expect("json");
    let task_graph = &graph["task_graph"];
    assert_eq!(task_graph["nodes"].as_array().expect("ptg nodes").len(), 3);
    assert_eq!(task_graph["counts"]["verified"], 1);
    assert_eq!(task_graph["counts"]["failed"], 1);
    assert_eq!(task_graph["counts"]["pending"], 1);
    let branches: Vec<&str> = task_graph["nodes"]
        .as_array()
        .expect("ptg nodes")
        .iter()
        .map(|node| node["branch"].as_str().unwrap_or_default())
        .collect();
    assert!(branches.contains(&"verified"));
    assert!(branches.contains(&"replan"));
    assert!(branches.contains(&"active"));
    let task_edges = task_graph["edges"].as_array().expect("ptg edges");
    assert!(task_edges.iter().any(|edge| {
        edge["from"] == "task-setup" && edge["to"] == "task-attack" && edge["active"] == false
    }));
    let nodes = graph["nodes"].as_array().expect("nodes");
    let ptg = nodes
        .iter()
        .find(|node| node["id"] == "ptg-task-attack")
        .expect("ptg node in graph");
    assert_eq!(ptg["kind"], "task");
    assert_eq!(ptg["status"], "pending");
    assert!(graph["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .any(|edge| edge["from"] == "ptg-task-setup" && edge["to"] == "ptg-task-attack"));
    assert_eq!(graph["metrics"]["ptg_nodes"], 3);
    assert_eq!(graph["metrics"]["ptg_verified"], 1);

    server.abort();
}

#[tokio::test]
async fn escapes_routes_rendered_into_the_coverage_table() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    ledger
        .record_endpoint(&Endpoint {
            target: "http://127.0.0.1:3000".to_string(),
            method: "GET".to_string(),
            route: "/items/<script>alert(1)</script>".to_string(),
            parameter: None,
            technology: None,
            source: "ingest".to_string(),
        })
        .await
        .expect("endpoint");
    let (base, server) = serve(ledger).await;

    let body = fetch(format!("{base}/api/graph"))
        .await
        .expect("graph")
        .text()
        .await
        .expect("graph body");
    assert!(!body.contains("<script>alert(1)</script>"));
    assert!(body.contains("\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"));
    let graph: serde_json::Value = serde_json::from_str(&body).expect("valid json");
    let nodes = graph["nodes"].as_array().expect("nodes");
    let ingestion = nodes
        .iter()
        .find(|node| node["id"] == "ingestion")
        .expect("ingestion node");
    assert_eq!(
        ingestion["detail"]["endpoints"][0]["route"],
        "/items/<script>alert(1)</script>"
    );

    let page = fetch(format!("{base}/"))
        .await
        .expect("page")
        .text()
        .await
        .expect("html");
    assert!(!page.contains("<script>alert(1)</script>"));

    server.abort();
}

#[tokio::test]
async fn events_streams_graph_sse_frames() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let (base, server) = serve(ledger).await;
    let addr = base.trim_start_matches("http://").to_string();
    let mut stream = tokio::net::TcpStream::connect(&addr)
        .await
        .expect("connect sse");
    stream
        .write_all(
            format!(
                "GET /api/events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write request");
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let read = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut chunk))
            .await
            .expect("sse read timeout")
            .expect("sse read");
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&buffer);
        if let Some(data_line) = text.lines().find(|line| line.starts_with("data: ")) {
            if serde_json::from_str::<serde_json::Value>(data_line.trim_start_matches("data: "))
                .is_ok()
            {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    assert!(text.contains("text/event-stream"), "got {text}");
    assert!(text.contains("event: graph"), "got {text}");
    let data_line = text
        .lines()
        .find(|line| line.starts_with("data: "))
        .expect("sse data frame");
    let payload: serde_json::Value =
        serde_json::from_str(data_line.trim_start_matches("data: ")).expect("sse json");
    assert!(payload["nodes"].as_array().is_some());
    assert!(payload["edges"].as_array().is_some());

    server.abort();
}

#[test]
fn dashboard_bind_policy_fails_closed_off_loopback() {
    assert!(harness_api::validate_bind("127.0.0.1:8081", false, None).is_ok());
    assert!(harness_api::validate_bind("[::1]:8081", false, None).is_ok());
    for bind in ["0.0.0.0:8081", "[::]:8081", "192.168.1.10:8081"] {
        assert!(
            harness_api::validate_bind(bind, false, Some("dashboard-secret")).is_err(),
            "{bind} must require --allow-remote"
        );
        assert!(
            harness_api::validate_bind(bind, false, None).is_err(),
            "{bind} must fail closed"
        );
        assert!(
            harness_api::validate_bind(bind, true, None).is_err(),
            "{bind} must require an auth token"
        );
        assert!(
            harness_api::validate_bind(bind, true, Some("   ")).is_err(),
            "{bind} must reject an empty auth token"
        );
        assert!(
            harness_api::validate_bind(bind, true, Some("dashboard-secret")).is_ok(),
            "{bind} must allow explicit opt-in with token"
        );
    }
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let ledger = runtime.block_on(Ledger::in_memory()).expect("ledger");
    let error = runtime
        .block_on(harness_api::serve(ledger, "0.0.0.0:0"))
        .expect_err("non-loopback serve must fail closed");
    assert!(error.to_string().contains("non-loopback"));
}

#[tokio::test]
async fn dashboard_auth_router_requires_token_header() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let app = harness_api::router_with_token(ledger, Some("dashboard-secret".to_string()));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let base = format!("http://{address}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let missing = client
        .get(format!("{base}/api/summary"))
        .send()
        .await
        .expect("missing auth");
    assert_eq!(missing.status().as_u16(), 401);
    let wrong = client
        .get(format!("{base}/api/summary"))
        .header("X-Feral-Token", "wrong-token")
        .send()
        .await
        .expect("wrong auth");
    assert_eq!(wrong.status().as_u16(), 401);
    let bearer = client
        .get(format!("{base}/api/summary"))
        .header("Authorization", "Bearer dashboard-secret")
        .send()
        .await
        .expect("bearer auth");
    assert_eq!(bearer.status().as_u16(), 200);
    let header = client
        .get(format!("{base}/api/summary"))
        .header("X-Feral-Token", "dashboard-secret")
        .send()
        .await
        .expect("token header auth");
    assert_eq!(header.status().as_u16(), 200);
    server.abort();
}
