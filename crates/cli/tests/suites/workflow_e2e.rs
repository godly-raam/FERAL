use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use harness_core::ledger::Ledger;
use serde_json::{json, Value};

struct Fixture;

async fn create_order(
    State(_): State<Arc<Fixture>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "login required" })),
        );
    }
    let text = body
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    (
        StatusCode::CREATED,
        Json(json!({
            "data": {
                "id": "42",
                "body": text,
                "owner": "user_a"
            }
        })),
    )
}

async fn read_order(
    State(_): State<Arc<Fixture>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "login required" })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "id": id,
                "uid": "1",
                "secret": "owner-only-order",
                "owner": "user_a"
            }
        })),
    )
}

async fn login(Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    let uid = match body.get("user").and_then(Value::as_str) {
        Some("user_b") => "2",
        _ => "1",
    };
    (StatusCode::OK, Json(json!({ "data": { "id": uid } })))
}

async fn root() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn spawn_fixture() -> String {
    let app = Router::new()
        .route("/", get(root))
        .route("/api/login", post(login))
        .route("/api/internal/orders", post(create_order))
        .route("/api/internal/orders/{id}", get(read_order))
        .with_state(Arc::new(Fixture));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("fixture serve");
    });
    format!("http://{address}")
}

fn root_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("workflow-e2e-{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).expect("temp root");
    path
}

async fn run_feral(home: &Path, args: &[&str]) -> std::process::Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", home)
        .args(args)
        .output()
        .await
        .expect("run feral")
}

async fn feral_ok(home: &Path, args: &[&str]) -> std::process::Output {
    let output = run_feral(home, args).await;
    assert!(
        output.status.success(),
        "feral {:?} failed\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn config_toml(base: &str, replay: &Path, ledger: &Path) -> String {
    format!(
        r#"name = "workflow-e2e"

[scope]
targets = ["{base}"]
max_requests_per_sec = 50

[planner]
backend = "llm"
provider = "replay"
replay_file = "{replay}"
creativity = "creative"
max_hypotheses = 5

[agents]
max_iterations = 1
max_concurrency = 1
task_timeout_secs = 15
requests_per_second = 50.0

[tools]
enabled = ["local-recon"]

[[tools.custom]]
name = "local-recon"
binary = "sh"
args = ["-c", "printf '%s\\n' '{{{{target}}}}/api/internal/orders/42'"]
parser = "line_url"
default_class = "idor"

[system_clearance]
level = "allowlist"
allowed_binaries = ["sh"]
max_runtime_secs = 15

[verify]
image = "local"
port = 1
direct_base = "{base}"

[[verify.auth.roles]]
name = "user_a"
headers = {{ x-user = "1" }}

[[verify.auth.roles.login]]
method = "POST"
path = "/api/login"
body = {{ user = "user_a" }}
capture_name = "uid"
capture_pointer = "/data/id"

[[verify.auth.roles]]
name = "user_b"
headers = {{ x-user = "2" }}

[[verify.auth.roles.login]]
method = "POST"
path = "/api/login"
body = {{ user = "user_b" }}
capture_name = "uid"
capture_pointer = "/data/id"

[ledger]
path = "{ledger}"
"#,
        base = base,
        replay = replay.display(),
        ledger = ledger.display(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_workflow_project_custom_tool_subagents_graph_and_gc() {
    let root = root_dir("full");
    let home = root.join("home");
    let state = root.join("state");
    std::fs::create_dir_all(&state).expect("state");
    let ledger_path = state.join("ledger.sqlite");
    let base = spawn_fixture().await;
    let replay_path = root.join("replay.json");
    let cassette = json!({
        "responses": [{
            "tokens": 5,
            "tool_input": {
                "hypotheses": [{
                    "target": base,
                    "method": "GET",
                    "route": "/api/internal/orders/{{order_id}}",
                    "location": "/api/internal/orders/{{order_id}}",
                    "parameter": "id",
                    "actor": "user_b",
                    "vuln_class": "idor",
                    "technique": "creative chain: create then read another order",
                    "priority": 0.95,
                    "rationale": "extract the created order id as user_a and inject it as user_b",
                    "setup": {
                        "role": "user_a",
                        "method": "POST",
                        "location": "/api/internal/orders",
                        "body": "{\"body\":\"secret-note\"}",
                        "extract": { "order_id": "json:data.id" }
                    }
                }],
                "steps": []
            }
        }]
    });
    std::fs::write(
        &replay_path,
        serde_json::to_string_pretty(&cassette).expect("cassette"),
    )
    .expect("write cassette");
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(&base, &replay_path, &ledger_path)).expect("config");

    feral_ok(
        &home,
        &[
            "project",
            "add",
            "e2e",
            "--config",
            config_path.to_str().expect("config path"),
            "--state",
            state.to_str().expect("state path"),
            "--workflow",
            "full",
        ],
    )
    .await;
    feral_ok(&home, &["use", "e2e"]).await;

    let engage = feral_ok(&home, &["engage"]).await;
    let engage_stdout = String::from_utf8_lossy(&engage.stdout);
    let engage_stderr = String::from_utf8_lossy(&engage.stderr);
    assert!(
        engage_stderr.contains("workflow") && engage_stderr.contains("full"),
        "engage did not use active project workflow: {engage_stderr}"
    );
    assert!(
        engage_stdout.contains("confirmed:"),
        "engage did not report a confirmed finding: {engage_stdout}"
    );

    let ledger = Ledger::open(&ledger_path).await.expect("ledger open");
    let endpoints = ledger.endpoints().await.expect("endpoints");
    assert!(endpoints.iter().any(|endpoint| {
        endpoint.route == "/api/internal/orders/{id}" && endpoint.source == "custom:local-recon"
    }));
    let runs = ledger.subagent_runs().await.expect("subagent runs");
    for role in [
        "SurfaceMapper",
        "AuthWeaver",
        "CreativeExplorer",
        "VerifierSwarm",
        "DeviceOperator",
    ] {
        assert!(
            runs.iter().any(|run| run.subagent == role),
            "missing subagent lifecycle events for {role}: {runs:?}"
        );
    }
    let proofs = ledger.proofs().await.expect("proofs");
    assert!(proofs
        .iter()
        .any(|proof| proof.outcome == harness_core::ledger::AttemptResult::Confirmed));
    let entries = ledger.entries().await.expect("entries");
    let chain_entry = entries
        .iter()
        .find(|entry| entry.setup.is_some())
        .expect("creative 2-step setup persisted on ledger entry");
    assert!(chain_entry
        .setup
        .as_deref()
        .unwrap_or_default()
        .contains("order_id"));
    let device_actions = ledger.device_action_count().await.expect("device count");
    assert!(device_actions > 0, "custom tool must record device actions");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind api");
    let api_addr = listener.local_addr().expect("api addr");
    let app = harness_api::router(ledger);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("api serve");
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let graph: Value = client
        .get(format!("http://{api_addr}/api/graph"))
        .send()
        .await
        .expect("graph request")
        .json()
        .await
        .expect("graph json");
    server.abort();

    let nodes = graph["nodes"].as_array().expect("nodes");
    let labels: Vec<&str> = nodes
        .iter()
        .filter_map(|node| node["label"].as_str())
        .collect();
    for stage in [
        "Ingestion & Drift",
        "MatrixSweep",
        "Subagent Chain",
        "Confirmed Proof",
    ] {
        assert!(
            labels.contains(&stage),
            "graph missing {stage} node; labels={labels:?}"
        );
    }
    assert!(nodes.iter().any(|node| {
        node["kind"] == "subagent"
            && node["label"]
                .as_str()
                .unwrap_or_default()
                .contains("CreativeExplorer")
    }));
    let confirmed_node = nodes
        .iter()
        .find(|node| node["id"] == "confirmed")
        .expect("confirmed node");
    assert!(
        confirmed_node["metrics"]["count"].as_u64().unwrap_or(0) >= 1,
        "confirmed proof stage has no confirmed count: {confirmed_node}"
    );
    let creative = nodes
        .iter()
        .find(|node| node["id"] == "creative")
        .expect("creative node");
    assert_eq!(creative["detail"]["creative_chain_hypotheses"], 1);

    let receipt_path = root.join("attestation.json");
    feral_ok(
        &home,
        &[
            "attest",
            "--out",
            receipt_path.to_str().expect("receipt path"),
        ],
    )
    .await;
    let receipt: Value =
        serde_json::from_str(&std::fs::read_to_string(&receipt_path).expect("receipt"))
            .expect("receipt json");
    assert!(
        receipt["device_action_count"].as_u64().unwrap_or(0) >= 1,
        "attestation missing device_action_count: {receipt}"
    );
    let verify = run_feral(
        &home,
        &[
            "attest",
            "--verify",
            receipt_path.to_str().expect("receipt path"),
        ],
    )
    .await;
    assert!(verify.status.success());

    let temp_root = root.join("tmp");
    std::fs::create_dir_all(&temp_root).expect("temp root");
    let stale = temp_root.join(format!("feral-e2e-gc-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&stale).expect("stale dir");
    std::fs::write(stale.join("sandbox.txt"), b"stale").expect("stale file");
    let gc = tokio::process::Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", &home)
        .env("TMPDIR", &temp_root)
        .args(["gc", "--days", "0"])
        .output()
        .await
        .expect("run feral gc");
    assert!(
        gc.status.success(),
        "gc --days 0 failed: {}",
        String::from_utf8_lossy(&gc.stderr)
    );
    assert!(
        !stale.exists(),
        "gc --days 0 must remove stale feral temp dirs"
    );

    let _ = std::fs::remove_dir_all(&root);
}
