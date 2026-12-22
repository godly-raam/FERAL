use std::sync::Arc;

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use feral_core::ledger::{AttemptResult, Endpoint, Ledger, LedgerEntry};
use feral_core::task_graph::TaskStatus;
use feral_core::tool::VulnClass;
use serde_json::{json, Value};

async fn resource(Path(id): Path<u64>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "login required" })),
        );
    }
    if !(1..=2).contains(&id) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })));
    }
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "id": id,
                "owner": id,
                "email": format!("u{id}@example.test")
            }
        })),
    )
}

async fn login(Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    let user = body.get("user").and_then(Value::as_str).unwrap_or_default();
    let uid = if user == "user_b" { "2" } else { "1" };
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "id": uid,
                "email": format!("u{uid}@example.test")
            }
        })),
    )
}

async fn graphql(headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "errors": [{ "message": "login required" }] })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({ "data": { "orders": { "id": 2, "owner": 2 } } })),
    )
}

struct Fixture;

async fn spawn_fixture() -> String {
    let app = Router::new()
        .route("/api/login", post(login))
        .route("/api/v1/orders/{id}", get(resource))
        .route("/api/v1/invoices/{id}", get(resource))
        .route("/api/v1/payments/{id}", get(resource))
        .route("/graphql", post(graphql))
        .with_state(Arc::new(Fixture));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{address}")
}

fn config(base: &str, ledger: &std::path::Path) -> String {
    format!(
        r#"name = "variant-cli"

[scope]
targets = ["{base}"]

[planner]
backend = "mock"

[tools]
enabled = ["mock"]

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

[[verify.auth.roles.capture]]
name = "email"
pointer = "/data/email"

[[verify.auth.roles]]
name = "user_b"
headers = {{ x-user = "2" }}

[[verify.auth.roles.login]]
method = "POST"
path = "/api/login"
body = {{ user = "user_b" }}
capture_name = "uid"
capture_pointer = "/data/id"

[[verify.auth.roles.capture]]
name = "email"
pointer = "/data/email"

[variants]
max_per_confirmed = 1

[ledger]
path = "{}"
"#,
        ledger.display()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_cli_auto_sweeps_invoice_variant_and_enforces_cap() {
    let base = spawn_fixture().await;
    let root = std::env::temp_dir().join(format!("feral-variant-cli-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("root");
    let ledger_path = root.join("ledger.sqlite");
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config(&base, &ledger_path)).expect("config");
    let ledger = Ledger::open(&ledger_path).await.expect("ledger");
    for (method, route, source) in [
        ("GET", "/api/v1/orders/{id}", "openapi"),
        ("GET", "/api/v1/invoices/{id}", "openapi"),
        ("GET", "/api/v1/payments/{id}", "openapi"),
        ("POST", "/graphql#orders", "graphql"),
        ("POST", "/graphql#invoices", "graphql"),
    ] {
        ledger
            .record_endpoint(&Endpoint {
                target: base.clone(),
                method: method.to_string(),
                route: route.to_string(),
                parameter: Some("id".to_string()),
                technology: None,
                source: source.to_string(),
            })
            .await
            .expect("endpoint");
    }
    let seed = LedgerEntry::new(
        format!("GET {base}/api/v1/orders/2"),
        VulnClass::Idor,
        "fixture: the order endpoint skips the ownership check",
        "fixture",
        AttemptResult::FoundCandidate,
        0,
    );
    ledger.record(&seed).await.expect("seed");
    drop(ledger);

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["verify", "--config"])
        .arg(&config_path)
        .output()
        .expect("run verify");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "verify failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("variant: GET /api/v1/invoices/{id} rest_sibling"),
        "expected invoice sibling sweep\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("/api/v1/invoices/2"),
        "expected invoice variant replay\n{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("/api/v1/payments/"),
        "max_per_confirmed = 1 must prevent extra variant verification\n{stdout}"
    );

    let ledger = Ledger::open(&ledger_path).await.expect("reopen ledger");
    let proofs = ledger.proofs().await.expect("proofs");
    let seed_proof = proofs
        .iter()
        .find(|proof| proof.parent_proof_id.is_none() && proof.outcome == AttemptResult::Confirmed)
        .expect("seed confirmed proof");
    let variant_proof = proofs
        .iter()
        .find(|proof| proof.parent_proof_id == Some(seed_proof.id))
        .expect("variant proof with parent lineage");
    assert_eq!(variant_proof.outcome, AttemptResult::Confirmed);
    assert!(variant_proof
        .variant_of
        .as_deref()
        .unwrap_or_default()
        .contains("/api/v1/orders/{id}"));
    let tasks = ledger.task_nodes().await.expect("tasks");
    assert_eq!(tasks.len(), 1, "cap must queue one variant task: {tasks:?}");
    assert_eq!(tasks[0].route, "/api/v1/invoices/{id}");
    assert_eq!(tasks[0].status, TaskStatus::Verified);
    assert!(tasks[0]
        .detail
        .contains(&format!("parent_proof_id={}", seed_proof.id)));
    let _ = std::fs::remove_dir_all(&root);
}
