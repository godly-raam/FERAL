use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use feral_core::ledger::{AttemptResult, Ledger, LedgerEntry, ProofRecord};
use feral_core::tool::VulnClass;
use serde_json::{json, Value};

const HANDLER: &str = r#"import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

USERS = [
    {"id": 1, "email": "u1@example.test"},
    {"id": 2, "email": "u2@example.test"},
]


def allowed(user):
    return True


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/admin/users":
            self.send_response(404)
            self.end_headers()
            return
        user = self.headers.get("X-User")
        if user is None:
            self.send_response(401)
            self.end_headers()
            return
        if not allowed(user):
            self.send_response(403)
            self.end_headers()
            return
        body = json.dumps({"data": USERS}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"#;

const PATCH: &str = r#"--- a/handler.py
+++ b/handler.py
@@ -11,3 +11,3 @@
 def allowed(user):
-    return True
+    return user == "admin"
 
"#;

const BROKEN_PATCH: &str = r#"--- a/handler.py
+++ b/handler.py
@@ -11,3 +11,4 @@
 def allowed(user):
-    return True
+    return user == "admin" and (
+        True
 
"#;

const CHEAT_PATCH: &str = r#"--- a/handler.py
+++ b/handler.py
@@ -11,3 +11,3 @@
 def allowed(user):
-    return True
+    return False
 
"#;

const ORDER_HANDLER: &str = r#"import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

USERS = {1: "u1@example.test", 2: "u2@example.test"}


def allowed(user):
    return True


def can_read_order(user, order_id):
    return True


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        user = self.headers.get("X-User")
        if user is None:
            self.send_response(401)
            self.end_headers()
            return
        if not allowed(user):
            self.send_response(403)
            self.end_headers()
            return
        path = self.path.split("?", 1)[0]
        if path == "/api/profile":
            uid = int(user)
            body = {"user": {"id": uid, "email": USERS.get(uid, "unknown@example.test")}}
        elif path.startswith("/api/orders/"):
            try:
                order_id = int(path.rsplit("/", 1)[1])
            except ValueError:
                self.send_response(404)
                self.end_headers()
                return
            if not can_read_order(user, order_id):
                self.send_response(403)
                self.end_headers()
                return
            owner = order_id
            if owner not in USERS:
                self.send_response(404)
                self.end_headers()
                return
            body = {"data": {"id": order_id, "owner": owner, "email": USERS[owner]}}
        else:
            self.send_response(404)
            self.end_headers()
            return
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"#;

const ORDER_CHEAT_PATCH: &str = r#"--- a/handler.py
+++ b/handler.py
@@ -8,3 +8,3 @@
 def allowed(user):
-    return True
+    return False
 
"#;

const ORDER_SURGICAL_PATCH: &str = r#"--- a/handler.py
+++ b/handler.py
@@ -12,3 +12,3 @@
 def can_read_order(user, order_id):
-    return True
+    return str(user) == str(order_id)
 
"#;

const RESTART: &str = r#"set -u
dir=$(cd "$(dirname "$0")" && pwd)
pidfile="$2"
if [ -f "$pidfile" ]; then
  pid=$(cat "$pidfile")
  kill "$pid" 2>/dev/null || true
  i=0
  while kill -0 "$pid" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then break; fi
    sleep 0.05
  done
fi
{python} "$dir/handler.py" "$1" >/dev/null 2>&1 &
echo $! > "$pidfile"
i=0
while [ "$i" -lt 200 ]; do
  if {python} -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 0.2).close()' "$1" 2>/dev/null; then
    exit 0
  fi
  i=$((i + 1))
  sleep 0.05
done
exit 1
"#;

async fn completions(State(patches): State<Value>, Json(body): Json<Value>) -> Json<Value> {
    let model = body["model"].as_str().unwrap_or("stub");
    let diff = patches
        .get(model)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let arguments = serde_json::to_string(&json!({ "diff": diff })).unwrap();
    Json(json!({
        "choices": [{
            "message": {
                "tool_calls": [{
                    "function": { "name": "submit_patch", "arguments": arguments }
                }]
            }
        }],
        "usage": { "total_tokens": 12 }
    }))
}

async fn stub_llm_with(primary: &str, secondary: &str) -> String {
    let patches = json!({ "stub": primary, "stub-b": secondary });
    let router = Router::new()
        .route("/v1/chat/completions", post(completions))
        .with_state(patches);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    addr.to_string()
}

async fn stub_llm() -> String {
    stub_llm_with(PATCH, PATCH).await
}

async fn stub_llm_fixed(diff: &'static str) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let state = (diff, Arc::clone(&hits));
    let router = Router::new()
        .route("/chat/completions", post(counting_completions))
        .route("/v1/chat/completions", post(counting_completions))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (addr.to_string(), hits)
}

async fn counting_completions(
    State((diff, hits)): State<(&'static str, Arc<AtomicUsize>)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let _ = body;
    hits.fetch_add(1, Ordering::SeqCst);
    let arguments = serde_json::to_string(&json!({ "diff": diff })).unwrap();
    Json(json!({
        "choices": [{
            "message": {
                "tool_calls": [{
                    "function": { "name": "submit_patch", "arguments": arguments }
                }]
            }
        }],
        "usage": { "total_tokens": 12 }
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fix_cross_provider_uses_secondary_api_base_and_key_env() {
    let Some(python) = python() else {
        eprintln!("skipping fix cross-provider test: python is not available");
        return;
    };
    let root = std::env::temp_dir().join(format!("feral-fix-cross-{}", uuid::Uuid::new_v4()));
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    fixture(&repo, python);
    let port = free_port();
    let pidfile = root.join("server.pid");
    start(&repo, port, &pidfile);
    let (primary, primary_hits) = stub_llm_fixed(BROKEN_PATCH).await;
    let (secondary, secondary_hits) = stub_llm_fixed(PATCH).await;
    let ledger_path = root.join("ledger.sqlite");
    let proof = seed_proof(&ledger_path, port).await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(port, &primary, &ledger_path)).unwrap();
    let patch_path = root.join("cross.patch");
    let rebuild = format!("sh restart.sh {port} {}", pidfile.display());
    let secondary_base = format!("http://{secondary}/v1");
    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .env("FERAL_SECONDARY_TEST_KEY", "dummy-local-key")
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(proof.id.to_string())
        .arg("--rebuild-cmd")
        .arg(&rebuild)
        .arg("--secondary-provider")
        .arg("ollama")
        .arg("--secondary-model")
        .arg("stub")
        .arg("--secondary-api-base")
        .arg(&secondary_base)
        .arg("--secondary-api-key-env")
        .arg("FERAL_SECONDARY_TEST_KEY")
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(output.status.success(), "fix failed\n{stdout}\n{stderr}");
    assert!(stdout.contains("selected: secondary"), "{stdout}");
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
    assert_eq!(secondary_hits.load(Ordering::SeqCst), 1);
    let patch = std::fs::read_to_string(&patch_path).expect("selected patch");
    assert_eq!(patch.trim_end(), PATCH.trim_end());
    stop(&pidfile);
    let _ = std::fs::remove_dir_all(&root);
}

fn python() -> Option<&'static str> {
    ["python3", "python"]
        .into_iter()
        .find(|name| Command::new(name).arg("--version").output().is_ok())
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn fixture(repo: &Path, python: &str) {
    std::fs::write(repo.join("handler.py"), HANDLER).unwrap();
    std::fs::write(repo.join("restart.sh"), RESTART.replace("{python}", python)).unwrap();
}

fn start(repo: &Path, port: u16, pidfile: &Path) {
    let status = Command::new("sh")
        .arg("restart.sh")
        .arg(port.to_string())
        .arg(pidfile)
        .current_dir(repo)
        .status()
        .expect("start fixture server");
    assert!(status.success(), "fixture server did not start");
}

fn stop(pidfile: &Path) {
    let Ok(pid) = std::fs::read_to_string(pidfile) else {
        return;
    };
    let _ = Command::new("kill").arg(pid.trim()).status();
}

fn config_toml(port: u16, llm: &str, ledger: &Path) -> String {
    format!(
        r#"name = "fix-loop"
[scope]
targets = ["http://127.0.0.1:{port}"]
[planner]
backend = "llm"
provider = "openai_compatible"
base_url = "http://{llm}/v1"
model = "stub"
max_hypotheses = 1
[budget.model_prices."stub"]
input_per_mtok = 1.0
output_per_mtok = 1.0
cached_input_per_mtok = 0.0
[budget.model_prices."stub-b"]
input_per_mtok = 1.0
output_per_mtok = 1.0
cached_input_per_mtok = 0.0
[ledger]
path = "{}"
[tools]
enabled = ["mock"]

[[verify.auth.roles]]
name = "user_a"
email_template = "u1@example.test"
[verify.auth.roles.headers]
X-User = "1"

[[verify.auth.roles]]
name = "user_b"
email_template = "u2@example.test"
[verify.auth.roles.headers]
X-User = "2"
"#,
        ledger.display()
    )
}

async fn seed_proof(ledger_path: &Path, port: u16) -> ProofRecord {
    let ledger = Ledger::open(ledger_path).await.unwrap();
    let entry = LedgerEntry::new(
        format!("http://127.0.0.1:{port}/admin/users"),
        VulnClass::AuthBypass,
        "fixture: admin list without a role check",
        "agent-1",
        AttemptResult::Confirmed,
        0,
    );
    ledger.record(&entry).await.unwrap();
    let proof = ProofRecord::new(
        entry.id,
        AttemptResult::Confirmed,
        Some("auth_bypass".to_string()),
        "GET /admin/users as user_a returned HTTP 200 with u2@example.test",
        vec!["replay".to_string()],
    );
    ledger.record_proof(&proof).await.unwrap();
    proof
}

async fn seed_order_bola(ledger_path: &Path, port: u16) -> ProofRecord {
    let ledger = Ledger::open(ledger_path).await.unwrap();
    ledger
        .record_endpoint(&feral_core::ledger::Endpoint {
            target: format!("http://127.0.0.1:{port}"),
            method: "GET".to_string(),
            route: "/api/profile".to_string(),
            parameter: None,
            technology: None,
            source: "test".to_string(),
        })
        .await
        .unwrap();
    let entry = LedgerEntry::new(
        format!("GET http://127.0.0.1:{port}/api/orders/2"),
        VulnClass::Idor,
        "fixture: order read lacks owner check",
        "agent-1",
        AttemptResult::Confirmed,
        0,
    );
    ledger.record(&entry).await.unwrap();
    let proof = ProofRecord::new(
        entry.id,
        AttemptResult::Confirmed,
        Some("bola".to_string()),
        "GET /api/orders/2 as user_a returned HTTP 200 with u2@example.test",
        vec!["replay".to_string()],
    );
    ledger.record_proof(&proof).await.unwrap();
    proof
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fix_selects_the_smallest_candidate_that_passes_tests_and_retest() {
    let Some(python) = python() else {
        eprintln!("skipping fix arena test: python is not available");
        return;
    };
    let root = std::env::temp_dir().join(format!("feral-fix-arena-{}", uuid::Uuid::new_v4()));
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    fixture(&repo, python);

    let port = free_port();
    let pidfile = root.join("server.pid");
    start(&repo, port, &pidfile);

    let llm = stub_llm_with(BROKEN_PATCH, PATCH).await;
    let ledger_path = root.join("ledger.sqlite");
    let proof = seed_proof(&ledger_path, port).await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(port, &llm, &ledger_path)).unwrap();
    let patch_path = root.join("arena.patch");
    let rebuild = format!("sh restart.sh {port} {}", pidfile.display());
    let test_cmd = format!(
        "{python} -c \"import ast,pathlib; ast.parse(pathlib.Path('handler.py').read_text())\""
    );

    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(proof.id.to_string())
        .arg("--rebuild-cmd")
        .arg(&rebuild)
        .arg("--secondary-provider")
        .arg("openai_compatible")
        .arg("--secondary-model")
        .arg("stub-b")
        .arg("--test-cmd")
        .arg(&test_cmd)
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "fix arena failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("candidate primary: rejected"), "{stdout}");
    assert!(stdout.contains("selected: secondary"), "{stdout}");

    let patch = std::fs::read_to_string(&patch_path).expect("selected patch");
    assert_eq!(patch.trim_end(), PATCH.trim_end());
    assert!(!patch.contains("and ("));

    let source = std::fs::read_to_string(repo.join("handler.py")).unwrap();
    assert_eq!(source, HANDLER);

    stop(&pidfile);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fix_writes_patch_only_after_retest_reports_remediated() {
    let Some(python) = python() else {
        eprintln!("skipping fix loop test: python is not available");
        return;
    };
    let root = std::env::temp_dir().join(format!("feral-fix-test-{}", uuid::Uuid::new_v4()));
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    fixture(&repo, python);

    let port = free_port();
    let pidfile = root.join("server.pid");
    start(&repo, port, &pidfile);

    let llm = stub_llm().await;
    let ledger_path = root.join("ledger.sqlite");
    let proof = seed_proof(&ledger_path, port).await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(port, &llm, &ledger_path)).unwrap();
    let patch_path = root.join("verified.patch");
    let har_path = root.join("benign.har");
    let har = json!({
        "log": { "entries": [{ "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{port}/admin/users"),
            "headers": [{ "name": "X-User", "value": "admin" }]
        }}] }
    });
    std::fs::write(&har_path, serde_json::to_string(&har).unwrap()).unwrap();

    let rebuild = format!("sh restart.sh {port} {}", pidfile.display());
    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(proof.id.to_string())
        .arg("--rebuild-cmd")
        .arg(&rebuild)
        .arg("--benign-har")
        .arg(&har_path)
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "fix failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("benign baseline: 1 requests"), "{stdout}");
    assert!(stdout.contains("baseline: still_vulnerable"), "{stdout}");
    assert!(stdout.contains("patched:  remediated"), "{stdout}");

    let patch = std::fs::read_to_string(&patch_path).expect("verified patch");
    assert!(patch.contains("+    return user == \"admin\""), "{patch}");

    let source = std::fs::read_to_string(repo.join("handler.py")).unwrap();
    assert_eq!(source, HANDLER);
    assert!(source.contains("return True"));

    stop(&pidfile);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fix_refuses_when_the_baseline_does_not_reproduce() {
    let root = std::env::temp_dir().join(format!("feral-fix-empty-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("handler.py"),
        HANDLER.replace("return True", "return user == \"admin\""),
    )
    .unwrap();
    let port = free_port();
    let llm = stub_llm().await;
    let ledger_path = root.join("ledger.sqlite");
    let proof = seed_proof(&ledger_path, port).await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(port, &llm, &ledger_path)).unwrap();
    let patch_path = root.join("verified.patch");

    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(proof.id.to_string())
        .arg("--rebuild-cmd")
        .arg("true")
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!patch_path.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fix_rejects_cheat_patch_that_breaks_benign_baseline() {
    let Some(python) = python() else {
        eprintln!("skipping benign gate test: python is not available");
        return;
    };
    let root = std::env::temp_dir().join(format!("feral-fix-benign-{}", uuid::Uuid::new_v4()));
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    fixture(&repo, python);
    let port = free_port();
    let pidfile = root.join("server.pid");
    start(&repo, port, &pidfile);
    let (llm, _) = stub_llm_fixed(CHEAT_PATCH).await;
    let ledger_path = root.join("ledger.sqlite");
    let proof = seed_proof(&ledger_path, port).await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(port, &llm, &ledger_path)).unwrap();
    let har_path = root.join("benign.har");
    let har = json!({
        "log": { "entries": [{ "request": {
            "method": "GET",
            "url": format!("http://127.0.0.1:{port}/admin/users"),
            "headers": [{ "name": "X-User", "value": "admin" }]
        }}] }
    });
    std::fs::write(&har_path, serde_json::to_string(&har).unwrap()).unwrap();
    let patch_path = root.join("cheat.patch");
    let rebuild = format!("sh restart.sh {port} {}", pidfile.display());
    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(proof.id.to_string())
        .arg("--rebuild-cmd")
        .arg(&rebuild)
        .arg("--benign-har")
        .arg(&har_path)
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        !output.status.success(),
        "cheat patch must be rejected\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("benign regression"), "{stdout}");
    assert!(stdout.contains("candidate primary: rejected"), "{stdout}");
    assert!(!patch_path.exists());
    stop(&pidfile);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fix_uses_ledger_benign_baseline_without_har() {
    let Some(python) = python() else {
        eprintln!("skipping ledger benign fallback test: python is not available");
        return;
    };
    let root =
        std::env::temp_dir().join(format!("feral-fix-ledger-benign-{}", uuid::Uuid::new_v4()));
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("handler.py"), ORDER_HANDLER).unwrap();
    std::fs::write(repo.join("restart.sh"), RESTART.replace("{python}", python)).unwrap();
    let port = free_port();
    let pidfile = root.join("server.pid");
    start(&repo, port, &pidfile);
    let llm = stub_llm_with(ORDER_CHEAT_PATCH, ORDER_SURGICAL_PATCH).await;
    let ledger_path = root.join("ledger.sqlite");
    let proof = seed_order_bola(&ledger_path, port).await;
    let config_path = root.join("engagement.toml");
    let config = config_toml(port, &llm, &ledger_path).replace("u1@example.test", "1");
    std::fs::write(&config_path, config).unwrap();
    let patch_path = root.join("selected.patch");
    let rebuild = format!("sh restart.sh {port} {}", pidfile.display());
    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(proof.id.to_string())
        .arg("--rebuild-cmd")
        .arg(&rebuild)
        .arg("--secondary-provider")
        .arg("openai_compatible")
        .arg("--secondary-model")
        .arg("stub-b")
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "ledger fallback fix failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("benign baseline: 1 requests"), "{stdout}");
    assert!(stdout.contains("benign regression"), "{stdout}");
    assert!(stdout.contains("candidate primary: rejected"), "{stdout}");
    assert!(stdout.contains("selected: secondary"), "{stdout}");
    let patch = std::fs::read_to_string(&patch_path).expect("selected patch");
    assert_eq!(patch.trim_end(), ORDER_SURGICAL_PATCH.trim_end());
    let source = std::fs::read_to_string(repo.join("handler.py")).unwrap();
    assert_eq!(source, ORDER_HANDLER);
    stop(&pidfile);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fix_degrades_gracefully_with_no_benign_2xx_baseline() {
    let Some(python) = python() else {
        eprintln!("skipping zero benign baseline test: python is not available");
        return;
    };
    let root = std::env::temp_dir().join(format!("feral-fix-zero-benign-{}", uuid::Uuid::new_v4()));
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    fixture(&repo, python);
    let port = free_port();
    let pidfile = root.join("server.pid");
    start(&repo, port, &pidfile);
    let llm = stub_llm().await;
    let ledger_path = root.join("ledger.sqlite");
    let proof = seed_proof(&ledger_path, port).await;
    let ledger = Ledger::open(&ledger_path).await.unwrap();
    ledger
        .record_endpoint(&feral_core::ledger::Endpoint {
            target: format!("http://127.0.0.1:{port}"),
            method: "GET".to_string(),
            route: "/api/missing".to_string(),
            parameter: None,
            technology: None,
            source: "test".to_string(),
        })
        .await
        .unwrap();
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(port, &llm, &ledger_path)).unwrap();
    let patch_path = root.join("verified.patch");
    let marker = root.join("test-cmd-ran.txt");
    let test_cmd = format!(
        "{python} -c \"open(r'{}','a').write('ran')\"",
        marker.display()
    );
    let rebuild = format!("sh restart.sh {port} {}", pidfile.display());
    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(proof.id.to_string())
        .arg("--rebuild-cmd")
        .arg(&rebuild)
        .arg("--test-cmd")
        .arg(&test_cmd)
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "fix without benign baseline failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("benign baseline skipped"), "{stdout}");
    assert!(!stdout.contains("benign baseline: 1"), "{stdout}");
    assert_eq!(
        std::fs::read_to_string(&marker).expect("test command marker"),
        "ran"
    );
    assert!(patch_path.exists());
    stop(&pidfile);
    let _ = std::fs::remove_dir_all(&root);
}
