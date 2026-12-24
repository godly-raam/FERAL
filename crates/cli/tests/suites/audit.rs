use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use feral_core::ledger::Ledger;
use serde_json::{json, Value};

#[derive(Clone)]
enum Behavior {
    Clean {
        completion_tokens: u64,
    },
    Altered {
        findings: Value,
    },
    Council {
        finding: Value,
        refuted: bool,
        judge: &'static str,
    },
    Recovery {
        finding: Value,
    },
}

#[derive(Clone)]
struct MockState {
    requests: Arc<Mutex<Vec<Value>>>,
    behavior: Behavior,
}

async fn completions(State(state): State<MockState>, Json(body): Json<Value>) -> Json<Value> {
    state.requests.lock().unwrap().push(body.clone());
    let tool = body
        .pointer("/tools/0/function/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let input = match tool.as_str() {
        "submit_audit_findings" | "submit_audit_recovery" => match &state.behavior {
            Behavior::Clean { .. } => {
                json!({ "findings": [], "uncertain": false, "notes": "clean" })
            }
            Behavior::Altered { findings } => {
                json!({ "findings": findings.clone(), "uncertain": false })
            }
            Behavior::Council { finding, .. } => {
                json!({ "findings": [finding.clone()], "uncertain": false })
            }
            Behavior::Recovery { finding } => {
                if tool == "submit_audit_findings" {
                    json!({ "findings": [], "uncertain": true, "notes": "possible missed defect" })
                } else {
                    json!({ "findings": [finding.clone()], "uncertain": false })
                }
            }
        },
        "audit_advocate" => {
            json!({ "supported": true, "argument": "the cited logic is reachable" })
        }
        "audit_skeptic" => match &state.behavior {
            Behavior::Council { refuted, .. } => {
                json!({ "refuted": refuted, "argument": "missing checks or reachability refuted" })
            }
            _ => json!({ "refuted": false, "argument": "no refutation" }),
        },
        "audit_judge" => {
            let decision = match &state.behavior {
                Behavior::Council { judge, .. } => *judge,
                _ => "likely",
            };
            json!({ "decision": decision, "reason": "council decision" })
        }
        _ => json!({}),
    };
    let completion_tokens = match &state.behavior {
        Behavior::Clean { completion_tokens } => *completion_tokens,
        _ => 12,
    };
    let arguments = serde_json::to_string(&input).unwrap();
    Json(json!({
        "choices": [{
            "message": {
                "tool_calls": [{
                    "function": { "name": tool, "arguments": arguments }
                }]
            }
        }],
        "usage": { "prompt_tokens": 10, "completion_tokens": completion_tokens }
    }))
}

async fn spawn_mock(behavior: Behavior) -> (String, Arc<Mutex<Vec<Value>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let state = MockState {
        requests: Arc::clone(&requests),
        behavior,
    };
    let router = Router::new()
        .route("/v1/chat/completions", post(completions))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (addr.to_string(), requests)
}

fn root_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("feral-audit-{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn config_toml(llm: &str, ledger: &Path, max_cost: Option<f64>) -> String {
    let budget = max_cost
        .map(|cost| format!("[budget]\nmax_cost_usd = {cost}\n"))
        .unwrap_or_default();
    format!(
        r#"name = "audit-test"
[scope]
targets = ["http://127.0.0.1:9"]
[planner]
backend = "llm"
provider = "openai_compatible"
base_url = "http://{llm}/v1"
model = "deep-model"
max_hypotheses = 1
triage_provider = "openai_compatible"
triage_model = "fast-model"
triage_api_base = "http://{llm}/v1"
{budget}[budget.model_prices."deep-model"]
input_per_mtok = 1.0
output_per_mtok = 1.0
[budget.model_prices."fast-model"]
input_per_mtok = 1.0
output_per_mtok = 1.0
[ledger]
path = "{}"
[tools]
enabled = ["mock"]
"#,
        ledger.display()
    )
}

fn run_audit_cli(repo: &Path, config: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["audit"])
        .arg(repo)
        .arg("--config")
        .arg(config)
        .output()
        .unwrap()
}

fn output_text(output: &std::process::Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_budget_hit_marks_partial_and_resume_skips_audited_segments() {
    let root = root_dir("resume");
    let repo = root.join("repo");
    let ledger_path = root.join("ledger.sqlite");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("a.py"), "def alpha():\n    return 1\n").unwrap();
    std::fs::write(repo.join("b.py"), "def beta():\n    return 2\n").unwrap();
    let (llm, requests) = spawn_mock(Behavior::Clean {
        completion_tokens: 600_000,
    })
    .await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(&llm, &ledger_path, Some(0.5))).unwrap();
    let first = run_audit_cli(&repo, &config_path);
    let first_text = output_text(&first);
    assert!(first.status.success(), "{first_text}");
    assert!(first_text.contains("status:   Partial"), "{first_text}");
    assert!(first_text.contains("1 audited"), "{first_text}");
    assert_eq!(requests.lock().unwrap().len(), 1);

    let ledger = Ledger::open(&ledger_path).await.unwrap();
    assert_eq!(
        ledger
            .run_status()
            .await
            .unwrap()
            .map(|status| status.status),
        Some("Partial".to_string())
    );
    let snapshots = ledger.audit_snapshots().await.unwrap();
    assert_eq!(snapshots.len(), 1);
    let snapshot_id = snapshots[0].id.clone();
    let first_segments = ledger.audit_segments(&snapshot_id).await.unwrap();
    assert_eq!(
        first_segments
            .iter()
            .filter(|segment| segment.status == "audited")
            .count(),
        1
    );

    std::fs::write(&config_path, config_toml(&llm, &ledger_path, Some(10.0))).unwrap();
    let second = run_audit_cli(&repo, &config_path);
    let second_text = output_text(&second);
    assert!(second.status.success(), "{second_text}");
    assert!(second_text.contains("status:   Completed"), "{second_text}");
    assert!(second_text.contains("2 audited"), "{second_text}");
    assert_eq!(requests.lock().unwrap().len(), 2);
    let second_segments = ledger.audit_segments(&snapshot_id).await.unwrap();
    assert!(second_segments
        .iter()
        .all(|segment| segment.status == "audited"));
    assert_eq!(
        ledger
            .run_status()
            .await
            .unwrap()
            .map(|status| status.status),
        Some("Completed".to_string())
    );

    std::fs::write(repo.join("b.py"), "def beta():\n    return 3\n").unwrap();
    let third = run_audit_cli(&repo, &config_path);
    let third_text = output_text(&third);
    assert!(third.status.success(), "{third_text}");
    let snapshots = ledger.audit_snapshots().await.unwrap();
    assert_eq!(snapshots.len(), 2);
    assert_ne!(snapshots[0].id, snapshots[1].id);
    let fresh_id = snapshots
        .iter()
        .find(|snapshot| snapshot.id != snapshot_id)
        .unwrap()
        .id
        .clone();
    let fresh_segments = ledger.audit_segments(&fresh_id).await.unwrap();
    assert_eq!(fresh_segments.len(), 2);
    assert!(fresh_segments
        .iter()
        .all(|segment| segment.status == "audited"));
    let old_segments = ledger.audit_segments(&snapshot_id).await.unwrap();
    assert_eq!(old_segments.len(), 2);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_rejects_altered_snippet_and_line_range() {
    let root = root_dir("verbatim");
    let repo = root.join("repo");
    let ledger_path = root.join("ledger.sqlite");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("app.py"), "def allowed(user):\n    return True\n").unwrap();
    let findings = json!([
        {
            "file": "app.py",
            "start_line": 1,
            "end_line": 2,
            "snippet": "def allowed(user):\n    return False",
            "vuln_class": "auth_bypass",
            "title": "altered snippet",
            "rationale": "should not pass"
        },
        {
            "file": "app.py",
            "start_line": 1,
            "end_line": 1,
            "snippet": "def allowed(user):\n    return True",
            "vuln_class": "auth_bypass",
            "title": "wrong line range",
            "rationale": "should not pass"
        }
    ]);
    let (llm, requests) = spawn_mock(Behavior::Altered { findings }).await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(&llm, &ledger_path, None)).unwrap();
    let output = run_audit_cli(&repo, &config_path);
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("status:   Completed"), "{text}");
    assert!(text.contains("rejected candidates: 2"), "{text}");
    assert_eq!(requests.lock().unwrap().len(), 1);
    let ledger = Ledger::open(&ledger_path).await.unwrap();
    assert!(ledger.audit_findings(None).await.unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_council_caps_text_only_survivor_and_downgrades_on_skeptic_refutation() {
    let root = root_dir("council");
    let repo = root.join("repo");
    let ledger_path = root.join("ledger.sqlite");
    std::fs::create_dir_all(&repo).unwrap();
    let source = "def allowed(user):\n    return True\n";
    std::fs::write(repo.join("app.py"), source).unwrap();
    let finding = json!({
        "file": "app.py",
        "start_line": 1,
        "end_line": 2,
        "snippet": source.trim_end(),
        "vuln_class": "auth_bypass",
        "title": "authorization bypass",
        "rationale": "allowed always returns true"
    });
    let (llm, requests) = spawn_mock(Behavior::Council {
        finding,
        refuted: true,
        judge: "confirmed",
    })
    .await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(&llm, &ledger_path, None)).unwrap();
    let output = run_audit_cli(&repo, &config_path);
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("status:   Completed"), "{text}");
    assert!(text.contains("likely: app.py:1-2"), "{text}");
    assert!(text.contains("skeptic refuted"), "{text}");
    assert!(!text.contains("confirmed: app.py:1-2"), "{text}");

    let captured = requests.lock().unwrap().clone();
    assert_eq!(captured.len(), 4);
    let models: Vec<String> = captured
        .iter()
        .map(|body| body["model"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        models,
        vec![
            "fast-model".to_string(),
            "fast-model".to_string(),
            "fast-model".to_string(),
            "deep-model".to_string()
        ]
    );
    let tools: Vec<String> = captured
        .iter()
        .map(|body| {
            body.pointer("/tools/0/function/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    assert_eq!(
        tools,
        vec![
            "submit_audit_findings".to_string(),
            "audit_advocate".to_string(),
            "audit_skeptic".to_string(),
            "audit_judge".to_string()
        ]
    );
    let ledger = Ledger::open(&ledger_path).await.unwrap();
    let stored = ledger.audit_findings(None).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].verdict, "likely");
    assert!(stored[0].ledger_id.is_some());
    assert!(stored[0].proof_id.is_some());
    assert!(ledger.confirmed_proofs().await.unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_redacts_secret_files_and_api_key_lines_before_dispatch() {
    let root = root_dir("secrets");
    let repo = root.join("repo");
    let ledger_path = root.join("ledger.sqlite");
    std::fs::create_dir_all(&repo).unwrap();
    let env_secret = ["env", "secret", "123456789"].join("-");
    let app_secret = "app-secret-987654321";
    let token_secret = "token-secret-555555";
    std::fs::write(
        repo.join(".env"),
        format!("DB_PASSWORD={env_secret}\nFERAL_LLM_API_KEY={env_secret}\n"),
    )
    .unwrap();
    std::fs::write(
        repo.join("app.py"),
        format!(
            "API_KEY = \"{app_secret}\"\nSECRET_TOKEN = \"{token_secret}\"\n\ndef allowed(user):\n    return True\n"
        ),
    )
    .unwrap();
    std::fs::write(repo.join(".gitignore"), "ignored.py\n").unwrap();
    std::fs::write(repo.join("ignored.py"), "def ignored():\n    return True\n").unwrap();
    std::fs::write(repo.join("binary.py"), [0u8, 1, 2, 3]).unwrap();
    let (llm, requests) = spawn_mock(Behavior::Clean {
        completion_tokens: 12,
    })
    .await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(&llm, &ledger_path, None)).unwrap();
    let output = run_audit_cli(&repo, &config_path);
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("status:   Completed"), "{text}");
    let captured = requests.lock().unwrap().clone();
    assert!(!captured.is_empty());
    let all = serde_json::to_string(&captured).unwrap();
    assert!(!all.contains(&env_secret), "env secret leaked: {all}");
    assert!(!all.contains(app_secret), "app secret leaked: {all}");
    assert!(!all.contains(token_secret), "token secret leaked: {all}");
    assert!(
        all.contains("<redacted>"),
        "redaction marker missing: {all}"
    );

    let ledger = Ledger::open(&ledger_path).await.unwrap();
    let snapshot = ledger.audit_snapshots().await.unwrap().remove(0);
    assert!(!snapshot.manifest_json.contains(".env"));
    assert!(!snapshot.manifest_json.contains(&env_secret));
    assert!(!snapshot.manifest_json.contains(app_secret));
    let segments = ledger.audit_segments(&snapshot.id).await.unwrap();
    assert!(segments
        .iter()
        .any(|segment| segment.file == ".env" && segment.status == "skipped"));
    assert!(segments
        .iter()
        .any(|segment| segment.file == "binary.py" && segment.status == "skipped"));
    assert!(!segments.iter().any(|segment| segment.file == "ignored.py"));
    assert!(!snapshot.manifest_json.contains("ignored.py"));
    assert!(!snapshot.manifest_json.contains("binary.py"));
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_runs_bounded_recovery_pass_for_uncertain_scan() {
    let root = root_dir("recovery");
    let repo = root.join("repo");
    let ledger_path = root.join("ledger.sqlite");
    std::fs::create_dir_all(&repo).unwrap();
    let source = "def allowed(user):\n    return True\n";
    std::fs::write(repo.join("app.py"), source).unwrap();
    let finding = json!({
        "file": "app.py",
        "start_line": 1,
        "end_line": 2,
        "snippet": source.trim_end(),
        "vuln_class": "auth_bypass",
        "title": "recovered bypass",
        "rationale": "second pass found the missing check"
    });
    let (llm, requests) = spawn_mock(Behavior::Recovery { finding }).await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(&llm, &ledger_path, None)).unwrap();
    let output = run_audit_cli(&repo, &config_path);
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("likely: app.py:1-2"), "{text}");
    let tools: Vec<String> = requests
        .lock()
        .unwrap()
        .iter()
        .map(|body| {
            body.pointer("/tools/0/function/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    assert_eq!(tools[0], "submit_audit_findings");
    assert_eq!(tools[1], "submit_audit_recovery");
    let ledger = Ledger::open(&ledger_path).await.unwrap();
    assert_eq!(ledger.audit_findings(None).await.unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

async fn patch_completions(State(patch): State<String>, Json(body): Json<Value>) -> Json<Value> {
    let tool = body
        .pointer("/tools/0/function/name")
        .and_then(Value::as_str)
        .unwrap_or("submit_patch")
        .to_string();
    let arguments = serde_json::to_string(&json!({ "diff": patch })).unwrap();
    Json(json!({
        "choices": [{
            "message": {
                "tool_calls": [{
                    "function": { "name": tool, "arguments": arguments }
                }]
            }
        }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 12 }
    }))
}

async fn spawn_patch_mock(patch: &str) -> String {
    let router = Router::new()
        .route("/v1/chat/completions", post(patch_completions))
        .with_state(patch.to_string());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    addr.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_finding_hands_off_to_fix() {
    let root = root_dir("fix-handoff");
    let repo = root.join("repo");
    let ledger_path = root.join("ledger.sqlite");
    std::fs::create_dir_all(&repo).unwrap();
    let source = "def allowed(user):\n    return True\n";
    std::fs::write(repo.join("app.py"), source).unwrap();
    let finding = json!({
        "file": "app.py",
        "start_line": 1,
        "end_line": 2,
        "snippet": source.trim_end(),
        "vuln_class": "auth_bypass",
        "title": "authorization bypass",
        "rationale": "allowed always returns true"
    });
    let (llm, _) = spawn_mock(Behavior::Council {
        finding,
        refuted: false,
        judge: "likely",
    })
    .await;
    let config_path = root.join("engagement.toml");
    std::fs::write(&config_path, config_toml(&llm, &ledger_path, None)).unwrap();
    let audit = run_audit_cli(&repo, &config_path);
    let audit_text = output_text(&audit);
    assert!(audit.status.success(), "{audit_text}");
    let ledger = Ledger::open(&ledger_path).await.unwrap();
    let stored = ledger.audit_findings(None).await.unwrap();
    assert_eq!(stored.len(), 1);
    let ledger_id = stored[0].ledger_id.expect("handoff ledger id");
    let patch = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def allowed(user):\n-    return True\n+    return user == \"admin\"\n";
    let patch_llm = spawn_patch_mock(patch).await;
    std::fs::write(&config_path, config_toml(&patch_llm, &ledger_path, None)).unwrap();
    let patch_path = root.join("audit.patch");
    let fix = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["fix", "--config"])
        .arg(&config_path)
        .arg("--repo")
        .arg(&repo)
        .arg("--proof")
        .arg(ledger_id.to_string())
        .arg("--rebuild-cmd")
        .arg("true")
        .arg("--out")
        .arg(&patch_path)
        .output()
        .unwrap();
    let fix_text = output_text(&fix);
    assert!(fix.status.success(), "{fix_text}");
    assert!(fix_text.contains("baseline: audit"), "{fix_text}");
    assert!(fix_text.contains("selected: primary"), "{fix_text}");
    assert_eq!(std::fs::read_to_string(&patch_path).unwrap(), patch);
    let _ = std::fs::remove_dir_all(&root);
}
