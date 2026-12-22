use std::path::PathBuf;
use std::process::Command;

use feral_core::ledger::{AttemptResult, Ledger, LedgerEntry, LlmSpendRecord, ProofRecord};
use feral_core::planner::LlmUsage;
use feral_core::tool::VulnClass;

struct Sandbox {
    root: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn sandbox() -> Sandbox {
    let root = std::env::temp_dir().join(format!("feral-poc-cli-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("temp dir");
    Sandbox { root }
}

fn python() -> Option<&'static str> {
    ["python3", "python"]
        .into_iter()
        .find(|name| Command::new(name).arg("--version").output().is_ok())
}

fn config(root: &std::path::Path, ledger: &std::path::Path) -> PathBuf {
    let raw = format!(
        r#"name = "poc-export"

[scope]
targets = ["http://127.0.0.1:3000"]

[planner]
backend = "mock"

[tools]
enabled = ["mock"]

[budget]
max_cost_usd = 2.0
warn_at_ratio = 0.5

[ledger]
path = "{}"
"#,
        ledger.display()
    );
    let path = root.join("engagement.toml");
    std::fs::write(&path, raw).expect("config");
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_export_emits_redacted_valid_poc_bundle() {
    let sandbox = sandbox();
    let ledger_path = sandbox.root.join("ledger.sqlite");
    let ledger = Ledger::open(&ledger_path).await.expect("ledger");
    let entry = LedgerEntry::new(
        "GET http://127.0.0.1:3000/api/v1/orders/2",
        VulnClass::Idor,
        "cross-account order read Authorization: Bearer technique-secret",
        "agent-1",
        AttemptResult::Confirmed,
        42,
    );
    ledger.record(&entry).await.expect("entry");
    let curl = "curl -i -sS -X GET 'http://127.0.0.1:3000/api/v1/orders/2' -H 'Authorization: Bearer raw-bearer-secret' -H 'Cookie: sid=raw-cookie-secret; csrf=raw-csrf' -H 'X-User: 1'";
    let proof = ProofRecord::new(
        entry.id,
        AttemptResult::Confirmed,
        Some("data_leak".to_string()),
        "cross-account read exposed u2@example.test with Authorization: Bearer evidence-secret and Cookie: sid=evidence-cookie",
        vec![format!("Replay: {curl}")],
    )
    .with_curl(curl);
    ledger.record_proof(&proof).await.expect("proof");
    let config_path = config(&sandbox.root, &ledger_path);
    let export_dir = sandbox.root.join("poc");
    let report_path = sandbox.root.join("report.md");
    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["report", "--config"])
        .arg(&config_path)
        .arg("--out")
        .arg(&report_path)
        .arg("--export-poc")
        .arg(&export_dir)
        .output()
        .expect("run report");
    assert!(
        output.status.success(),
        "report failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let bundle_dir = export_dir.join(proof.id.to_string());
    let repro_sh_path = bundle_dir.join("repro.sh");
    let repro_py_path = bundle_dir.join("repro.py");
    let handoff_path = bundle_dir.join("agent-handoff.md");
    let repro_sh = std::fs::read_to_string(&repro_sh_path).expect("repro.sh");
    let repro_py = std::fs::read_to_string(&repro_py_path).expect("repro.py");
    let handoff = std::fs::read_to_string(&handoff_path).expect("agent-handoff.md");

    for script in [&repro_sh, &repro_py] {
        assert!(script.contains("TARGET_BASE_URL"), "{script}");
        assert!(script.contains("FERAL_TOKEN_A"), "{script}");
        for secret in [
            "raw-bearer-secret",
            "raw-cookie-secret",
            "raw-csrf",
            "evidence-secret",
            "evidence-cookie",
            "technique-secret",
        ] {
            assert!(!script.contains(secret), "script leaked {secret}: {script}");
        }
    }
    assert!(repro_sh.contains("$TARGET_BASE_URL"), "{repro_sh}");
    assert!(repro_sh.contains("$FERAL_TOKEN_A"), "{repro_sh}");
    assert!(repro_py.contains("$TARGET_BASE_URL"), "{repro_py}");
    assert!(repro_py.contains("$FERAL_TOKEN_A"), "{repro_py}");
    assert!(repro_sh.contains("/api/v1/orders/2"), "{repro_sh}");
    assert!(!repro_sh.contains("http://127.0.0.1:3000"), "{repro_sh}");
    assert!(!repro_py.contains("http://127.0.0.1:3000"), "{repro_py}");

    for section in [
        "Root cause summary",
        "Exact proof verdict",
        "Diff summary",
        "Affected endpoint/file/line",
        "Suggested fix",
        "feral replay",
        "feral fix",
        "Confirmed",
        "data_leak",
        "feral retest --proof",
    ] {
        assert!(
            handoff.contains(section),
            "handoff missing {section}: {handoff}"
        );
    }
    assert!(handoff.contains(&proof.id.to_string()), "{handoff}");
    assert!(handoff.contains("/api/v1/orders/2"), "{handoff}");
    for secret in [
        "raw-bearer-secret",
        "raw-cookie-secret",
        "raw-csrf",
        "evidence-secret",
        "evidence-cookie",
        "technique-secret",
    ] {
        assert!(
            !handoff.contains(secret),
            "handoff leaked {secret}: {handoff}"
        );
    }

    let shell = Command::new("sh")
        .arg("-n")
        .arg(&repro_sh_path)
        .output()
        .expect("sh -n");
    assert!(
        shell.status.success(),
        "sh -n failed: {}",
        String::from_utf8_lossy(&shell.stderr)
    );
    if let Some(python) = python() {
        let compile = Command::new(python)
            .args(["-m", "py_compile"])
            .arg(&repro_py_path)
            .output()
            .expect("py_compile");
        assert!(
            compile.status.success(),
            "py_compile failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_surfaces_spent_remaining_and_phase_breakdown() {
    let sandbox = sandbox();
    let ledger_path = sandbox.root.join("ledger.sqlite");
    let ledger = Ledger::open(&ledger_path).await.expect("ledger");
    ledger
        .record_llm_spend(&LlmSpendRecord::new(
            "planner",
            "mock",
            "priced-model",
            LlmUsage {
                input_tokens: 1000,
                output_tokens: 200,
                cached_input_tokens: 100,
            },
            0.75,
            12,
        ))
        .await
        .expect("planner spend");
    ledger
        .record_llm_spend(&LlmSpendRecord::new(
            "triage",
            "mock",
            "priced-model",
            LlmUsage {
                input_tokens: 500,
                output_tokens: 100,
                cached_input_tokens: 50,
            },
            0.25,
            5,
        ))
        .await
        .expect("triage spend");
    ledger
        .record_run_status("Completed", "within budget")
        .await
        .expect("status");
    let config_path = config(&sandbox.root, &ledger_path);
    let json_out = sandbox.root.join("report.json");
    let markdown_out = sandbox.root.join("report.md");
    for (format, out) in [("json", &json_out), ("markdown", &markdown_out)] {
        let output = Command::new(env!("CARGO_BIN_EXE_feral"))
            .args(["report", "--config"])
            .arg(&config_path)
            .arg("--format")
            .arg(format)
            .arg("--out")
            .arg(out)
            .output()
            .expect("run report");
        assert!(
            output.status.success(),
            "report failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_out).expect("json report"))
            .expect("parse json report");
    assert_eq!(document["summary"]["spent_usd"], 1.0);
    assert_eq!(document["summary"]["remaining_usd"], 1.0);
    assert_eq!(document["summary"]["max_cost_usd"], 2.0);
    assert_eq!(document["summary"]["cost_by_phase"]["planner"], 0.75);
    assert_eq!(document["summary"]["cost_by_phase"]["triage"], 0.25);
    assert_eq!(
        document["summary"]["spend"]["by_phase"]["planner"]["spent_usd"],
        0.75
    );
    assert_eq!(
        document["summary"]["spend"]["by_phase"]["triage"]["spent_usd"],
        0.25
    );
    assert_eq!(document["summary"]["spend"]["cached_input_tokens"], 150);
    let markdown = std::fs::read_to_string(&markdown_out).expect("markdown report");
    assert!(markdown.contains("## LLM spend"), "{markdown}");
    assert!(markdown.contains("$1.000000"), "{markdown}");
    assert!(markdown.contains("$2.000000"), "{markdown}");
    assert!(
        markdown.contains("| planner | 1 | 1000 | 200 | 100 | $0.750000 |"),
        "{markdown}"
    );
    assert!(
        markdown.contains("| triage | 1 | 500 | 100 | 50 | $0.250000 |"),
        "{markdown}"
    );
    let _ = ledger_path;
}
