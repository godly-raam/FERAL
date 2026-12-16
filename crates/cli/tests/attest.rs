use std::path::{Path, PathBuf};
use std::process::Command;

use harness_core::ledger::{AttemptResult, Ledger, LedgerEntry};
use harness_core::tool::VulnClass;
use serde_json::Value;
use uuid::Uuid;

struct Sandbox {
    root: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn sandbox() -> Sandbox {
    let root = std::env::temp_dir().join(format!("feral-attest-cli-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("temp dir");
    Sandbox { root }
}

fn config(root: &Path) -> PathBuf {
    let raw = r#"
name = "attest-cli"

[scope]
targets = ["http://127.0.0.1:3000"]
expires_at = "2030-01-01T00:00:00Z"
allowed_classes = ["idor"]

[planner]
backend = "mock"

[tools]
enabled = ["mock"]

[ledger]
path = "ledger.sqlite"
"#;
    let path = root.join("engagement.toml");
    std::fs::write(&path, raw).expect("config");
    path
}

#[tokio::test]
async fn attest_generates_a_receipt_that_verify_accepts_and_mutations_fail() {
    let sandbox = sandbox();
    let config = config(&sandbox.root);
    let state = sandbox.root.join("state");
    std::fs::create_dir_all(&state).expect("state");

    let ledger = Ledger::open(state.join("ledger.sqlite"))
        .await
        .expect("ledger");
    ledger
        .record(&LedgerEntry::new(
            "http://127.0.0.1:3000/api/users/2",
            VulnClass::Idor,
            "cross-account read",
            "agent-1",
            AttemptResult::Confirmed,
            42,
        ))
        .await
        .expect("record");
    drop(ledger);

    let out = sandbox.root.join("attestation.json");
    let generated = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args([
            "attest",
            "--config",
            config.to_str().expect("config path"),
            "--state",
            state.to_str().expect("state path"),
            "--out",
            out.to_str().expect("out path"),
        ])
        .output()
        .expect("run attest");
    assert!(
        generated.status.success(),
        "attest failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );

    let untouched = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["attest", "--verify", out.to_str().expect("out path")])
        .output()
        .expect("run verify");
    assert!(
        untouched.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&untouched.stderr)
    );

    let receipt: Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("receipt")).expect("json");
    assert_eq!(receipt["schema_version"], "feral.attestation.v1");
    assert_eq!(receipt["verdict_summary"]["confirmed"], 1);

    let mut verdict = receipt.clone();
    verdict["verdict_summary"]["confirmed"] = serde_json::json!(99);
    let verdict_path = sandbox.root.join("mutated-verdict.json");
    std::fs::write(
        &verdict_path,
        serde_json::to_string_pretty(&verdict).expect("json"),
    )
    .expect("write");
    let failed = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["attest", "--verify", verdict_path.to_str().expect("path")])
        .output()
        .expect("run verify");
    assert!(!failed.status.success(), "mutated verdict must not verify");

    let mut scope = receipt;
    scope["engagement_manifest_sha256"] = serde_json::json!("0".repeat(64));
    let scope_path = sandbox.root.join("mutated-scope.json");
    std::fs::write(
        &scope_path,
        serde_json::to_string_pretty(&scope).expect("json"),
    )
    .expect("write");
    let failed = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["attest", "--verify", scope_path.to_str().expect("path")])
        .output()
        .expect("run verify");
    assert!(!failed.status.success(), "mutated scope must not verify");
}

#[tokio::test]
async fn attest_includes_device_action_count_and_verifies() {
    let sandbox = sandbox();
    let config = config(&sandbox.root);
    let state = sandbox.root.join("state");
    std::fs::create_dir_all(&state).expect("state");
    let ledger = Ledger::open(state.join("ledger.sqlite"))
        .await
        .expect("ledger");
    ledger
        .record_device_action(
            "sh",
            &["-c".to_string(), "printf ok".to_string()],
            Some(0),
            "abc",
        )
        .await
        .expect("device action");
    drop(ledger);
    let out = sandbox.root.join("attestation.json");
    let generated = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args([
            "attest",
            "--config",
            config.to_str().expect("config path"),
            "--state",
            state.to_str().expect("state path"),
            "--out",
            out.to_str().expect("out path"),
        ])
        .output()
        .expect("run attest");
    assert!(
        generated.status.success(),
        "attest failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let receipt: Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("receipt")).expect("json");
    assert_eq!(receipt["device_action_count"], 1);
    let verified = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["attest", "--verify", out.to_str().expect("out path")])
        .output()
        .expect("run verify");
    assert!(verified.status.success());
}
