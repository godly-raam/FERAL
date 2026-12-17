use std::path::PathBuf;

use harness_core::ledger::{Ledger, LlmTrace};

fn state_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!("feral-replay-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("temp state");
    root
}

#[tokio::test]
async fn replay_prints_redacted_llm_trace_timeline() {
    let root = state_root();
    let ledger = Ledger::open(root.join("ledger.sqlite"))
        .await
        .expect("ledger");
    let trace = LlmTrace::new(
        1,
        "CreativeExplorer",
        "stub-model",
        "system prompt with Authorization: Bearer top-secret-bearer",
        r#"{"hypotheses":[]} with token=secret-value"#,
        true,
        21,
        13,
        44,
    );
    ledger.record_llm_trace(&trace).await.expect("record trace");

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["replay", "--state"])
        .arg(&root)
        .output()
        .await
        .expect("run replay");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(output.status.success(), "replay failed: {stderr}");
    assert!(
        stdout.contains("decision trace timeline (1 traces)"),
        "{stdout}"
    );
    assert!(stdout.contains("subagent=CreativeExplorer"), "{stdout}");
    assert!(stdout.contains("model=stub-model"), "{stdout}");
    assert!(stdout.contains("<redacted>"), "{stdout}");
    assert!(stdout.contains("<redacted-jwt>") || !stdout.contains("token=secret-value"));
    assert!(!stdout.contains("top-secret-bearer"), "{stdout}");
    assert!(!stdout.contains("secret-value"), "{stdout}");
    let _ = std::fs::remove_dir_all(&root);
}
