use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_adapters_semgrep::SemgrepTool;
use harness_core::tool::{SecurityTool, ToolError, ToolTask, VulnClass};

fn temp_dir(label: &str) -> std::path::PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("harness-{label}-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[tokio::test]
async fn runs_scan_and_parses_json_results() {
    let dir = temp_dir("semgrep-stub");
    let args_file = dir.join("args.txt");
    let script = dir.join("semgrep");
    let source = dir.join("app.py");
    std::fs::write(&source, "print('hi')\n").expect("source");

    let document = r#"{"results":[{"check_id":"harness.rule","path":"app.py","start":{"line":1},"extra":{"message":"m","severity":"ERROR","metadata":{"category":"security","cwe":["CWE-78: command injection"]}}}],"errors":[]}"#;
    let body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat <<'JSON'\n{document}\nJSON\n",
        args_file.display()
    );
    std::fs::write(&script, body).expect("stub script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let tool = SemgrepTool::new()
        .with_binary(&script)
        .with_config(dir.join("rules").to_string_lossy().to_string());
    let output = tool
        .invoke(ToolTask::new(
            source.to_string_lossy(),
            VulnClass::Other,
            "static source analysis",
        ))
        .await
        .expect("invoke");

    assert_eq!(output.findings.len(), 1);
    assert_eq!(output.findings[0].vuln_class, VulnClass::Rce);
    assert!(output.findings[0].location.starts_with("app.py:1#semgrep:"));

    let args = std::fs::read_to_string(&args_file).expect("args file");
    assert!(args.contains("scan"));
    assert!(args.contains("--json"));
    assert!(args.contains("app.py"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn missing_binary_is_reported_as_unavailable() {
    let tool = SemgrepTool::new().with_binary("/nonexistent/semgrep-does-not-exist");
    let err = tool
        .invoke(ToolTask::new(
            "/tmp",
            VulnClass::Other,
            "static source analysis",
        ))
        .await
        .expect_err("must fail");
    assert!(matches!(err, ToolError::Unavailable(_)));
}

#[tokio::test]
async fn a_missing_target_path_is_an_execution_error() {
    let tool = SemgrepTool::new();
    let err = tool
        .invoke(ToolTask::new(
            "/nonexistent/source-tree",
            VulnClass::Other,
            "static source analysis",
        ))
        .await
        .expect_err("must fail");
    assert!(matches!(err, ToolError::Execution(_)));
}
