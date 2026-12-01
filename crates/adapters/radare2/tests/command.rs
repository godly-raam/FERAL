use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_adapters_radare2::Radare2Tool;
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
async fn runs_analysis_and_parses_the_json_arrays() {
    let dir = temp_dir("r2-stub");
    let args_file = dir.join("args.txt");
    let script = dir.join("r2");
    let sample = dir.join("sample");
    std::fs::write(&sample, b"\x7fELF not really").expect("sample");

    let body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' '[{{\"name\":\"sym.imp.strcpy\",\"plt\":4096}}]'\nprintf '%s\\n' '[{{\"name\":\"main\",\"size\":64}}]'\n",
        args_file.display()
    );
    std::fs::write(&script, body).expect("stub script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let tool = Radare2Tool::new().with_binary(&script);
    let output = tool
        .invoke(ToolTask::new(
            sample.to_string_lossy(),
            VulnClass::Recon,
            "static analysis",
        ))
        .await
        .expect("invoke");

    assert!(output
        .findings
        .iter()
        .any(|finding| finding.vuln_class == VulnClass::Rce
            && finding.location.ends_with("import/strcpy")));

    let args = std::fs::read_to_string(&args_file).expect("args file");
    assert!(args.contains("iij; izzj; aflj"));
    assert!(args.contains("sample"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn missing_binary_is_reported_as_unavailable() {
    let tool = Radare2Tool::new().with_binary("/nonexistent/r2-does-not-exist");
    let err = tool
        .invoke(ToolTask::new(
            "/bin/true",
            VulnClass::Recon,
            "static analysis",
        ))
        .await
        .expect_err("must fail");
    assert!(matches!(err, ToolError::Unavailable(_)));
}

#[tokio::test]
async fn a_missing_target_file_is_an_execution_error() {
    let tool = Radare2Tool::new();
    let err = tool
        .invoke(ToolTask::new(
            "/nonexistent/sample-binary",
            VulnClass::Recon,
            "static analysis",
        ))
        .await
        .expect_err("must fail");
    assert!(matches!(err, ToolError::Execution(_)));
}
