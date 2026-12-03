use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_adapters_nuclei::NucleiTool;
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
async fn runs_the_binary_and_parses_its_jsonl() {
    let dir = temp_dir("nuclei-stub");
    let args_file = dir.join("args.txt");
    let script = dir.join("nuclei");

    let body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' '{{\"template-id\":\"stub-metrics\",\"info\":{{\"name\":\"Stub metrics\",\"severity\":\"medium\",\"tags\":[\"exposure\"]}},\"matched-at\":\"http://127.0.0.1:3000/metrics\",\"host\":\"127.0.0.1\"}}'\n",
        args_file.display()
    );
    std::fs::write(&script, body).expect("stub script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let tool = NucleiTool::new().with_binary(&script);
    // ETXTBSY is a transient Linux race when a freshly written script is
    // exec'd from a multi-threaded test process; retry instead of flaking.
    let mut attempt = 0;
    let output = loop {
        match tool
            .invoke(ToolTask::new(
                "http://127.0.0.1:3000",
                VulnClass::Recon,
                "stub scan",
            ))
            .await
        {
            Ok(output) => break output,
            Err(ToolError::Unavailable(reason))
                if reason.contains("Text file busy") && attempt < 5 =>
            {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(err) => panic!("invoke: {err}"),
        }
    };

    assert_eq!(output.findings.len(), 1);
    assert_eq!(output.findings[0].vuln_class, VulnClass::InfoDisclosure);

    let args = std::fs::read_to_string(&args_file).expect("args file");
    assert!(args.contains("-jsonl"));
    assert!(args.contains("-ni"), "interactsh must stay disabled");
    assert!(args.contains("-duc"), "update check must stay disabled");
    assert!(args.contains("http://127.0.0.1:3000"));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn missing_binary_is_reported_as_unavailable() {
    let tool = NucleiTool::new().with_binary("/nonexistent/nuclei-does-not-exist");
    let err = tool
        .invoke(ToolTask::new(
            "http://127.0.0.1:3000",
            VulnClass::Recon,
            "stub scan",
        ))
        .await
        .expect_err("must fail");

    assert!(matches!(err, ToolError::Unavailable(_)));
}
