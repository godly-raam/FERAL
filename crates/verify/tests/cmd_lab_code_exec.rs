use std::path::Path;
use std::time::Duration;

use harness_core::tool::VulnClass;
use harness_verify::{Candidate, CodeExecVerifier, ProofKind, Sandbox, Verdict, Verifier};

const IMAGE: &str = "harness-cmd-lab:v1";

fn candidate(location: &str, technique: &str) -> Candidate {
    Candidate {
        target: "http://127.0.0.1:8080".to_string(),
        location: location.to_string(),
        class: VulnClass::Rce,
        technique: technique.to_string(),
        request: None,
    }
}

fn build_lab_image() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cmd_lab");
    let status = std::process::Command::new("docker")
        .args(["build", "-q", "-t", IMAGE])
        .arg(&fixture)
        .status()
        .expect("docker build for the command-injection lab");
    assert!(status.success(), "lab image build failed");
}

#[tokio::test]
async fn confirms_command_execution_on_the_vulnerable_route_and_discards_the_sanitised_one() {
    build_lab_image();

    let sandbox = Sandbox::connect(IMAGE, 8080, Duration::from_secs(60))
        .await
        .expect("docker socket");
    let target = sandbox.spawn().await.expect("start isolated lab target");
    let verifier = CodeExecVerifier::new();
    let context = target.context();

    // Positive: /run passes the parameter to a shell, so the injected payload
    // fires an out-of-band callback from inside the container.
    let positive = candidate(
        "/run?cmd=localhost",
        "append a shell command to the ping parameter",
    );
    match verifier
        .verify(&context, &positive)
        .await
        .expect("verify")
        .expect("rce is supported")
    {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::CodeExec);
            assert!(proof.evidence.contains("command injection"));
            assert!(proof.evidence.contains("control token"));
            assert!(proof.reproducible_steps.len() >= 5);
        }
        Verdict::Discarded { reason } => panic!("expected confirmation, got: {reason}"),
    }

    // Negative: the sanitised equivalent drops the parameter, so no callback
    // can arrive even though the request succeeds.
    let negative = candidate(
        "/safe?cmd=localhost",
        "scanner flagged a sanitised command wrapper",
    );
    let verdict = verifier
        .verify(&context, &negative)
        .await
        .expect("verify")
        .expect("rce is supported");
    assert!(
        matches!(verdict, Verdict::Discarded { .. }),
        "sanitised route must be discarded, got {verdict:?}"
    );

    target.stop().await.expect("cleanup");
}
