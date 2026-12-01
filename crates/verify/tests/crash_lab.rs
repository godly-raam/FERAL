use std::path::Path;
use std::time::Duration;

use harness_core::tool::VulnClass;
use harness_verify::{Candidate, CrashVerifier, ProofKind, TargetContext, Verdict, Verifier};

const IMAGE: &str = "harness-crash-lab:v1";

fn candidate(location: &str, technique: &str) -> Candidate {
    Candidate {
        target: "sample".to_string(),
        location: location.to_string(),
        class: VulnClass::Rce,
        technique: technique.to_string(),
    }
}

fn build_lab_image() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crash_lab");
    let status = std::process::Command::new("docker")
        .args(["build", "-q", "-t", IMAGE])
        .arg(&fixture)
        .status()
        .expect("docker build for the crash lab");
    assert!(status.success(), "crash lab image build failed");
}

#[tokio::test]
async fn recrashes_the_vulnerable_sample_and_discards_the_sanitised_one() {
    build_lab_image();
    let context = TargetContext::new("", None);

    let vuln = CrashVerifier::new(IMAGE, "/vuln").with_timeout(Duration::from_secs(60));
    let location = "sample:import/strcpy";
    assert!(vuln.applies(&candidate(location, "unbounded strcpy")));

    match vuln
        .verify(&context, &candidate(location, "unbounded strcpy"))
        .await
        .expect("verify")
        .expect("rce is supported")
    {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::CodeExec);
            assert!(proof.evidence.contains("AddressSanitizer"));
            assert!(proof.evidence.contains("stack-buffer-overflow"));
            assert!(proof.evidence.contains("byte argument"));
            assert!(proof.reproducible_steps.len() >= 4);
        }
        Verdict::Discarded { reason } => panic!("expected a crash confirmation, got: {reason}"),
    }

    // The bounded equivalent must never confirm, even though it accepts the
    // same input.
    let safe = CrashVerifier::new(IMAGE, "/safe").with_timeout(Duration::from_secs(60));
    let verdict = safe
        .verify(&context, &candidate(location, "bounded strncpy"))
        .await
        .expect("verify")
        .expect("rce is supported");
    assert!(
        matches!(verdict, Verdict::Discarded { .. }),
        "sanitised sample must be discarded, got {verdict:?}"
    );
}
