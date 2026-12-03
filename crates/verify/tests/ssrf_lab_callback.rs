use std::path::Path;
use std::time::Duration;

use harness_core::tool::VulnClass;
use harness_verify::{CallbackVerifier, Candidate, ProofKind, Sandbox, Verdict, Verifier};

const IMAGE: &str = "harness-ssrf-lab:v1";

fn candidate(location: &str, technique: &str) -> Candidate {
    Candidate {
        target: "http://127.0.0.1:8080".to_string(),
        location: location.to_string(),
        class: VulnClass::Ssrf,
        technique: technique.to_string(),
        request: None,
    }
}

fn build_lab_image() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ssrf_lab");
    let status = std::process::Command::new("docker")
        .args(["build", "-q", "-t", IMAGE])
        .arg(&fixture)
        .status()
        .expect("docker build for the SSRF lab");
    assert!(status.success(), "lab image build failed");
}

#[tokio::test]
async fn confirms_a_server_side_fetch_and_discards_a_route_that_never_fetches() {
    build_lab_image();

    let sandbox = Sandbox::connect(IMAGE, 8080, Duration::from_secs(60))
        .await
        .expect("docker socket");
    let target = sandbox.spawn().await.expect("start isolated lab target");
    let verifier = CallbackVerifier::new();
    let context = target.context();

    // Positive: /fetch retrieves the caller-supplied URL server-side, so this
    // run's unique callback token arrives at the verifier.
    let positive = candidate(
        r#"POST /fetch {"target":"{callback}"}"#,
        "point an import-from-link feature at a callback listener",
    );
    match verifier
        .verify(&context, &positive)
        .await
        .expect("verify")
        .expect("ssrf is supported")
    {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::Callback);
            assert!(proof.evidence.contains("out-of-band callback"));
            assert!(proof.evidence.contains("control token"));
            assert!(proof.reproducible_steps.len() >= 4);
        }
        Verdict::Discarded { reason } => panic!("expected callback confirmation, got: {reason}"),
    }

    // Negative: the same callback URL reaches a route that accepts the
    // parameter but never fetches it. No callback means no proof.
    let negative = candidate(
        "GET /safe?url={callback}",
        "scanner guessed a fetch that the handler never performs",
    );
    let verdict = verifier
        .verify(&context, &negative)
        .await
        .expect("verify")
        .expect("ssrf is supported");
    assert!(
        matches!(verdict, Verdict::Discarded { .. }),
        "non-fetching route must be discarded, got {verdict:?}"
    );

    target.stop().await.expect("cleanup");
}
