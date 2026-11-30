use std::time::Duration;

use harness_core::tool::VulnClass;
use harness_verify::{CallbackVerifier, Candidate, ProofKind, Sandbox, Verdict, Verifier};

fn candidate(location: &str, technique: &str) -> Candidate {
    Candidate {
        target: "http://127.0.0.1:3000".to_string(),
        location: location.to_string(),
        class: VulnClass::Ssrf,
        technique: technique.to_string(),
    }
}

#[tokio::test]
async fn confirms_the_image_link_ssrf_and_discards_a_non_fetching_path() {
    let sandbox = Sandbox::connect(
        "bkimminich/juice-shop:latest",
        3000,
        Duration::from_secs(120),
    )
    .await
    .expect("docker socket");
    let target = sandbox.spawn().await.expect("start isolated juice shop");
    let verifier = CallbackVerifier::new();

    // Positive: Juice Shop's image-link sink fetches the URL server-side. The
    // proof requires this run's unique token to arrive at the listener.
    let positive = candidate(
        "/profile/image/url",
        "point the profile image URL at a callback listener",
    );
    let verdict = verifier
        .verify(&target.context(), &positive)
        .await
        .expect("verify")
        .expect("ssrf is supported");

    match verdict {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::Callback);
            assert!(proof.evidence.contains("out-of-band callback"));
            assert!(proof.evidence.contains("control token"));
            assert!(proof.reproducible_steps.len() >= 4);
        }
        Verdict::Discarded { reason } => panic!("expected callback confirmation, got: {reason}"),
    }

    // Negative: a path that never fetches a URL. The same callback URL is sent
    // as a query parameter and must not produce a callback.
    let negative = candidate(
        "/api/Products/1",
        "scanner guessed an SSRF in a product endpoint",
    );
    let verdict = verifier
        .verify(&target.context(), &negative)
        .await
        .expect("verify")
        .expect("ssrf is supported");

    assert!(
        matches!(verdict, Verdict::Discarded { .. }),
        "non-fetching path must be discarded, got {verdict:?}"
    );

    target.stop().await.expect("cleanup");
}
