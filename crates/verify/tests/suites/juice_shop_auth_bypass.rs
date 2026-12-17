use crate::support;

use std::time::Duration;

use harness_verify::AuthContext;

use harness_core::tool::VulnClass;
use harness_verify::{AuthBypassVerifier, Candidate, ProofKind, Sandbox, Verdict, Verifier};

fn candidate(location: &str, technique: &str) -> Candidate {
    Candidate {
        target: "http://127.0.0.1:3000".to_string(),
        location: location.to_string(),
        class: VulnClass::AuthBypass,
        technique: technique.to_string(),
        request: None,
        setup: None,
    }
}

#[tokio::test]
async fn confirms_the_admin_directory_read_and_discards_a_protected_endpoint() {
    let sandbox = Sandbox::connect(
        "bkimminich/juice-shop:v17.1.1",
        3000,
        Duration::from_secs(120),
    )
    .await
    .expect("docker socket");
    let target = sandbox.spawn().await.expect("start isolated juice shop");
    let verifier = AuthBypassVerifier::new();
    let context = target
        .context()
        .with_auth(AuthContext::from_config(&support::juice_shop_auth()).expect("auth roles"))
        .authenticate()
        .await
        .expect("login flows");

    let positive = candidate(
        "/api/Users",
        "call the admin account directory with a low-privilege session",
    );
    match verifier
        .verify(&context, &positive)
        .await
        .expect("verify")
        .expect("auth_bypass is supported")
    {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::AuthBypass);
            assert!(proof.evidence.contains("vertical privilege bypass"));
            assert!(proof.evidence.contains("HTTP 401"));
            assert!(proof.evidence.contains("HTTP 200"));
            assert!(proof.reproducible_steps.len() >= 5);
            assert!(!proof.evidence.contains("admin@juice-sh.op"));
        }
        Verdict::Rejected { reason } => panic!("expected confirmation, got: {reason}"),
        other => panic!("unexpected verdict: {other:?}"),
    }

    let negative = candidate(
        "/api/SecurityAnswers",
        "scanner guessed that security answers are exposed to customers",
    );
    let verdict = verifier
        .verify(&context, &negative)
        .await
        .expect("verify")
        .expect("auth_bypass is supported");
    assert!(
        matches!(verdict, Verdict::Rejected { .. }),
        "correctly protected endpoint must be discarded, got {verdict:?}"
    );

    target.stop().await.expect("cleanup");
}
