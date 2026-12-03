mod support;

use std::time::Duration;

use harness_verify::AuthContext;

use harness_core::tool::VulnClass;
use harness_verify::{Candidate, IdorVerifier, ProofKind, Sandbox, Verdict, Verifier};

fn candidate(location: &str, technique: &str) -> Candidate {
    Candidate {
        target: "http://127.0.0.1:3000".to_string(),
        location: location.to_string(),
        class: VulnClass::Idor,
        technique: technique.to_string(),
        request: None,
    }
}

#[tokio::test]
async fn confirms_cross_account_basket_and_discards_public_catalog() {
    let sandbox = Sandbox::connect(
        "bkimminich/juice-shop:v17.1.1",
        3000,
        Duration::from_secs(120),
    )
    .await
    .expect("docker socket");
    let target = sandbox.spawn().await.expect("start isolated juice shop");
    let verifier = IdorVerifier::new();
    let context = target
        .context()
        .with_auth(AuthContext::from_config(&support::juice_shop_auth()).expect("auth roles"))
        .authenticate()
        .await
        .expect("login flows");

    // Positive: a cross-account basket read, like the ledger's FoundCandidate.
    let positive = candidate(
        "/rest/basket/7",
        "change the numeric basket id and read another account's basket",
    );
    let verdict = verifier
        .verify(&context, &positive)
        .await
        .expect("verify")
        .expect("idor is supported");

    match verdict {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::DataLeak);
            assert!(proof.evidence.contains("cross-account read"));
            assert!(proof.evidence.contains("own-object control"));
            assert!(proof.reproducible_steps.len() >= 5);
        }
        Verdict::Discarded { reason } => panic!("expected confirmation, discarded: {reason}"),
    }

    // Negative: a noisy scanner hit on a public catalog endpoint. Both accounts
    // see the same public data, so there is no proof of cross-user access.
    let negative = candidate(
        "/api/Products/1",
        "scanner flagged a numeric product endpoint as IDOR",
    );
    let verdict = verifier
        .verify(&context, &negative)
        .await
        .expect("verify")
        .expect("idor is supported");

    assert!(
        matches!(verdict, Verdict::Discarded { .. }),
        "public catalog must be discarded, got {verdict:?}"
    );

    target.stop().await.expect("cleanup");
}
