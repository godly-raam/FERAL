use harness_core::ledger::{AttemptResult, Ledger, LedgerEntry, ProofRecord};
use harness_core::tool::VulnClass;

#[tokio::test]
async fn serves_the_dashboard_and_summary() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let entry = LedgerEntry::new(
        "http://127.0.0.1:3000/rest/basket/7",
        VulnClass::Idor,
        "cross-account basket read",
        "agent-1",
        AttemptResult::Confirmed,
        120,
    );
    ledger.record(&entry).await.expect("record");
    ledger
        .record_proof(&ProofRecord::new(
            entry.id,
            AttemptResult::Confirmed,
            Some("data_leak".to_string()),
            "cross-account read",
            vec!["GET /rest/basket/7".to_string()],
        ))
        .await
        .expect("proof");

    // A replayed-and-rejected candidate: the panel must count it as a false
    // positive rather than leaving the rate blank.
    let noisy = LedgerEntry::new(
        "http://127.0.0.1:3000/api/Products/1",
        VulnClass::Idor,
        "public catalog",
        "agent-1",
        AttemptResult::Discarded,
        0,
    );
    ledger.record(&noisy).await.expect("record noisy");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let app = harness_api::router(ledger);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let base = format!("http://{address}");
    let summary: serde_json::Value = reqwest::get(format!("{base}/api/summary"))
        .await
        .expect("summary")
        .json()
        .await
        .expect("json");
    assert_eq!(summary["confirmed"], 1);
    assert_eq!(summary["discarded"], 1);
    assert_eq!(summary["tokens"], 120);
    assert_eq!(summary["proofs"], 1);
    assert_eq!(summary["verified"], 2);
    assert_eq!(summary["false_positive_rate"], 50.0);
    assert_eq!(summary["pending"], 0);

    let proofs: serde_json::Value = reqwest::get(format!("{base}/api/proofs"))
        .await
        .expect("proofs")
        .json()
        .await
        .expect("json");
    assert_eq!(proofs[0]["kind"], "data_leak");

    let page = reqwest::get(format!("{base}/"))
        .await
        .expect("page")
        .text()
        .await
        .expect("html");
    assert!(page.contains("EventSource"));
    assert!(page.contains("/api/ledger"));

    server.abort();
}
