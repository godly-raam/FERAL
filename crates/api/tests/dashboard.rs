use harness_core::ledger::{AttemptResult, Endpoint, Ledger, LedgerEntry, ProofRecord};
use harness_core::tool::VulnClass;

async fn fetch(url: impl AsRef<str>) -> Result<reqwest::Response, reqwest::Error> {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
        .get(url.as_ref())
        .send()
        .await
}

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

    let noisy = LedgerEntry::new(
        "http://127.0.0.1:3000/api/Products/1",
        VulnClass::Idor,
        "public catalog",
        "agent-1",
        AttemptResult::Rejected,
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
    let summary: serde_json::Value = fetch(format!("{base}/api/summary"))
        .await
        .expect("summary")
        .json()
        .await
        .expect("json");
    assert_eq!(summary["confirmed"], 1);
    assert_eq!(summary["likely"], 0);
    assert_eq!(summary["rejected"], 1);
    assert_eq!(summary["inconclusive"], 0);
    assert_eq!(summary["tokens"], 120);
    assert_eq!(summary["total_tokens"], 120);
    assert_eq!(summary["tokens_per_confirmed_finding"], 120);
    assert_eq!(summary["proofs"], 1);
    assert_eq!(summary["verified"], 2);
    assert_eq!(summary["candidate_rejection_rate"], 50.0);
    assert_eq!(summary["pending"], 0);

    let proofs: serde_json::Value = fetch(format!("{base}/api/proofs"))
        .await
        .expect("proofs")
        .json()
        .await
        .expect("json");
    assert_eq!(proofs[0]["kind"], "data_leak");

    let page = fetch(format!("{base}/"))
        .await
        .expect("page")
        .text()
        .await
        .expect("html");
    assert!(page.contains("EventSource"));
    assert!(page.contains("/api/ledger"));
    assert!(page.contains("Endpoint coverage"));
    assert!(page.contains("/rest/basket/{id}"));
    assert!(page.contains("badge confirmed"));

    assert_eq!(summary["coverage"]["discovered_endpoints"], 2);
    assert_eq!(summary["coverage"]["tested_endpoints"], 2);
    assert_eq!(summary["coverage"]["confirmed_endpoints"], 1);
    assert_eq!(summary["coverage"]["untested_endpoints"], 0);
    assert_eq!(summary["coverage"]["coverage_pct"], 100.0);

    let coverage: serde_json::Value = fetch(format!("{base}/api/coverage"))
        .await
        .expect("coverage")
        .json()
        .await
        .expect("json");
    assert_eq!(coverage["discovered_endpoints"], 2);
    assert_eq!(coverage["endpoints"][0]["route"], "/api/Products/{id}");
    assert_eq!(coverage["endpoints"][0]["status"], "tested");
    assert_eq!(coverage["endpoints"][1]["route"], "/rest/basket/{id}");
    assert_eq!(coverage["endpoints"][1]["status"], "confirmed");
    assert_eq!(coverage["endpoints"][1]["confirmed_count"], 1);

    server.abort();
}

async fn serve(ledger: Ledger) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let app = harness_api::router(ledger);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (format!("http://{address}"), server)
}

#[tokio::test]
async fn empty_ledger_renders_zero_coverage_without_panicking() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let (base, server) = serve(ledger).await;

    let coverage: serde_json::Value = fetch(format!("{base}/api/coverage"))
        .await
        .expect("coverage")
        .json()
        .await
        .expect("json");
    assert_eq!(coverage["discovered_endpoints"], 0);
    assert_eq!(coverage["tested_endpoints"], 0);
    assert_eq!(coverage["confirmed_endpoints"], 0);
    assert_eq!(coverage["untested_endpoints"], 0);
    assert_eq!(coverage["coverage_pct"], 0.0);
    assert_eq!(coverage["endpoints"], serde_json::json!([]));

    let summary: serde_json::Value = fetch(format!("{base}/api/summary"))
        .await
        .expect("summary")
        .json()
        .await
        .expect("json");
    assert_eq!(summary["coverage"]["discovered_endpoints"], 0);
    assert_eq!(summary["confirmed"], 0);
    assert!(summary["tokens_per_confirmed_finding"].is_null());

    let page = fetch(format!("{base}/"))
        .await
        .expect("page")
        .text()
        .await
        .expect("html");
    assert!(page.contains("no endpoints in the ledger yet"));
    assert!(!page.contains("{{COVERAGE_CARDS}}"));
    assert!(!page.contains("{{COVERAGE_ROWS}}"));

    server.abort();
}

#[tokio::test]
async fn escapes_routes_rendered_into_the_coverage_table() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    ledger
        .record_endpoint(&Endpoint {
            target: "http://127.0.0.1:3000".to_string(),
            method: "GET".to_string(),
            route: "/items/<script>alert(1)</script>".to_string(),
            parameter: None,
            technology: None,
            source: "ingest".to_string(),
        })
        .await
        .expect("endpoint");
    let (base, server) = serve(ledger).await;

    let page = fetch(format!("{base}/"))
        .await
        .expect("page")
        .text()
        .await
        .expect("html");
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!page.contains("<script>alert(1)</script>"));
    assert!(page.contains("badge discovered"));

    server.abort();
}
