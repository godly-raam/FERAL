use harness_core::ledger::{AttemptResult, Ledger, LedgerEntry, ProofRecord};
use harness_core::tool::VulnClass;

#[tokio::test]
async fn records_and_reads_back_entries() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let entry = LedgerEntry::new(
        "http://127.0.0.1:3000/api/orders/1",
        VulnClass::Idor,
        "replace object id",
        "agent-1",
        AttemptResult::Tried,
        42,
    );

    ledger.record(&entry).await.expect("record");
    let entries = ledger.entries().await.expect("entries");

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], entry);
    assert_eq!(ledger.len().await.unwrap(), 1);
}

#[tokio::test]
async fn verifier_can_only_confirm_or_discard_candidates() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let entry = LedgerEntry::new(
        "http://127.0.0.1:3000/rest/basket/7",
        VulnClass::Idor,
        "cross-account basket read",
        "agent-1",
        AttemptResult::FoundCandidate,
        0,
    );
    ledger.record(&entry).await.expect("record");

    assert_eq!(ledger.candidates().await.unwrap().len(), 1);
    assert!(ledger
        .set_result(entry.id, AttemptResult::Tried)
        .await
        .is_err());

    ledger
        .set_result(entry.id, AttemptResult::Confirmed)
        .await
        .expect("confirm");

    assert!(ledger.candidates().await.unwrap().is_empty());
    let entries = ledger.entries().await.unwrap();
    assert_eq!(entries[0].result, AttemptResult::Confirmed);
}

#[tokio::test]
async fn proof_records_round_trip() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let entry = LedgerEntry::new(
        "http://127.0.0.1:3000/rest/basket/7",
        VulnClass::Idor,
        "cross-account basket read",
        "agent-1",
        AttemptResult::FoundCandidate,
        0,
    );
    ledger.record(&entry).await.expect("record");

    let proof = ProofRecord::new(
        entry.id,
        AttemptResult::Confirmed,
        Some("data_leak".to_string()),
        "cross-account read of basket 7",
        vec!["GET /rest/basket/7 with another account's token".to_string()],
    );
    ledger.record_proof(&proof).await.expect("proof");

    assert_eq!(ledger.proofs().await.unwrap(), vec![proof]);
}

#[tokio::test]
async fn already_tried_is_scoped_per_target_and_class() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    ledger
        .record(&LedgerEntry::new(
            "http://127.0.0.1:3000/a",
            VulnClass::Idor,
            "sequential ids",
            "agent-1",
            AttemptResult::Tried,
            0,
        ))
        .await
        .expect("record");

    assert!(ledger
        .already_tried("http://127.0.0.1:3000/a", VulnClass::Idor)
        .await
        .unwrap());
    assert!(!ledger
        .already_tried("http://127.0.0.1:3000/a", VulnClass::Ssrf)
        .await
        .unwrap());
    assert!(!ledger
        .already_tried("http://127.0.0.1:3000/b", VulnClass::Idor)
        .await
        .unwrap());
}
