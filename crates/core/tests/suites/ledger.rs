use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::str::FromStr;

use harness_core::ledger::{
    AttemptResult, Ledger, LedgerEntry, LlmTrace, ProofRecord, ResourceObject, MAX_REJECTION_DELTAS,
};
use harness_core::task_graph::{
    summarize_response, ResponseSummaryInput, TaskGraph, TaskNode, TaskStatus,
};
use harness_core::tool::VulnClass;

#[test]
fn adapters_never_depend_on_verify_or_cli() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root");
    let output = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .expect("cargo metadata");
    assert!(output.status.success(), "cargo metadata failed");
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("metadata json");
    for package in metadata["packages"].as_array().expect("packages") {
        let name = package["name"].as_str().unwrap_or_default();
        if !name.starts_with("harness-adapters-") {
            continue;
        }
        for dependency in package["dependencies"].as_array().expect("dependencies") {
            let dep = dependency["name"].as_str().unwrap_or_default();
            assert!(
                dep != "harness-verify" && dep != "harness-cli",
                "{name} must not depend on {dep}"
            );
        }
    }
}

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
async fn parses_all_four_verdict_states_and_legacy_rows() {
    assert_eq!(
        AttemptResult::from_str("confirmed"),
        Ok(AttemptResult::Confirmed)
    );
    assert_eq!(AttemptResult::from_str("likely"), Ok(AttemptResult::Likely));
    assert_eq!(
        AttemptResult::from_str("rejected"),
        Ok(AttemptResult::Rejected)
    );
    assert_eq!(
        AttemptResult::from_str("inconclusive"),
        Ok(AttemptResult::Inconclusive)
    );
    assert_eq!(
        AttemptResult::from_str("discarded"),
        Ok(AttemptResult::Rejected)
    );
    assert_eq!(
        AttemptResult::from_str("pending"),
        Ok(AttemptResult::Inconclusive)
    );
    assert_eq!(AttemptResult::Likely.as_str(), "likely");
    assert_eq!(AttemptResult::Rejected.as_str(), "rejected");

    let ledger = Ledger::in_memory().await.expect("ledger");
    for (index, result) in [
        AttemptResult::Confirmed,
        AttemptResult::Likely,
        AttemptResult::Rejected,
        AttemptResult::Inconclusive,
    ]
    .into_iter()
    .enumerate()
    {
        ledger
            .record(&LedgerEntry::new(
                format!("http://127.0.0.1:3000/item/{index}"),
                VulnClass::Idor,
                "four-state probe",
                "agent-1",
                result,
                10,
            ))
            .await
            .expect("record");
    }
    let entries = ledger.entries().await.expect("entries");
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[3].result, AttemptResult::Inconclusive);
    assert_eq!(ledger.total_tokens().await.unwrap(), 40);
    assert_eq!(
        ledger.tokens_per_confirmed_finding().await.unwrap(),
        Some(40)
    );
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

#[tokio::test]
async fn resource_objects_are_persisted_with_resource_type_role_and_id() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let object = ResourceObject {
        target: "http://127.0.0.1:3000".to_string(),
        resource_type: "report".to_string(),
        role: "user_b".to_string(),
        object_id: "report-42".to_string(),
        timestamp: time::OffsetDateTime::now_utc(),
    };
    ledger
        .record_resource_object(&object)
        .await
        .expect("record");
    ledger
        .record_resource_object(&object)
        .await
        .expect("idempotent");
    let objects = ledger.resource_objects().await.expect("objects");
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].resource_type, "report");
    assert_eq!(objects[0].role, "user_b");
    assert_eq!(objects[0].object_id, "report-42");
}

#[tokio::test]
async fn llm_traces_redact_bearer_tokens_and_jwts_before_insert() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let trace = LlmTrace::new(
        2,
        "CreativeExplorer",
        "stub-model",
        "Authorization: Bearer top-secret-token-value\nCookie: session=cookie-secret; csrf=abc\nSet-Cookie: prompt-cookie=prompt-secret; HttpOnly\nX-API-Key: key-secret\njwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.prompt-signature\n{\"authorization\":\"Basic basic-secret\"}",
        "Authorization: Bearer resp-bearer-secret\nCookie: sid=resp-cookie-secret\nSet-Cookie: sid=resp-cookie; HttpOnly\nX-API-Key: resp-key-secret\njwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
        true,
        12,
        34,
        56,
    );
    ledger.record_llm_trace(&trace).await.expect("trace");
    let traces = ledger.llm_traces().await.expect("traces");
    assert_eq!(traces.len(), 1);
    assert!(!traces[0].prompt_redacted.contains("top-secret-token-value"));
    assert!(!traces[0].prompt_redacted.contains("cookie-secret"));
    assert!(!traces[0].prompt_redacted.contains("key-secret"));
    assert!(!traces[0].prompt_redacted.contains("basic-secret"));
    assert!(!traces[0].prompt_redacted.contains("prompt-cookie"));
    assert!(!traces[0].prompt_redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!traces[0].response_raw.contains("resp-bearer-secret"));
    assert!(!traces[0].response_raw.contains("resp-cookie-secret"));
    assert!(!traces[0].response_raw.contains("resp-key-secret"));
    assert!(!traces[0].response_raw.contains("resp-cookie"));
    assert!(traces[0].prompt_redacted.contains("<redacted>"));
    assert!(traces[0].prompt_redacted.contains("<redacted-jwt>"));
    assert!(traces[0].response_raw.contains("<redacted>"));
    assert!(!traces[0].response_raw.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(traces[0].response_raw.contains("<redacted-jwt>"));
    assert_eq!(traces[0].iteration, 2);
    assert_eq!(traces[0].subagent, "CreativeExplorer");
    assert_eq!(traces[0].model, "stub-model");
    assert!(traces[0].parsed_ok);
    assert_eq!(traces[0].tokens_in, 12);
    assert_eq!(traces[0].tokens_out, 34);
    assert_eq!(traces[0].latency_ms, 56);
}

#[tokio::test]
async fn attack_surface_carries_last_eight_rejection_deltas() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    for index in 0..10 {
        let entry = LedgerEntry::new(
            format!("http://127.0.0.1:3000/api/{index}"),
            VulnClass::Idor,
            "probe",
            "agent-1",
            AttemptResult::Rejected,
            0,
        );
        ledger.record(&entry).await.expect("entry");
        let evidence = if index % 2 == 0 {
            format!("HTTP 403 blocked input stripped by sanitizer on probe {index}")
        } else {
            format!("HTTP 400 validation error on probe {index}")
        };
        ledger
            .record_proof(&ProofRecord::new(
                entry.id,
                AttemptResult::Rejected,
                None,
                evidence,
                vec!["probe".to_string()],
            ))
            .await
            .expect("proof");
    }
    let surface = ledger.attack_surface().await.expect("surface");
    assert_eq!(surface.rejection_deltas.len(), MAX_REJECTION_DELTAS);
    assert_eq!(surface.rejection_deltas.len(), 8);
    assert!(surface.rejection_deltas[0].contains("/api/2"));
    assert!(surface.rejection_deltas[7].contains("/api/9"));
    assert!(surface.rejection_deltas[0].contains("status=403"));
    assert!(surface.rejection_deltas[0].contains("sanitizer=stripped"));
    let state = surface.compact_state(4000);
    assert!(state.contains("rejection deltas"));
    assert!(!state.contains("/api/0"));
    assert!(state.contains("/api/9"));
}

#[test]
fn summarize_response_compresses_json_html_and_marker_sanitizer_diffs() {
    let mut headers = BTreeMap::new();
    headers.insert(
        "Content-Type".to_string(),
        "application/json; charset=utf-8".to_string(),
    );
    headers.insert(
        "Set-Cookie".to_string(),
        "session=secret-value; HttpOnly".to_string(),
    );
    let padding = "unused-large-payload-".repeat(400);
    let body = serde_json::json!({
        "data": { "owner_id": "2", "email": "u2@example.test", "notes": padding },
        "meta": { "status": "ok" }
    })
    .to_string();
    let summary = summarize_response(&ResponseSummaryInput::new(200, &headers, &body));
    assert!(summary.contains("status=200"), "{summary}");
    assert!(
        summary.contains("content_type=application/json"),
        "{summary}"
    );
    assert!(summary.contains("header_flags=set-cookie"), "{summary}");
    assert!(summary.contains("json_kind=object"), "{summary}");
    assert!(summary.contains("json_keys=data,meta"), "{summary}");
    assert!(summary.contains("owner_keys=owner_id"), "{summary}");
    assert!(summary.contains("pii_keys=email"), "{summary}");
    assert!(!summary.contains(&padding), "{summary}");
    assert!(!summary.contains("secret-value"), "{summary}");
    assert!(summary.len() <= 700);

    let html = format!(
        "<!doctype html><html><head><title> Dashboard </title></head><body><script>one()</script><script>two()</script><form><input name=\"q\"></form>{}</body></html>",
        "<div>filler</div>".repeat(500)
    );
    let mut html_headers = BTreeMap::new();
    html_headers.insert("content-type".to_string(), "text/html".to_string());
    let html_summary = summarize_response(&ResponseSummaryInput::new(200, &html_headers, &html));
    assert!(
        html_summary.contains("html_tags=scripts:2,forms:1,inputs:1"),
        "{html_summary}"
    );
    assert!(
        html_summary.contains("html_title=\"Dashboard\""),
        "{html_summary}"
    );
    assert!(!html_summary.contains("filler"), "{html_summary}");

    let reflected = summarize_response(
        &ResponseSummaryInput::new(200, &headers, "<div>PROBE-42</div>").with_marker("PROBE-42"),
    );
    assert!(reflected.contains("marker=reflected"), "{reflected}");

    let escaped = summarize_response(
        &ResponseSummaryInput::new(200, &headers, "&lt;script&gt;PROBE-42")
            .with_marker("<script>PROBE-42"),
    );
    assert!(escaped.contains("marker=reflected_mutated"), "{escaped}");
    assert!(escaped.contains("marker_diff=escaping"), "{escaped}");
    assert!(escaped.contains("removed=\"<>\""), "{escaped}");

    let stripped = summarize_response(
        &ResponseSummaryInput::new(200, &headers, "PROBE-42")
            .with_marker("<script>PROBE-42</script>"),
    );
    assert!(stripped.contains("marker=reflected_mutated"), "{stripped}");
    assert!(stripped.contains("marker_diff=stripped"), "{stripped}");
    assert!(
        stripped.contains("removed=\"<script></script>\""),
        "{stripped}"
    );

    let absent = summarize_response(
        &ResponseSummaryInput::new(200, &headers, "nothing here").with_marker("PROBE-42"),
    );
    assert!(absent.contains("marker=stripped"), "{absent}");
}

#[tokio::test]
async fn task_graph_persists_and_replans_only_failed_branches() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let mut graph = TaskGraph::new();
    let verified = TaskNode::new(
        "task-ok",
        "GET /api/profile idor",
        "http://127.0.0.1:3000",
        "GET",
        "/api/profile",
        "idor",
    )
    .with_status(TaskStatus::Verified)
    .with_detail("confirmed by deterministic verifier");
    let setup = TaskNode::new(
        "task-setup",
        "setup POST /api/orders",
        "http://127.0.0.1:3000",
        "POST",
        "/api/orders",
        "setup",
    )
    .with_status(TaskStatus::Failed);
    let attack = TaskNode::new(
        "task-attack",
        "GET /api/orders/{id} idor",
        "http://127.0.0.1:3000",
        "GET",
        "/api/orders/{id}",
        "idor",
    )
    .with_parents(vec!["task-setup".to_string()])
    .with_status(TaskStatus::Failed);
    for node in [&verified, &setup, &attack] {
        graph.ensure_node(node.clone());
        ledger.record_task_node(node).await.expect("task");
    }
    let loaded = ledger.task_nodes().await.expect("tasks");
    assert_eq!(loaded.len(), 3);
    assert_eq!(loaded[0].status, TaskStatus::Verified);
    assert_eq!(loaded[1].status, TaskStatus::Failed);
    assert_eq!(loaded[2].parents, vec!["task-setup".to_string()]);

    let mut restored = TaskGraph::from_nodes(loaded);
    assert_eq!(
        restored.failed_replan_roots(),
        vec!["task-setup".to_string()]
    );
    let changed = restored.replan_failed();
    assert_eq!(changed.len(), 2);
    assert_eq!(
        restored.node("task-ok").unwrap().status,
        TaskStatus::Verified
    );
    for id in changed {
        ledger
            .record_task_node(restored.node(&id).unwrap())
            .await
            .expect("replan task");
    }
    let reloaded = ledger.task_nodes().await.expect("reloaded");
    assert_eq!(reloaded[0].status, TaskStatus::Verified);
    assert_eq!(reloaded[1].status, TaskStatus::Pending);
    assert_eq!(reloaded[2].status, TaskStatus::Pending);

    ledger
        .record_response_digest(
            "http://127.0.0.1:3000",
            "/api/profile",
            "status=200; content_type=application/json; json_keys=id,email",
        )
        .await
        .expect("digest");
    let surface = ledger.attack_surface().await.expect("surface");
    let state = surface.compact_state(4000);
    assert!(state.contains("response digests for CreativeExplorer"));
    assert!(state.contains("json_keys=id,email"));
}

#[test]
fn planner_config_accepts_optional_triage_fields() {
    use harness_core::config::{PlannerConfig, ProviderKind};

    let omitted: PlannerConfig = toml::from_str("").expect("default planner config");
    assert!(!omitted.triage_configured());
    assert!(omitted.triage_provider.is_none());
    assert!(omitted.triage_model.is_none());
    let configured: PlannerConfig = toml::from_str(
        r#"backend = "llm"
provider = "openai_compatible"
triage_provider = "openai_compatible"
triage_model = "fast-triage"
triage_api_base = "http://127.0.0.1:9999/v1"
triage_api_key_env = "TRIAGE_KEY"
"#,
    )
    .expect("triage planner config");
    assert!(configured.triage_configured());
    assert_eq!(
        configured.triage_provider,
        Some(ProviderKind::OpenaiCompatible)
    );
    assert_eq!(configured.triage_model.as_deref(), Some("fast-triage"));
    assert_eq!(
        configured.triage_api_base.as_deref(),
        Some("http://127.0.0.1:9999/v1")
    );
    assert_eq!(configured.triage_api_key_env.as_deref(), Some("TRIAGE_KEY"));
}
