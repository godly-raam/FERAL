use std::path::Path;

use feral_auth::{AuthContext, RequestTemplate};
use feral_core::config::EngagementConfig;
use feral_core::ledger::{
    split_ledger_location, ConfirmedProof, Ledger, RetestOutcome, RetestRecord,
};
use feral_core::scope::{self, HostRateLimiter, Scope};
use feral_core::tool::VulnClass;
use feral_core::FeralError;
use feral_verify::{
    AuthBypassVerifier, CallbackVerifier, Candidate, ChainVerifier, CodeExecVerifier, IdorVerifier,
    ProofArtifact, TargetContext, Verdict, Verifier, VerifyError,
};

pub(crate) async fn run(
    config_path: &Path,
    state: Option<&Path>,
    proof: Option<&str>,
    all: bool,
    json: bool,
) -> Result<bool, FeralError> {
    if proof.is_none() && !all {
        return Err(FeralError::Config(
            "retest needs a proof id or --all".to_string(),
        ));
    }
    let config = EngagementConfig::load(config_path)?;
    let ledger_path = match state {
        Some(dir) => dir.join("ledger.sqlite"),
        None => config.ledger.path.clone(),
    };
    let ledger = Ledger::open(&ledger_path).await?;
    let items = select(&ledger, proof, all).await?;
    let rate = config
        .scope
        .max_requests_per_sec
        .map(f64::from)
        .or(config.agents.requests_per_second);
    let auth = AuthContext::from_config(&config.verify.auth)
        .map_err(|err| FeralError::Config(format!("auth roles: {err}")))?
        .with_pacing(&config.pacing, rate)
        .with_side_effects(config.side_effects.policy());
    let scope = Scope::new(config.scope.targets.clone())
        .with_exclude(config.scope.exclude.clone())
        .with_rate_limit(config.scope.max_requests_per_sec)
        .with_authorization(config.scope.authorization().map_err(FeralError::Config)?)
        .with_destructive(config.scope.allow_destructive)
        .with_side_effects(config.side_effects.policy());
    if let Some(violation) = scope.time_violation(time::OffsetDateTime::now_utc()) {
        return Err(FeralError::Config(format!(
            "engagement authorization policy: {violation}"
        )));
    }
    let limiter = HostRateLimiter::new(rate);
    let mut records = Vec::new();
    for item in items {
        records.push(retest_proof(&ledger, &auth, &scope, &limiter, item).await?);
    }
    report(&records, json)?;
    Ok(clean(&records))
}

pub(crate) fn clean(records: &[RetestRecord]) -> bool {
    records
        .iter()
        .all(|record| record.outcome == RetestOutcome::Remediated)
}

async fn select(
    ledger: &Ledger,
    proof: Option<&str>,
    all: bool,
) -> Result<Vec<ConfirmedProof>, FeralError> {
    if all {
        let items = ledger.confirmed_proofs().await?;
        if items.is_empty() {
            return Err(FeralError::Config(
                "ledger has no confirmed proofs to retest".to_string(),
            ));
        }
        return Ok(items);
    }
    let Some(selector) = proof else {
        return Err(FeralError::Config(
            "retest needs a proof id or --all".to_string(),
        ));
    };
    let id = uuid::Uuid::parse_str(selector.trim())
        .map_err(|err| FeralError::Config(format!("proof id '{selector}': {err}")))?;
    if let Some(item) = ledger.confirmed_proof(id).await? {
        return Ok(vec![item]);
    }
    if let Some(item) = ledger.proof_for_finding(id).await? {
        return Ok(vec![item]);
    }
    Err(FeralError::Config(format!(
        "no confirmed proof or finding matches '{selector}'"
    )))
}

pub(crate) async fn retest_proof(
    ledger: &Ledger,
    auth: &AuthContext,
    scope: &Scope,
    rate: &HostRateLimiter,
    item: ConfirmedProof,
) -> Result<RetestRecord, FeralError> {
    if let Some(violation) =
        scope.policy_violation(item.finding.hypothesis, time::OffsetDateTime::now_utc())
    {
        ledger
            .record_policy_block(violation.as_str(), &item.finding.endpoint_or_target)
            .await?;
        let record = RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Error,
            "engagement authorization policy refused the retest",
        )
        .with_error(violation.as_str());
        ledger.record_retest(&record).await?;
        return Ok(record);
    }
    let (method, location) = split_ledger_location(&item.finding.endpoint_or_target);
    if let Err(err) = scope::guard_in(&location, scope) {
        let record = RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Error,
            "scope guard refused the retest target",
        )
        .with_error(err.to_string());
        ledger.record_retest(&record).await?;
        return Ok(record);
    }
    rate.acquire(&location).await;
    let setup = match &item.finding.setup {
        Some(raw) => match serde_json::from_str::<feral_core::chain::ChainSetup>(raw) {
            Ok(setup) => Some(setup),
            Err(err) => {
                let record = RetestRecord::new(
                    item.proof.id,
                    item.finding.id,
                    RetestOutcome::Error,
                    "stored chain setup could not be parsed",
                )
                .with_error(format!("invalid stored setup JSON: {err}"));
                ledger.record_retest(&record).await?;
                return Ok(record);
            }
        },
        None => None,
    };

    let fallback = scope.targets.first().cloned().unwrap_or_default();
    let base = origin(&location, &fallback);
    let probe_url = absolute(&location, &base);
    if let Err(detail) = reachable(&probe_url).await {
        let record = RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Error,
            "target probe failed before verification",
        )
        .with_error(detail);
        ledger.record_retest(&record).await?;
        return Ok(record);
    }

    let request = RequestTemplate {
        method,
        path: location.clone(),
        headers: std::collections::BTreeMap::new(),
        body: None,
    };
    if let Err(err) = scope.check_side_effects(&request.method, &location, None) {
        let record = RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Error,
            "side-effect policy blocked the retest request",
        )
        .with_error(err.to_string());
        ledger.record_retest(&record).await?;
        return Ok(record);
    }
    let candidate = Candidate {
        target: base.clone(),
        location: location.clone(),
        class: item.finding.hypothesis,
        technique: item.finding.technique.clone(),
        request: Some(request),
        setup,
    };
    let context = TargetContext::new(base, None).with_auth(auth.clone());
    let context = match context.authenticate().await {
        Ok(context) => context,
        Err(err) => {
            let record = RetestRecord::new(
                item.proof.id,
                item.finding.id,
                RetestOutcome::Error,
                "role authentication failed",
            )
            .with_error(err.to_string());
            ledger.record_retest(&record).await?;
            return Ok(record);
        }
    };

    let verdict =
        dispatch_verifier(&context, &candidate, item.finding.hypothesis, scope, ledger).await;
    let record = match verdict {
        Ok(Some(Verdict::Confirmed(artifact))) => RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::StillVulnerable,
            confirmed_summary(&item.proof, &artifact),
        ),
        Ok(Some(Verdict::Rejected { reason })) => RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Remediated,
            reason,
        ),
        Ok(Some(Verdict::Likely { reason })) => RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Error,
            "retest produced a likely but unconfirmed signal",
        )
        .with_error(reason),
        Ok(Some(Verdict::Inconclusive { reason })) => RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Error,
            "retest was inconclusive",
        )
        .with_error(reason),
        Ok(None) => RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Remediated,
            "verifier produced no confirmation for this candidate",
        ),
        Err(err) => RetestRecord::new(
            item.proof.id,
            item.finding.id,
            RetestOutcome::Error,
            "verifier probe failed",
        )
        .with_error(err.to_string()),
    };
    ledger.record_retest(&record).await?;
    Ok(record)
}

async fn dispatch_verifier(
    context: &TargetContext,
    candidate: &Candidate,
    class: VulnClass,
    scope: &Scope,
    ledger: &Ledger,
) -> Result<Option<Verdict>, VerifyError> {
    if candidate.setup.is_some() {
        return ChainVerifier::new()
            .with_scope(scope.clone())
            .with_ledger(ledger.clone())
            .verify(context, candidate)
            .await;
    }
    match class {
        VulnClass::Idor => {
            IdorVerifier::new()
                .with_scope(scope.clone())
                .verify(context, candidate)
                .await
        }
        VulnClass::AuthBypass => {
            AuthBypassVerifier::new()
                .with_scope(scope.clone())
                .verify(context, candidate)
                .await
        }
        VulnClass::Ssrf => {
            CallbackVerifier::new()
                .with_ledger(ledger.clone())
                .verify(context, candidate)
                .await
        }
        VulnClass::Rce => {
            CodeExecVerifier::new()
                .with_ledger(ledger.clone())
                .verify(context, candidate)
                .await
        }
        other => Err(VerifyError::Response(format!(
            "no retest verifier for vulnerability class '{}'",
            other.as_str()
        ))),
    }
}

fn confirmed_summary(
    original: &feral_core::ledger::ProofRecord,
    artifact: &ProofArtifact,
) -> String {
    let mut parts = vec!["still reproduces".to_string()];
    let before = original.kind.as_deref().unwrap_or("unknown");
    let after = artifact.kind.as_str();
    if before == after {
        parts.push(format!("proof kind {after}"));
    } else {
        parts.push(format!("proof kind {before} -> {after}"));
    }
    match (status_of(&original.evidence), status_of(&artifact.evidence)) {
        (Some(old), Some(new)) => parts.push(format!("status {old} -> {new}")),
        (None, Some(new)) => parts.push(format!("status n/a -> {new}")),
        (Some(old), None) => parts.push(format!("status {old} -> n/a")),
        (None, None) => {}
    }
    if artifact.evidence == original.evidence {
        parts.push("evidence unchanged".to_string());
    } else {
        parts.push(format!(
            "evidence {} -> {} chars",
            original.evidence.chars().count(),
            artifact.evidence.chars().count()
        ));
    }
    parts.join("; ")
}

fn status_of(text: &str) -> Option<String> {
    let index = text.find("HTTP ")?;
    let digits: String = text[index + 5..]
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    (!digits.is_empty()).then_some(digits)
}

async fn reachable(url: &str) -> Result<(), String> {
    let client = feral_auth::http::client();
    match client.get(url).send().await {
        Ok(response) if response.status().is_server_error() => {
            Err(format!("target returned HTTP {}", response.status()))
        }
        Ok(_) => Ok(()),
        Err(err) => Err(format!("target unreachable: {err}")),
    }
}

fn absolute(location: &str, base: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else {
        format!("{}{}", base.trim_end_matches('/'), location)
    }
}

fn origin(location: &str, fallback: &str) -> String {
    let candidate = if location.starts_with("http://") || location.starts_with("https://") {
        location
    } else {
        fallback
    };
    match candidate.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split('/').next().unwrap_or(rest);
            format!("{scheme}://{authority}")
        }
        None => candidate.trim_end_matches('/').to_string(),
    }
}

fn report(records: &[RetestRecord], json: bool) -> Result<(), FeralError> {
    if json {
        let values: Vec<serde_json::Value> = records.iter().map(record_json).collect();
        let rendered = serde_json::to_string_pretty(&values)
            .map_err(|err| FeralError::Config(format!("retest json: {err}")))?;
        println!("{rendered}");
        return Ok(());
    }
    println!(
        "{:<10} {:<10} {:<18} summary",
        "proof", "finding", "outcome"
    );
    for record in records {
        println!(
            "{:<10} {:<10} {:<18} {}",
            short(record.proof_id),
            short(record.finding_id),
            record.outcome.as_str(),
            record.summary
        );
        if let Some(detail) = &record.error_detail {
            println!("           error: {detail}");
        }
    }
    let vulnerable = records
        .iter()
        .filter(|record| record.outcome == RetestOutcome::StillVulnerable)
        .count();
    let errored = records
        .iter()
        .filter(|record| record.outcome == RetestOutcome::Error)
        .count();
    let remediated = records.len() - vulnerable - errored;
    println!();
    println!("retested:  {}", records.len());
    println!("remediated: {remediated}");
    println!("vulnerable: {vulnerable}");
    println!("errored:    {errored}");
    Ok(())
}

fn record_json(record: &RetestRecord) -> serde_json::Value {
    serde_json::json!({
        "retest_id": record.retest_id.to_string(),
        "proof_id": record.proof_id.to_string(),
        "finding_id": record.finding_id.to_string(),
        "outcome": record.outcome.as_str(),
        "summary": record.summary,
        "error_detail": record.error_detail,
        "created_at": feral_core::ledger::rfc3339(record.created_at),
    })
}

fn short(id: uuid::Uuid) -> String {
    id.simple().to_string().chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use axum::{Json, Router};
    use feral_auth::Role;
    use feral_core::ledger::{AttemptResult, LedgerEntry, ProofRecord};
    use feral_core::scope::Authorization;
    use serde_json::{json, Value};

    use super::*;

    #[derive(Clone, Copy)]
    enum Mode {
        Vulnerable,
        Protected,
        Broken,
    }

    #[derive(Clone)]
    struct MockState {
        mode: Mode,
        orders: Arc<Vec<(u64, u64)>>,
    }

    fn user(headers: &HeaderMap) -> Option<u64> {
        headers.get("x-user")?.to_str().ok()?.parse().ok()
    }

    async fn order(
        State(state): State<MockState>,
        Path(id): Path<u64>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        if matches!(state.mode, Mode::Broken) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "boom" })),
            );
        }
        let Some(uid) = user(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        };
        let Some((owner, _total)) = state.orders.iter().find(|(order, _)| *order == id) else {
            return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })));
        };
        if matches!(state.mode, Mode::Protected) && *owner != uid {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" })));
        }
        (
            StatusCode::OK,
            Json(json!({
                "data": { "id": id, "owner": owner, "email": format!("u{owner}@example.test") }
            })),
        )
    }

    async fn spawn(mode: Mode) -> String {
        let state = MockState {
            mode,
            orders: Arc::new(vec![(1, 10), (2, 42)]),
        };
        let router = Router::new()
            .route("/orders/{id}", get(order))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn role(name: &str, id: &str) -> Role {
        Role {
            name: name.to_string(),
            headers: [("x-user".to_string(), id.to_string())]
                .into_iter()
                .collect(),
            values: [
                ("uid".to_string(), id.to_string()),
                ("email".to_string(), format!("u{id}@example.test")),
            ]
            .into_iter()
            .collect(),
        }
    }

    fn auth() -> AuthContext {
        AuthContext::default()
            .with_role(role("user_a", "1"))
            .with_role(role("user_b", "2"))
    }

    async fn seed(ledger: &Ledger, base: &str) -> ConfirmedProof {
        let entry = LedgerEntry::new(
            format!("{base}/orders/2"),
            VulnClass::Idor,
            "read another account's order",
            "agent-1",
            AttemptResult::Confirmed,
            0,
        );
        ledger.record(&entry).await.expect("entry");
        let proof = ProofRecord::new(
            entry.id,
            AttemptResult::Confirmed,
            Some("data_leak".to_string()),
            "GET /orders/2 as user_a -> HTTP 200 with owner u2@example.test",
            vec!["replay".to_string()],
        );
        ledger.record_proof(&proof).await.expect("proof");
        ConfirmedProof {
            proof,
            finding: entry,
        }
    }

    fn limiter() -> HostRateLimiter {
        HostRateLimiter::new(None)
    }

    #[tokio::test]
    async fn still_vulnerable_endpoint_is_recorded_and_fails_the_gate() {
        let base = spawn(Mode::Vulnerable).await;
        let ledger = Ledger::in_memory().await.expect("ledger");
        let item = seed(&ledger, &base).await;
        let scope = Scope::new(vec![base.clone()]);
        let proof_id = item.proof.id;

        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");

        assert_eq!(record.outcome, RetestOutcome::StillVulnerable);
        assert!(record.summary.contains("still reproduces"));
        let stored = ledger.retests_for_proof(proof_id).await.expect("stored");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].outcome, RetestOutcome::StillVulnerable);
        assert!(!clean(&stored));
    }

    #[tokio::test]
    async fn enforced_authorization_is_recorded_as_remediated() {
        let base = spawn(Mode::Protected).await;
        let ledger = Ledger::in_memory().await.expect("ledger");
        let item = seed(&ledger, &base).await;
        let scope = Scope::new(vec![base.clone()]);
        let proof_id = item.proof.id;

        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");

        assert_eq!(record.outcome, RetestOutcome::Remediated);
        assert!(record.error_detail.is_none());
        let stored = ledger.retests_for_proof(proof_id).await.expect("stored");
        assert_eq!(stored.len(), 1);
        assert!(clean(&stored));
    }

    #[tokio::test]
    async fn server_errors_and_refused_connections_are_errors() {
        let broken = spawn(Mode::Broken).await;
        let ledger = Ledger::in_memory().await.expect("ledger");
        let item = seed(&ledger, &broken).await;
        let scope = Scope::new(vec![broken.clone()]);
        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");
        assert_eq!(record.outcome, RetestOutcome::Error);
        assert!(record
            .error_detail
            .as_deref()
            .expect("detail")
            .contains("500"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let base = format!("http://{addr}");
        let item = seed(&ledger, &base).await;
        let scope = Scope::new(vec![base.clone()]);
        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");
        assert_eq!(record.outcome, RetestOutcome::Error);
        assert!(!clean(std::slice::from_ref(&record)));
    }

    #[tokio::test]
    async fn authorization_policy_blocks_retests_before_probing() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let item = seed(&ledger, "http://127.0.0.1:1").await;
        let expired =
            Authorization::parse(Some("2020-01-01T00:00:00Z"), None, &[]).expect("expired policy");
        let scope = Scope::new(vec!["http://127.0.0.1:1".to_string()]).with_authorization(expired);
        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");
        assert_eq!(record.outcome, RetestOutcome::Error);
        assert!(record
            .error_detail
            .as_deref()
            .expect("detail")
            .contains("expired"));

        let ledger = Ledger::in_memory().await.expect("ledger");
        let item = seed(&ledger, "http://127.0.0.1:1").await;
        let idor_only =
            Authorization::parse(None, None, &["auth_bypass".to_string()]).expect("class policy");
        let scope =
            Scope::new(vec!["http://127.0.0.1:1".to_string()]).with_authorization(idor_only);
        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");
        assert_eq!(record.outcome, RetestOutcome::Error);
        assert!(record
            .error_detail
            .as_deref()
            .expect("detail")
            .contains("disallowed_class"));
    }

    #[tokio::test]
    async fn method_prefixed_locations_are_stripped_before_scope_parsing() {
        let base = spawn(Mode::Vulnerable).await;
        let ledger = Ledger::in_memory().await.expect("ledger");
        let mut item = seed(&ledger, &base).await;
        item.finding.endpoint_or_target = format!("GET {base}/orders/2");
        let scope = Scope::new(vec![base.clone()]);

        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");

        assert_eq!(record.outcome, RetestOutcome::StillVulnerable);
    }

    async fn note_body(Path(id): Path<String>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
        if headers.get("x-user").is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        (
            StatusCode::OK,
            Json(json!({ "data": { "id": id, "owner": "user_a" } })),
        )
    }

    async fn create_note(headers: HeaderMap) -> (StatusCode, Json<Value>) {
        if headers.get("x-user").is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        (StatusCode::CREATED, Json(json!({ "data": { "id": "7" } })))
    }

    #[tokio::test]
    async fn setup_candidates_route_to_the_chain_verifier() {
        use feral_core::chain::ChainSetup;

        let ledger = Ledger::in_memory().await.expect("ledger");
        let router = Router::new()
            .route("/api/notes", axum::routing::post(create_note))
            .route("/api/notes/{id}", get(note_body));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let base = format!("http://{addr}");
        let setup = ChainSetup {
            role: "user_a".to_string(),
            method: "POST".to_string(),
            location: "/api/notes".to_string(),
            body: Some(json!({ "body": "secret" }).to_string()),
            extract: [("note_id".to_string(), "json:data.id".to_string())]
                .into_iter()
                .collect(),
        };
        let entry = LedgerEntry::new(
            format!("GET {base}/api/notes/{{{{note_id}}}}"),
            VulnClass::Idor,
            "chain: create then read",
            "agent-1",
            AttemptResult::Confirmed,
            0,
        )
        .with_setup(serde_json::to_string(&setup).expect("setup json"));
        ledger.record(&entry).await.expect("entry");
        let proof = ProofRecord::new(
            entry.id,
            AttemptResult::Confirmed,
            Some("data_leak".to_string()),
            "GET /api/notes/7 as user_a -> HTTP 200 with note 7",
            vec!["replay".to_string()],
        );
        ledger.record_proof(&proof).await.expect("proof");
        let item = ConfirmedProof {
            proof,
            finding: entry,
        };
        let scope = Scope::new(vec![base.clone()]);

        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");

        assert_eq!(record.outcome, RetestOutcome::StillVulnerable);
        assert!(record.summary.contains("still reproduces"));
        assert!(record.summary.contains("proof kind data_leak"));
        assert!(
            record.summary.contains("status 200 -> 201"),
            "{}",
            record.summary
        );
    }

    #[tokio::test]
    async fn malformed_stored_setup_is_an_error_not_remediated() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let base = "http://127.0.0.1:1".to_string();
        let entry = LedgerEntry::new(
            format!("{base}/orders/2"),
            VulnClass::Idor,
            "broken chain setup",
            "agent-1",
            AttemptResult::Confirmed,
            0,
        )
        .with_setup("{not-json");
        ledger.record(&entry).await.expect("entry");
        let proof = ProofRecord::new(
            entry.id,
            AttemptResult::Confirmed,
            Some("data_leak".to_string()),
            "broken stored setup",
            vec!["replay".to_string()],
        );
        ledger.record_proof(&proof).await.expect("proof");
        let item = ConfirmedProof {
            proof,
            finding: entry,
        };
        let scope = Scope::new(vec![base.clone()]);
        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");
        assert_eq!(record.outcome, RetestOutcome::Error);
        assert!(!clean(std::slice::from_ref(&record)));
        assert!(
            record
                .error_detail
                .as_deref()
                .unwrap_or_default()
                .contains("setup"),
            "{:?}",
            record.error_detail
        );
    }

    #[tokio::test]
    async fn out_of_scope_targets_are_recorded_as_errors() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let item = seed(&ledger, "https://not-in-scope.example").await;
        let scope = Scope::new(vec!["127.0.0.1".to_string()]);
        let record = retest_proof(&ledger, &auth(), &scope, &limiter(), item)
            .await
            .expect("retest");
        assert_eq!(record.outcome, RetestOutcome::Error);
        assert!(record
            .error_detail
            .as_deref()
            .expect("detail")
            .contains("does not name"));
    }
}
