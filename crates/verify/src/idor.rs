//! IDOR verifier for Juice Shop-style numeric resources.
//!
//! It creates two independent accounts inside the isolated instance, then asks:
//! can account A read an object owned by account B? The verdict requires the
//! cross-account read plus an own-object control and a missing-object control,
//! so a plain `200 OK` (a noisy false positive) never confirms.

use async_trait::async_trait;
use serde_json::Value;

use harness_core::tool::VulnClass;

use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::juice::{create_session, path_of, Session, REQUEST_TIMEOUT};
use crate::proof::{redact_email, ProofArtifact, ProofKind, Verdict};

const MISSING_OFFSET: i64 = 100_000;

#[derive(Debug, Default)]
pub struct IdorVerifier {
    client: reqwest::Client,
}

impl IdorVerifier {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    async fn get(
        &self,
        url: &str,
        token: &str,
    ) -> Result<(reqwest::StatusCode, Value), VerifyError> {
        let response = self
            .client
            .get(url)
            .timeout(REQUEST_TIMEOUT)
            .bearer_auth(token)
            .send()
            .await?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }

    async fn verify_basket(
        &self,
        base: &str,
        a: &Session,
        b: &Session,
        candidate: &Candidate,
    ) -> Result<Verdict, VerifyError> {
        let base = base.trim_end_matches('/');

        let (attack_status, attack) = self
            .get(&format!("{base}/rest/basket/{}", b.basket_id), &a.token)
            .await?;
        if !attack_status.is_success() {
            return Ok(Verdict::discarded(format!(
                "cross-account basket read returned HTTP {attack_status}"
            )));
        }
        if attack.pointer("/data/UserId").and_then(Value::as_i64) != Some(b.uid) {
            return Ok(Verdict::discarded(format!(
                "basket {} did not return the second account's data",
                b.basket_id
            )));
        }

        let (own_status, own) = self
            .get(&format!("{base}/rest/basket/{}", a.basket_id), &a.token)
            .await?;
        if !own_status.is_success()
            || own.pointer("/data/UserId").and_then(Value::as_i64) != Some(a.uid)
        {
            return Ok(Verdict::discarded(
                "own-basket control did not return the first account's data".to_string(),
            ));
        }

        let missing_id = b.basket_id + MISSING_OFFSET;
        let (missing_status, missing) = self
            .get(&format!("{base}/rest/basket/{missing_id}"), &a.token)
            .await?;
        let missing_empty =
            !missing_status.is_success() || missing.get("data").map(Value::is_null).unwrap_or(true);
        if !missing_empty {
            return Ok(Verdict::discarded(
                "missing-basket control returned data".to_string(),
            ));
        }

        let proof = ProofArtifact::new(
            ProofKind::DataLeak,
            format!(
                "cross-account read: session A (user {}) received basket {} owned by user {} ({}); own-basket control returned user {}; missing basket {} returned no data",
                a.uid,
                b.basket_id,
                b.uid,
                redact_email(&b.email),
                a.uid,
                missing_id
            ),
            vec![
                "Start a fresh isolated target container".to_string(),
                format!(
                    "Register two users ({}, {})",
                    redact_email(&a.email),
                    redact_email(&b.email)
                ),
                "Log in as both users via POST /rest/user/login".to_string(),
                format!(
                    "GET /rest/basket/{} with user A's bearer token -> HTTP 200, UserId={}",
                    b.basket_id, b.uid
                ),
                format!(
                    "GET /rest/basket/{} with user A's bearer token -> HTTP 200, UserId={} (own-data control)",
                    a.basket_id, a.uid
                ),
                format!(
                    "GET /rest/basket/{missing_id} with user A's bearer token -> data:null (negative control)"
                ),
                format!("Candidate technique from the ledger: {}", candidate.technique),
            ],
        )?;
        Ok(Verdict::Confirmed(proof))
    }

    async fn verify_user_record(
        &self,
        base: &str,
        a: &Session,
        b: &Session,
        candidate: &Candidate,
    ) -> Result<Verdict, VerifyError> {
        let base = base.trim_end_matches('/');

        let (attack_status, attack) = self
            .get(&format!("{base}/api/Users/{}", b.uid), &a.token)
            .await?;
        if !attack_status.is_success()
            || attack.pointer("/data/email").and_then(Value::as_str) != Some(b.email.as_str())
        {
            return Ok(Verdict::discarded(
                "cross-account user record read did not expose the second account".to_string(),
            ));
        }

        let (own_status, own) = self
            .get(&format!("{base}/api/Users/{}", a.uid), &a.token)
            .await?;
        if !own_status.is_success()
            || own.pointer("/data/email").and_then(Value::as_str) != Some(a.email.as_str())
        {
            return Ok(Verdict::discarded(
                "own-user control did not return the first account's record".to_string(),
            ));
        }

        let missing_uid = b.uid + MISSING_OFFSET;
        let (missing_status, missing) = self
            .get(&format!("{base}/api/Users/{missing_uid}"), &a.token)
            .await?;
        let missing_empty =
            !missing_status.is_success() || missing.get("data").map(Value::is_null).unwrap_or(true);
        if !missing_empty {
            return Ok(Verdict::discarded(
                "missing-user control returned data".to_string(),
            ));
        }

        let proof = ProofArtifact::new(
            ProofKind::DataLeak,
            format!(
                "cross-account user record: session A (user {}) read user {} ({}) including email",
                a.uid,
                b.uid,
                redact_email(&b.email)
            ),
            vec![
                "Start a fresh isolated target container".to_string(),
                format!(
                    "Register two users ({}, {})",
                    redact_email(&a.email),
                    redact_email(&b.email)
                ),
                format!(
                    "GET /api/Users/{} with user A's bearer token -> HTTP 200, email={}",
                    b.uid,
                    redact_email(&b.email)
                ),
                format!("GET /api/Users/{missing_uid} -> data:null (negative control)"),
                format!(
                    "Candidate technique from the ledger: {}",
                    candidate.technique
                ),
            ],
        )?;
        Ok(Verdict::Confirmed(proof))
    }

    /// For anything else, only confirm if A's response actually exposes B's
    /// identity; public endpoints return identical bodies for both accounts and
    /// are discarded.
    async fn verify_literal(
        &self,
        base: &str,
        path: &str,
        a: &Session,
        b: &Session,
        candidate: &Candidate,
    ) -> Result<Verdict, VerifyError> {
        let url = format!("{}{}", base.trim_end_matches('/'), path);
        let (status_a, body_a) = self.get(&url, &a.token).await?;
        let (status_b, body_b) = self.get(&url, &b.token).await?;

        if !status_a.is_success() || !status_b.is_success() {
            return Ok(Verdict::discarded(format!(
                "candidate path returned HTTP {}/{} for the two accounts",
                status_a.as_u16(),
                status_b.as_u16()
            )));
        }
        if body_a == body_b {
            return Ok(Verdict::discarded(
                "identical responses for two different accounts: no cross-user data".to_string(),
            ));
        }
        if !body_a.to_string().contains(&b.email) {
            return Ok(Verdict::discarded(
                "response exposes no identity belonging to the other account".to_string(),
            ));
        }

        let proof = ProofArtifact::new(
            ProofKind::DataLeak,
            format!(
                "cross-account read at {path}: session A received data belonging to {}",
                redact_email(&b.email)
            ),
            vec![
                "Start a fresh isolated target container".to_string(),
                format!(
                    "GET {path} with session A -> contains {}",
                    redact_email(&b.email)
                ),
                "GET the same path with session B -> different body".to_string(),
                format!(
                    "Candidate technique from the ledger: {}",
                    candidate.technique
                ),
            ],
        )?;
        Ok(Verdict::Confirmed(proof))
    }
}

#[async_trait]
impl Verifier for IdorVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        class == VulnClass::Idor
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let base_url = target.base_url();
        let path = path_of(&candidate.location)?;
        let a = create_session(&self.client, base_url, "a").await?;
        let b = create_session(&self.client, base_url, "b").await?;

        let verdict = if numeric_tail(&path, "/rest/basket/").is_some() {
            self.verify_basket(base_url, &a, &b, candidate).await?
        } else if numeric_tail(&path, "/api/Users/").is_some() {
            self.verify_user_record(base_url, &a, &b, candidate).await?
        } else {
            self.verify_literal(base_url, &path, &a, &b, candidate)
                .await?
        };
        Ok(Some(verdict))
    }
}

fn numeric_tail(path: &str, prefix: &str) -> Option<i64> {
    let rest = path.strip_prefix(prefix)?;
    rest.split(['?', '/']).next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_paths_from_urls_and_paths() {
        assert_eq!(
            path_of("http://127.0.0.1:3000/rest/basket/7").unwrap(),
            "/rest/basket/7"
        );
        assert_eq!(path_of("/api/Products/1").unwrap(), "/api/Products/1");
        assert!(path_of("not a url").is_err());
    }

    #[test]
    fn recognises_numeric_resource_tails() {
        assert_eq!(numeric_tail("/rest/basket/7", "/rest/basket/"), Some(7));
        assert_eq!(numeric_tail("/api/Users/31", "/api/Users/"), Some(31));
        assert_eq!(numeric_tail("/rest/basket/abc", "/rest/basket/"), None);
        assert_eq!(numeric_tail("/api/Products/1", "/rest/basket/"), None);
    }
}
