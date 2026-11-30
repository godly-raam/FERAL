//! Retrieval-driven planner: instead of inventing techniques, it pulls the
//! top-k methodology chunks for the scope and turns their checklist bullets
//! into ranked hypotheses. With no methodology ingested it falls back to the
//! baseline recon hypothesis, so behavior only changes when a playbook exists.

use async_trait::async_trait;

use harness_core::error::HarnessError;
use harness_core::orchestrator::{Hypothesis, Planner};
use harness_core::scope::Scope;
use harness_core::tool::VulnClass;

use crate::store::MethodologyStore;

const MAX_TECHNIQUE_CHARS: usize = 160;

pub struct MethodologyPlanner {
    store: MethodologyStore,
    max_hypotheses: usize,
    top_k: usize,
}

impl MethodologyPlanner {
    pub fn new(store: MethodologyStore, max_hypotheses: usize, top_k: usize) -> Self {
        Self {
            store,
            max_hypotheses: max_hypotheses.max(1),
            top_k: top_k.max(1),
        }
    }
}

#[async_trait]
impl Planner for MethodologyPlanner {
    async fn decompose(&self, scope: &Scope) -> Result<Vec<Hypothesis>, HarnessError> {
        let mut hypotheses = Vec::new();

        for target in &scope.targets {
            if hypotheses.len() >= self.max_hypotheses {
                break;
            }

            let query = format!("{target} checklist techniques object access");
            let chunks = self.store.retrieve(&query, self.top_k).await?;

            for chunk in chunks {
                for technique in bullets(&chunk.text) {
                    if hypotheses.len() >= self.max_hypotheses {
                        break;
                    }
                    let class = classify(&technique);
                    hypotheses.push(Hypothesis::new(
                        target.clone(),
                        class,
                        truncate(&technique, MAX_TECHNIQUE_CHARS),
                        (0.55 + chunk.score.max(0.0) * 0.4).min(0.95),
                        format!("methodology {} / {}", chunk.source, chunk.heading),
                    ));
                }
            }
        }

        if hypotheses.is_empty() {
            for target in &scope.targets {
                hypotheses.push(Hypothesis::new(
                    target.clone(),
                    VulnClass::Recon,
                    "baseline-recon",
                    0.5,
                    "no methodology ingested: baseline recon probe",
                ));
            }
        }
        hypotheses.truncate(self.max_hypotheses);
        Ok(hypotheses)
    }
}

fn bullets(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let body = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("* "))
                .or_else(|| {
                    let (prefix, rest) = trimmed.split_once(". ")?;
                    prefix.chars().all(|ch| ch.is_ascii_digit()).then_some(rest)
                })?;
            let body = body.trim();
            (body.len() >= 8).then(|| body.to_string())
        })
        .collect()
}

fn classify(technique: &str) -> VulnClass {
    let text = technique.to_ascii_lowercase();
    let has = |needle: &str| text.contains(needle);
    let words: Vec<&str> = text
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let has_word = |needle: &str| words.contains(&needle);

    // Access-control keywords are checked before generic auth words so
    // "missing-resource ids" and "authorization bug" stay IDOR, and UUID/object
    // path techniques do not fall through to Other.
    if has("idor")
        || has("object id")
        || has("object path")
        || has("uuid")
        || has("basket")
        || has("sequential")
        || has("missing-resource")
        || has("missing resource")
        || has("cross-account")
        || has("another user's")
    {
        VulnClass::Idor
    } else if has("xss") || has("script injection") || has("reflected") || has("script") {
        VulnClass::Xss
    } else if has("ssrf") || has("server-side request") || has("url parameter") {
        VulnClass::Ssrf
    } else if has("deserial") {
        VulnClass::Deserialization
    } else if has_word("rce") || has("remote code execution") || has("command injection") {
        VulnClass::Rce
    } else if has("jwt")
        || has("token")
        || has("session")
        || has("logout")
        || has("login")
        || has("auth")
    {
        VulnClass::AuthBypass
    } else if has("disclosure") || has("backup") || has("leak") || has("exposure") {
        VulnClass::InfoDisclosure
    } else {
        VulnClass::Other
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MethodologyStore;

    #[tokio::test]
    async fn retrieves_a_technique_that_only_exists_in_the_file() {
        let store = MethodologyStore::in_memory().await.expect("store");
        store
            .ingest(
                "playbook.md",
                "# Playbook\n## Access control\n- Try a JWT alg=none downgrade on the session token\n",
            )
            .await
            .expect("ingest");
        let planner = MethodologyPlanner::new(store, 5, 5);

        let hypotheses = planner
            .decompose(&Scope::new(vec!["http://127.0.0.1:3000".to_string()]))
            .await
            .expect("plan");

        assert!(hypotheses
            .iter()
            .any(|hypothesis| hypothesis.technique.contains("JWT alg=none")));
        assert!(hypotheses
            .iter()
            .any(|hypothesis| hypothesis.class == VulnClass::AuthBypass));
    }

    #[test]
    fn classifies_the_sample_checklist() {
        let cases = [
            (
                "Enumerate sequential numeric object ids on object endpoints and compare responses across two accounts",
                VulnClass::Idor,
            ),
            ("Replay another user's basket id with your own session token", VulnClass::Idor),
            (
                "Replace UUIDs in object paths with another user's UUID and compare status codes and bodies",
                VulnClass::Idor,
            ),
            (
                "Test missing-resource ids to tell a genuine authorization bug from a generic error page",
                VulnClass::Idor,
            ),
            (
                "Try a JWT alg=none downgrade on the session token and replay it against an authenticated endpoint",
                VulnClass::AuthBypass,
            ),
            (
                "Check whether logout invalidates the token server-side by replaying it after sign-out",
                VulnClass::AuthBypass,
            ),
            (
                "Swap the session cookie between two accounts and look for cross-user data",
                VulnClass::AuthBypass,
            ),
            (
                "Probe reflected query parameters for script injection and confirm with a unique marker",
                VulnClass::Xss,
            ),
            (
                "Request backup, source-map and config paths and confirm with unique file contents rather than 200 status alone",
                VulnClass::InfoDisclosure,
            ),
            (
                "Test server-side URL parameters against a local listener you control",
                VulnClass::Ssrf,
            ),
        ];
        for (technique, expected) in cases {
            assert_eq!(classify(technique), expected, "technique: {technique}");
        }
    }

    #[tokio::test]
    async fn empty_store_falls_back_to_baseline_recon() {
        let store = MethodologyStore::in_memory().await.expect("store");
        let planner = MethodologyPlanner::new(store, 5, 5);

        let hypotheses = planner
            .decompose(&Scope::new(vec!["http://127.0.0.1:3000".to_string()]))
            .await
            .expect("plan");

        assert_eq!(hypotheses.len(), 1);
        assert_eq!(hypotheses[0].class, VulnClass::Recon);
        assert_eq!(hypotheses[0].technique, "baseline-recon");
    }
}
