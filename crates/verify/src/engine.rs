//! Verification engine: one fresh sandbox per candidate, dispatched by class.

use async_trait::async_trait;

use harness_core::tool::VulnClass;

use crate::auth::{AuthContext, RequestTemplate};
use crate::error::VerifyError;
use crate::http;
use crate::proof::Verdict;
use crate::sandbox::Sandbox;

/// Where the isolated target is reachable and how it can reach this verifier.
#[derive(Debug, Clone)]
pub struct TargetContext {
    base_url: String,
    gateway: Option<String>,
    auth: AuthContext,
}

impl TargetContext {
    pub fn new(base_url: impl Into<String>, gateway: Option<String>) -> Self {
        Self {
            base_url: base_url.into(),
            gateway,
            auth: AuthContext::default(),
        }
    }

    pub fn with_auth(mut self, auth: AuthContext) -> Self {
        self.auth = auth;
        self
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn auth(&self) -> &AuthContext {
        &self.auth
    }

    /// Host the sandboxed target uses to reach the verifier: the Docker bridge
    /// gateway, or loopback when the target shares the host network.
    pub fn callback_host(&self) -> &str {
        self.gateway.as_deref().unwrap_or("127.0.0.1")
    }

    /// Resolve every configured login flow against this target. Roles are
    /// created inside the disposable instance and die with it.
    pub async fn authenticate(&self) -> Result<Self, VerifyError> {
        if !self.auth.configured {
            return Ok(self.clone());
        }
        let client = http::client();
        let auth = self.auth.authenticate(&client, &self.base_url).await?;
        Ok(self.clone().with_auth(auth))
    }
}

/// A ledger row queued for independent replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub target: String,
    /// Absolute URL or path from the original finding. May carry a method
    /// prefix and an inline JSON body (see [`RequestTemplate`]).
    pub location: String,
    pub class: VulnClass,
    pub technique: String,
    /// Full request template when the caller has one; otherwise the location is
    /// parsed.
    pub request: Option<RequestTemplate>,
}

impl Candidate {
    pub fn template(&self) -> Result<RequestTemplate, VerifyError> {
        match &self.request {
            Some(template) => Ok(template.clone()),
            None => RequestTemplate::from_location(&self.location),
        }
    }
}

#[async_trait]
pub trait Verifier: Send + Sync {
    fn supports(&self, class: VulnClass) -> bool;

    /// Whether this verifier needs the disposable target container. A verifier
    /// that brings its own runtime (a code replay image) skips the spawn.
    fn needs_target(&self) -> bool {
        true
    }

    /// Whether this verifier should handle the candidate. Defaults to the class
    /// check; verifiers that share a class narrow it.
    fn applies(&self, candidate: &Candidate) -> bool {
        self.supports(candidate.class)
    }

    /// Replay against a freshly started instance. `Ok(None)` means this
    /// verifier cannot judge the class (the row is left untouched).
    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError>;
}

pub struct VerificationEngine {
    sandbox: Sandbox,
    verifiers: Vec<Box<dyn Verifier>>,
    auth: AuthContext,
}

impl VerificationEngine {
    pub fn new(sandbox: Sandbox, verifier: Box<dyn Verifier>) -> Self {
        Self {
            sandbox,
            verifiers: vec![verifier],
            auth: AuthContext::default(),
        }
    }

    /// Add another class-specific verifier. The first supporting verifier wins.
    pub fn with_verifier(mut self, verifier: Box<dyn Verifier>) -> Self {
        self.verifiers.push(verifier);
        self
    }

    /// Configure named roles from `engagement.toml`.
    pub fn with_auth(mut self, auth: AuthContext) -> Self {
        self.auth = auth;
        self
    }

    /// Start an isolated target, replay, and always tear the target down.
    pub async fn verify(&self, candidate: &Candidate) -> Result<Option<Verdict>, VerifyError> {
        let Some(verifier) = self
            .verifiers
            .iter()
            .find(|verifier| verifier.applies(candidate))
        else {
            return Ok(None);
        };

        if !verifier.needs_target() {
            return verifier
                .verify(
                    &TargetContext::new("", None).with_auth(self.auth.clone()),
                    candidate,
                )
                .await;
        }

        let target = self.sandbox.spawn().await?;
        let context = target.context().with_auth(self.auth.clone());
        let context = match context.authenticate().await {
            Ok(context) => context,
            Err(err) => {
                let _ = target.stop().await;
                return Err(err);
            }
        };
        let result = verifier.verify(&context, candidate).await;
        if let Err(err) = target.stop().await {
            tracing::warn!(%err, "sandbox cleanup failed");
        }
        result
    }
}
