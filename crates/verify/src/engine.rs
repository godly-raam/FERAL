use async_trait::async_trait;

use harness_core::chain::ChainSetup;
use harness_core::tool::VulnClass;

use crate::auth::{AuthContext, RequestTemplate};
use crate::error::VerifyError;
use crate::http;
use crate::proof::Verdict;
use crate::sandbox::Sandbox;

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

    pub fn callback_host(&self) -> &str {
        self.gateway.as_deref().unwrap_or("127.0.0.1")
    }

    pub async fn authenticate(&self) -> Result<Self, VerifyError> {
        if !self.auth.configured {
            return Ok(self.clone());
        }
        let client = http::client();
        let auth = self.auth.authenticate(&client, &self.base_url).await?;
        Ok(self.clone().with_auth(auth))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub target: String,
    pub location: String,
    pub class: VulnClass,
    pub technique: String,
    pub request: Option<RequestTemplate>,
    pub setup: Option<ChainSetup>,
}

impl Candidate {
    pub fn template(&self) -> Result<RequestTemplate, VerifyError> {
        match &self.request {
            Some(template) => Ok(template.clone()),
            None => Ok(RequestTemplate::from_location(&self.location)?),
        }
    }
}

#[async_trait]
pub trait Verifier: Send + Sync {
    fn supports(&self, class: VulnClass) -> bool;

    fn needs_target(&self) -> bool {
        true
    }

    fn applies(&self, candidate: &Candidate) -> bool {
        self.supports(candidate.class)
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError>;
}

pub struct VerificationEngine {
    sandbox: Option<Sandbox>,
    direct_base: Option<String>,
    verifiers: Vec<Box<dyn Verifier>>,
    auth: AuthContext,
}

impl VerificationEngine {
    pub fn new(sandbox: Sandbox, verifier: Box<dyn Verifier>) -> Self {
        Self {
            sandbox: Some(sandbox),
            direct_base: None,
            verifiers: vec![verifier],
            auth: AuthContext::default(),
        }
    }

    pub fn direct(base_url: impl Into<String>, verifier: Box<dyn Verifier>) -> Self {
        Self {
            sandbox: None,
            direct_base: Some(base_url.into()),
            verifiers: vec![verifier],
            auth: AuthContext::default(),
        }
    }

    pub fn with_verifier(mut self, verifier: Box<dyn Verifier>) -> Self {
        self.verifiers.push(verifier);
        self
    }

    pub fn with_auth(mut self, auth: AuthContext) -> Self {
        self.auth = auth;
        self
    }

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

        if let Some(base) = &self.direct_base {
            let context = TargetContext::new(base.clone(), None).with_auth(self.auth.clone());
            let context = context.authenticate().await?;
            return verifier.verify(&context, candidate).await;
        }
        let Some(sandbox) = &self.sandbox else {
            return Err(VerifyError::Response(
                "no verification sandbox or direct target configured".to_string(),
            ));
        };
        let target = sandbox.spawn().await?;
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
