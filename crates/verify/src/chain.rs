use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

use feral_core::chain::ChainSetup;
use feral_core::ledger::{redact_secrets, Ledger, ResourceObject};
use feral_core::mailbox::{MailMessage, MailboxProvider};
use feral_core::resource_graph::resource_type_of;
use feral_core::scope::{guard_in, Scope};
use feral_core::tool::VulnClass;

use feral_auth::Extractor;

use crate::auth::{AuthContext, RequestTemplate, Role, ANON, REQUEST_TIMEOUT};
use crate::diff::{diff_json, identity_hits};
use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::http::{self, Probe};
use crate::proof::{redact_emails, reject_tarpit, ProofArtifact, ProofKind, Verdict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketObject {
    pub resource_type: String,
    pub role: String,
    pub object_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectBucket {
    objects: Vec<BucketObject>,
}

impl ObjectBucket {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        resource_type: impl Into<String>,
        role: impl Into<String>,
        object_id: impl Into<String>,
    ) -> bool {
        let object = BucketObject {
            resource_type: resource_type.into(),
            role: role.into(),
            object_id: object_id.into(),
        };
        if object.resource_type.trim().is_empty()
            || object.role.trim().is_empty()
            || object.object_id.trim().is_empty()
            || self.objects.contains(&object)
        {
            return false;
        }
        self.objects.push(object);
        true
    }

    pub fn objects(&self) -> &[BucketObject] {
        &self.objects
    }

    pub fn for_role(&self, role: &str) -> Vec<&BucketObject> {
        self.objects
            .iter()
            .filter(|object| object.role == role)
            .collect()
    }

    pub fn from_records(records: &[ResourceObject]) -> Self {
        let mut bucket = Self::new();
        for record in records {
            bucket.record(&record.resource_type, &record.role, &record.object_id);
        }
        bucket
    }

    pub async fn record_persisted(
        &mut self,
        ledger: &Ledger,
        target: &str,
        resource_type: &str,
        role: &str,
        object_id: &str,
    ) -> Result<bool, feral_core::FeralError> {
        if !self.record(resource_type, role, object_id) {
            return Ok(false);
        }
        ledger
            .record_resource_object(&ResourceObject {
                target: target.to_string(),
                resource_type: resource_type.to_string(),
                role: role.to_string(),
                object_id: object_id.to_string(),
                timestamp: OffsetDateTime::now_utc(),
            })
            .await?;
        Ok(true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeterministicChainKind {
    CrossRoleBola,
    PostDeleteUaf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainAction {
    pub role: String,
    pub method: String,
    pub location: String,
    pub body: Option<String>,
    pub extract: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicChain {
    pub kind: DeterministicChainKind,
    pub target: String,
    pub class: VulnClass,
    pub resource_type: String,
    pub object_id: String,
    pub location: String,
    pub technique: String,
    pub steps: Vec<ChainAction>,
    pub setup: Option<ChainSetup>,
}

fn resource_collection(resource_type: &str) -> String {
    if resource_type.ends_with('s') {
        format!("/api/{resource_type}")
    } else {
        format!("/api/{resource_type}s")
    }
}

fn resource_item(resource_type: &str) -> String {
    format!("{}/{{{{object_id}}}}", resource_collection(resource_type))
}

pub fn cross_role_bola_chains(bucket: &ObjectBucket, target: &str) -> Vec<DeterministicChain> {
    let mut out = Vec::new();
    for object in bucket.objects() {
        if object.role != "user_b" {
            continue;
        }
        let collection = resource_collection(&object.resource_type);
        let item = resource_item(&object.resource_type);
        let setup = ChainSetup {
            role: object.role.clone(),
            method: "POST".to_string(),
            location: collection.clone(),
            body: Some("{}".to_string()),
            extract: [("object_id".to_string(), "json:id".to_string())]
                .into_iter()
                .collect(),
        };
        let steps = vec![
            ChainAction {
                role: object.role.clone(),
                method: "POST".to_string(),
                location: collection,
                body: Some("{}".to_string()),
                extract: setup.extract.clone(),
            },
            ChainAction {
                role: "user_a".to_string(),
                method: "GET".to_string(),
                location: item.clone(),
                body: None,
                extract: BTreeMap::new(),
            },
            ChainAction {
                role: "user_a".to_string(),
                method: "PATCH".to_string(),
                location: item.clone(),
                body: Some("{}".to_string()),
                extract: BTreeMap::new(),
            },
            ChainAction {
                role: "user_a".to_string(),
                method: "DELETE".to_string(),
                location: item.clone(),
                body: None,
                extract: BTreeMap::new(),
            },
        ];
        out.push(DeterministicChain {
            kind: DeterministicChainKind::CrossRoleBola,
            target: target.to_string(),
            class: VulnClass::Idor,
            resource_type: object.resource_type.clone(),
            object_id: object.object_id.clone(),
            location: format!("GET {item}"),
            technique: format!(
                "deterministic BOLA chain: user_b {} {} -> user_a reads/updates/deletes",
                object.resource_type, object.object_id
            ),
            steps,
            setup: Some(setup),
        });
    }
    out
}

pub fn post_delete_uaf_chains(bucket: &ObjectBucket, target: &str) -> Vec<DeterministicChain> {
    let mut out = Vec::new();
    for object in bucket.objects() {
        if object.role != "user_a" {
            continue;
        }
        let collection = resource_collection(&object.resource_type);
        let item = resource_item(&object.resource_type);
        let mut extract = BTreeMap::new();
        extract.insert("object_id".to_string(), "json:id".to_string());
        let steps = vec![
            ChainAction {
                role: object.role.clone(),
                method: "POST".to_string(),
                location: collection.clone(),
                body: Some("{}".to_string()),
                extract: extract.clone(),
            },
            ChainAction {
                role: object.role.clone(),
                method: "DELETE".to_string(),
                location: item.clone(),
                body: None,
                extract: BTreeMap::new(),
            },
            ChainAction {
                role: object.role.clone(),
                method: "GET".to_string(),
                location: item.clone(),
                body: None,
                extract: BTreeMap::new(),
            },
            ChainAction {
                role: object.role.clone(),
                method: "PATCH".to_string(),
                location: item.clone(),
                body: Some("{}".to_string()),
                extract: BTreeMap::new(),
            },
        ];
        out.push(DeterministicChain {
            kind: DeterministicChainKind::PostDeleteUaf,
            target: target.to_string(),
            class: VulnClass::Idor,
            resource_type: object.resource_type.clone(),
            object_id: object.object_id.clone(),
            location: format!("GET {item}"),
            technique: format!(
                "deterministic post-delete UAF chain: create {} -> delete -> read/update dangling object",
                object.resource_type
            ),
            steps,
            setup: Some(ChainSetup {
                role: object.role.clone(),
                method: "POST".to_string(),
                location: collection,
                body: Some("{}".to_string()),
                extract,
            }),
        });
    }
    out
}

pub fn deterministic_chains(bucket: &ObjectBucket, target: &str) -> Vec<DeterministicChain> {
    let mut chains = cross_role_bola_chains(bucket, target);
    chains.extend(post_delete_uaf_chains(bucket, target));
    chains
}

pub struct ChainVerifier {
    client: reqwest::Client,
    scope: Option<Scope>,
    ledger: Option<Ledger>,
    bucket: Arc<Mutex<ObjectBucket>>,
    mailbox: Option<Arc<dyn MailboxProvider>>,
    mailbox_timeout: Duration,
}

impl Default for ChainVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainVerifier {
    pub fn new() -> Self {
        Self {
            client: http::client(),
            scope: None,
            ledger: None,
            bucket: Arc::new(Mutex::new(ObjectBucket::new())),
            mailbox: None,
            mailbox_timeout: Duration::from_secs(15),
        }
    }

    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    pub fn with_ledger(mut self, ledger: Ledger) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub fn with_bucket(mut self, bucket: Arc<Mutex<ObjectBucket>>) -> Self {
        self.bucket = bucket;
        self
    }

    pub fn with_mailbox(mut self, mailbox: Arc<dyn MailboxProvider>) -> Self {
        self.mailbox = Some(mailbox);
        self
    }

    pub fn with_mailbox_timeout(mut self, timeout: Duration) -> Self {
        self.mailbox_timeout = timeout;
        self
    }

    pub fn bucket_snapshot(&self) -> ObjectBucket {
        self.bucket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    async fn record_objects(
        &self,
        target: &str,
        resource_type: &str,
        role: &str,
        values: &BTreeMap<String, String>,
    ) {
        for value in values.values() {
            let ledger = {
                let mut bucket = self
                    .bucket
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if !bucket.record(resource_type, role, value) {
                    continue;
                }
                self.ledger.clone()
            };
            if let Some(ledger) = ledger {
                if let Err(err) = ledger
                    .record_resource_object(&ResourceObject {
                        target: target.to_string(),
                        resource_type: resource_type.to_string(),
                        role: role.to_string(),
                        object_id: value.clone(),
                        timestamp: OffsetDateTime::now_utc(),
                    })
                    .await
                {
                    tracing::warn!(%err, "failed to persist resource object");
                }
            }
        }
    }

    async fn send(
        &self,
        auth: &AuthContext,
        base: &str,
        template: &RequestTemplate,
        role: &str,
        label: &str,
    ) -> Result<Probe, VerifyError> {
        auth.send_chain_step(
            &self.client,
            base,
            template,
            role,
            self.scope.as_ref(),
            REQUEST_TIMEOUT,
        )
        .await
        .map_err(|err| match err {
            feral_auth::AuthError::Tarpit(reason) => {
                VerifyError::Tarpit(format!("{label}: {reason}"))
            }
            other => VerifyError::Response(format!("{label} request failed: {other}")),
        })
    }
}

fn absolute(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else {
        format!("{}{}", base.trim_end_matches('/'), path)
    }
}

fn setup_template(setup: &ChainSetup) -> Result<RequestTemplate, VerifyError> {
    let body = match &setup.body {
        Some(raw) => Some(serde_json::from_str(raw).map_err(|err| {
            VerifyError::Response(format!("chain setup body is not JSON: {err}"))
        })?),
        None => None,
    };
    Ok(RequestTemplate {
        method: if setup.method.trim().is_empty() {
            "GET".to_string()
        } else {
            setup.method.to_ascii_uppercase()
        },
        path: setup.location.clone(),
        headers: BTreeMap::new(),
        body,
    })
}

fn mailbox_kind(spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    let (kind, rest) = trimmed.split_once(':')?;
    if !kind.eq_ignore_ascii_case("mailbox") {
        return None;
    }
    Some(rest.trim().to_ascii_lowercase().replace('-', "_"))
}

fn setup_uses_mailbox(setup: &ChainSetup) -> bool {
    let body = setup.body.as_deref().unwrap_or_default();
    setup.location.contains("{{mailbox_address}}")
        || setup.location.contains("{{mailbox}}")
        || body.contains("{{mailbox_address}}")
        || body.contains("{{mailbox}}")
        || setup
            .extract
            .values()
            .any(|spec| mailbox_kind(spec).is_some())
}

fn mailbox_value(kind: &str, message: &MailMessage) -> Option<String> {
    match kind {
        "otp" | "code" | "pin" => message.primary_otp().map(str::to_string),
        "url" | "link" | "verification_url" | "magic_link" => {
            message.primary_verification_url().map(str::to_string)
        }
        "subject" => Some(message.subject.clone()),
        "from" | "sender" => Some(message.sender.clone()),
        "id" => Some(message.id.clone()),
        _ => None,
    }
}

fn extract_values(
    probe: &Probe,
    setup: &ChainSetup,
    message: Option<&MailMessage>,
) -> Result<BTreeMap<String, String>, VerifyError> {
    let mut values = BTreeMap::new();
    for (name, spec) in &setup.extract {
        if let Some(kind) = mailbox_kind(spec) {
            let message = message.ok_or_else(|| {
                VerifyError::Response(format!(
                    "extractor '{spec}' for '{name}' needs a polled mailbox message"
                ))
            })?;
            let value = mailbox_value(&kind, message).filter(|value| !value.trim().is_empty());
            let Some(value) = value else {
                return Err(VerifyError::Response(
                    if mailbox_value(&kind, message).is_some() {
                        format!("mailbox extractor '{spec}' found no value for '{name}' in the latest message")
                    } else {
                        format!("unsupported mailbox extractor '{spec}' for '{name}'")
                    },
                ));
            };
            values.insert(name.clone(), value);
            continue;
        }
        let extractor = Extractor::parse(spec).ok_or_else(|| {
            VerifyError::Response(format!("unsupported extractor spec '{spec}' for '{name}'"))
        })?;
        let value = extractor.extract(probe).ok_or_else(|| {
            VerifyError::Response(format!(
                "extractor '{spec}' found no value for '{name}' in the step 1 response"
            ))
        })?;
        values.insert(name.clone(), value);
    }
    Ok(values)
}

fn own_path(attack: &str, attacker: &Role) -> Option<String> {
    let value = attacker.preferred_numeric_value(attack)?;
    http::with_last_identifier(attack, &value)
}

fn pair(auth: &AuthContext, owner: &str) -> Option<(Role, Role)> {
    let owner_role = auth.role(owner).cloned()?;
    let attacker = auth
        .session_roles()
        .into_iter()
        .find(|role| role.name != owner_role.name)
        .cloned()?;
    Some((owner_role, attacker))
}

#[async_trait]
impl Verifier for ChainVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        matches!(class, VulnClass::Idor | VulnClass::AuthBypass)
    }

    fn applies(&self, candidate: &Candidate) -> bool {
        candidate.setup.is_some() && self.supports(candidate.class)
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let Some(setup) = &candidate.setup else {
            return Ok(None);
        };
        let auth = target.auth();
        let base = target.base_url();
        if let Some(scope) = &self.scope {
            guard_in(base, scope)
                .map_err(|err| VerifyError::Response(format!("target blocked by scope: {err}")))?;
        }
        let Some((owner, attacker)) = pair(auth, &setup.role) else {
            return Ok(Some(Verdict::inconclusive(format!(
                "the chain needs the setup role '{}' plus a second configured role",
                setup.role
            ))));
        };

        let needs_mailbox = setup_uses_mailbox(setup);
        let mut mailbox_address = None;
        let mut setup_values = owner.values.clone();
        if needs_mailbox {
            let Some(provider) = &self.mailbox else {
                return Ok(Some(Verdict::inconclusive(format!(
                    "step 1 setup for {} uses the test mailbox, but no [mailbox] provider is configured",
                    owner.name
                ))));
            };
            let address = provider.allocate_address(&format!("chain-{}", owner.name));
            setup_values.insert("mailbox_address".to_string(), address.clone());
            setup_values.insert("mailbox".to_string(), address.clone());
            mailbox_address = Some(address);
        }
        let setup_template = setup_template(setup)?.render(&setup_values);
        let setup_since = OffsetDateTime::now_utc() - time::Duration::seconds(5);
        if let Some(scope) = &self.scope {
            let setup_url = absolute(base, &setup_template.path);
            if let Err(err) = scope.check_side_effects(
                &setup_template.method,
                &setup_url,
                setup_template.body.as_ref(),
            ) {
                return Ok(Some(Verdict::rejected(err.to_string())));
            }
        }
        let setup_probe = match self
            .send(auth, base, &setup_template, &owner.name, "step 1 (setup)")
            .await
        {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if !setup_probe.is_success() {
            return Ok(Some(Verdict::inconclusive(format!(
                "step 1 {} {} as {} returned HTTP {}",
                setup_template.method, setup_template.path, owner.name, setup_probe.status
            ))));
        }
        let mailbox_message = if let Some(address) = &mailbox_address {
            let wants_mailbox_extract = setup
                .extract
                .values()
                .any(|spec| mailbox_kind(spec).is_some());
            if wants_mailbox_extract {
                let provider = self
                    .mailbox
                    .as_ref()
                    .expect("mailbox provider checked before setup");
                match provider
                    .poll_messages(address, Some(setup_since), self.mailbox_timeout)
                    .await
                {
                    Ok(messages) => messages.last().cloned(),
                    Err(err) => {
                        return Ok(Some(Verdict::inconclusive(format!(
                            "mailbox poll failed: {err}"
                        ))));
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        let mailbox_summary = mailbox_message
            .as_ref()
            .map(|message| message.planner_summary());
        let values = match extract_values(&setup_probe, setup, mailbox_message.as_ref()) {
            Ok(values) => values,
            Err(err) => return Ok(Some(Verdict::inconclusive(err.to_string()))),
        };
        let resource_type = resource_type_of(&setup_template.path);
        let recordable: BTreeMap<String, String> = values
            .iter()
            .filter(|(name, _)| {
                setup
                    .extract
                    .get(*name)
                    .and_then(|spec| mailbox_kind(spec))
                    .is_none()
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        self.record_objects(base, &resource_type, &owner.name, &recordable)
            .await;

        let mut rendered = attacker.values.clone();
        rendered.extend(values.clone());
        let attack_template = candidate.template()?.render(&rendered);
        let attack_url = absolute(base, &attack_template.path);
        if let Some(scope) = &self.scope {
            if let Err(err) = guard_in(&attack_url, scope) {
                return Ok(Some(Verdict::inconclusive(format!(
                    "step 2 blocked by scope before it fired: {err}"
                ))));
            }
            if let Err(err) = scope.check_side_effects(
                &attack_template.method,
                &attack_url,
                attack_template.body.as_ref(),
            ) {
                return Ok(Some(Verdict::rejected(err.to_string())));
            }
        }
        let _mutation_lease =
            feral_core::scope::acquire_mutation_lease(&attack_template.method, &attack_url).await;

        let anon = match self
            .send(auth, base, &attack_template, ANON, "anonymous control")
            .await
        {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if anon.is_success() {
            if let Some(warning) = crate::decoy::canary_warning(
                &self.client,
                auth,
                self.scope.as_ref(),
                base,
                &anon.body,
            )
            .await
            {
                return Ok(Some(Verdict::likely(warning)));
            }
            return Ok(Some(Verdict::rejected(format!(
                "no authentication boundary: {} {} answered HTTP {} without a session",
                attack_template.method, attack_template.path, anon.status
            ))));
        }
        if !anon.is_denied() {
            return Ok(Some(Verdict::rejected(format!(
                "anonymous control returned HTTP {} instead of 401/403 or a login redirect",
                anon.status
            ))));
        }

        let graphql_request = crate::graphql::is_graphql(&attack_template);
        let read_back = if crate::state_diff::is_mutating(&attack_template, graphql_request) {
            crate::state_diff::read_back_template(&attack_template, graphql_request)
        } else {
            None
        };
        let owner_template = read_back.as_ref().unwrap_or(&attack_template);
        let owner_view = match self
            .send(auth, base, owner_template, &owner.name, "owner control")
            .await
        {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if !owner_view.is_success() || owner_view.is_empty() {
            return Ok(Some(Verdict::inconclusive(format!(
                "owner control failed: {} {} as {} returned HTTP {}",
                owner_template.method, owner_template.path, owner.name, owner_view.status
            ))));
        }
        let pre_state = owner_view.body.clone();

        let attack = match self
            .send(
                auth,
                base,
                &attack_template,
                &attacker.name,
                "step 2 (attack)",
            )
            .await
        {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if !attack.is_success() {
            return Ok(Some(Verdict::rejected(format!(
                "step 2 denied: {} {} as {} returned HTTP {}",
                attack_template.method, attack_template.path, attacker.name, attack.status
            ))));
        }
        let mut state_step = None;
        if let Some(read) = &read_back {
            let post_view = match self
                .send(auth, base, read, &owner.name, "post-mutation state control")
                .await
            {
                Ok(probe) => probe,
                Err(err) => return reject_tarpit(err).map(Some),
            };
            match crate::state_diff::mutation_check(
                &attack_template,
                graphql_request,
                &pre_state,
                &post_view.body,
            ) {
                crate::state_diff::MutationCheck::Unchanged => {
                    return Ok(Some(Verdict::rejected(format!(
                        "no_state_mutation: {} {} returned HTTP {} to {} but owner state re-read stayed identical (pre HTTP {}, post HTTP {})",
                        attack_template.method,
                        attack_template.path,
                        attack.status,
                        attacker.name,
                        owner_view.status,
                        post_view.status
                    ))));
                }
                crate::state_diff::MutationCheck::Unattributed => {
                    let diff = diff_json(
                        &crate::state_diff::normalize_volatile(&pre_state),
                        &crate::state_diff::normalize_volatile(&post_view.body),
                    );
                    return Ok(Some(Verdict::likely(format!(
                        "unattributed_state_change: {} {} changed owner state ({}) but the diff does not reflect the probe payload",
                        attack_template.method,
                        attack_template.path,
                        diff.summary(4)
                    ))));
                }
                crate::state_diff::MutationCheck::Attributed => {}
            }
            state_step = Some(format!(
                "State differential: owner re-read {} {} before HTTP {} and after HTTP {} changed",
                read.method, read.path, owner_view.status, post_view.status
            ));
        }
        if attack.is_empty() {
            return Ok(Some(Verdict::inconclusive(format!(
                "step 2 {} {} as {} returned an empty body",
                attack_template.method, attack_template.path, attacker.name
            ))));
        }

        let owner_identifiers = owner.identity_values();
        let exposed = !identity_hits(&attack.body, &owner_identifiers).is_empty();
        let matched = diff_json(&attack.body, &owner_view.body).equal;
        if !exposed && !matched {
            return Ok(Some(Verdict::rejected(format!(
                "{} {} returned HTTP {} to {} but exposed none of {}'s resource",
                attack_template.method,
                attack_template.path,
                attack.status,
                attacker.name,
                owner.name
            ))));
        }

        let mut own_step = None;
        if !exposed {
            let Some(own_path) = own_path(&attack_template.path, &attacker) else {
                return Ok(Some(Verdict::rejected(format!(
                    "{} {} returned HTTP {} to {} but exposed none of {}'s identifiers and no own-object control is possible",
                    attack_template.method,
                    attack_template.path,
                    attack.status,
                    attacker.name,
                    owner.name
                ))));
            };
            let own_template = RequestTemplate {
                path: own_path.clone(),
                ..attack_template.clone()
            };
            let own = match self
                .send(
                    auth,
                    base,
                    &own_template,
                    &attacker.name,
                    "own-object control",
                )
                .await
            {
                Ok(probe) => probe,
                Err(err) => return reject_tarpit(err).map(Some),
            };
            if !own.is_success() {
                return Ok(Some(Verdict::inconclusive(format!(
                    "own-object control failed: {} {} as {} returned HTTP {}",
                    attack_template.method, own_path, attacker.name, own.status
                ))));
            }
            if diff_json(&own.body, &attack.body).equal {
                return Ok(Some(Verdict::rejected(format!(
                    "shared resource: {} and {own_path} return the same document to {}, so there is no per-account ownership boundary",
                    attack_template.path, attacker.name
                ))));
            }
            own_step = Some(format!(
                "Own-object control: {} {} with {} -> HTTP {}",
                attack_template.method, own_path, attacker.name, own.status
            ));
        }

        let extracted = values
            .iter()
            .map(|(name, value)| format!("{name}={}", redact_secrets(value)))
            .collect::<Vec<_>>()
            .join(", ");
        let eval = format!(
            "stateful cross-account read: step 1 {} {} as {} returned HTTP {} and yielded {extracted}; \
step 2 {} {} as {} returned HTTP {} and matched {}'s view of the same resource; \
anonymous request -> HTTP {}; owner control -> HTTP {}",
            setup_template.method,
            setup_template.path,
            owner.name,
            setup_probe.status,
            attack_template.method,
            attack_template.path,
            attacker.name,
            attack.status,
            owner.name,
            anon.status,
            owner_view.status
        );
        let setup_curl = setup_template
            .render(&owner.values)
            .with_role_headers(&owner)
            .to_curl(base);
        let attack_curl = attack_template
            .render(&attacker.values)
            .with_role_headers(&attacker)
            .to_curl(base);
        let mut steps = vec![
            "Start a fresh isolated target container".to_string(),
            format!(
                "Authenticate roles {} and {} via the configured login flows",
                owner.name, attacker.name
            ),
            format!(
                "Step 1: {} {} with {} -> HTTP {}",
                setup_template.method, setup_template.path, owner.name, setup_probe.status
            ),
            format!("Extracted {extracted}"),
            format!(
                "Step 2: {} {} with {} -> HTTP {} (anonymous control HTTP {})",
                attack_template.method,
                attack_template.path,
                attacker.name,
                attack.status,
                anon.status
            ),
            format!(
                "Owner control: {} {} with {} -> HTTP {}",
                attack_template.method, attack_template.path, owner.name, owner_view.status
            ),
        ];
        if let Some(summary) = &mailbox_summary {
            let compact = summary.replace('\n', " ");
            steps.insert(
                4,
                format!(
                    "Mailbox verification message: {}",
                    compact.chars().take(240).collect::<String>()
                ),
            );
        }
        if let Some(step) = own_step {
            steps.push(step);
        }
        if let Some(step) = state_step {
            steps.push(step);
        }
        steps.push(format!("Step 1 replay: {}", redact_secrets(&setup_curl)));
        steps.push(format!("Step 2 replay: {}", redact_secrets(&attack_curl)));
        steps.push(format!(
            "Candidate technique from the ledger: {}",
            candidate.technique
        ));
        let steps: Vec<String> = steps
            .into_iter()
            .map(|step| redact_secrets(&step))
            .collect();
        if let Some(warning) = crate::decoy::canary_warning(
            &self.client,
            auth,
            self.scope.as_ref(),
            base,
            &attack.body,
        )
        .await
        {
            return Ok(Some(Verdict::likely(warning)));
        }
        let mut proof = ProofArtifact::new(
            ProofKind::DataLeak,
            redact_secrets(&redact_emails(&eval)),
            steps,
        )?
        .with_curl(redact_secrets(&format!("{setup_curl}\n{attack_curl}")));
        if let Some(warning) = crate::decoy::static_credential_warning(&attack.body) {
            proof = proof.with_warning(warning);
        }
        Ok(Some(Verdict::Confirmed(proof)))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};

    use super::*;
    use crate::auth::Role;

    #[derive(Clone)]
    struct MockState {
        notes: Arc<Mutex<Vec<(String, String, String)>>>,
        requests: Arc<AtomicUsize>,
    }

    fn user(headers: &HeaderMap) -> Option<String> {
        headers
            .get("x-user")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    async fn create_note(
        State(state): State<MockState>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        let Some(owner) = user(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        };
        let id = uuid::Uuid::new_v4().to_string();
        let text = body
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        state
            .notes
            .lock()
            .unwrap()
            .push((id.clone(), text.clone(), owner));
        (
            StatusCode::CREATED,
            Json(json!({ "data": { "id": id, "body": text } })),
        )
    }

    async fn read_note(
        State(state): State<MockState>,
        Path(id): Path<String>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        if user(&headers).is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        let notes = state.notes.lock().unwrap();
        match notes.iter().find(|(note, _, _)| note == &id) {
            Some((note, body, owner)) => (
                StatusCode::OK,
                Json(json!({ "data": { "id": note, "body": body, "owner": owner } })),
            ),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))),
        }
    }

    async fn shared(
        State(state): State<MockState>,
        Path(_id): Path<u64>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        if user(&headers).is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        (
            StatusCode::OK,
            Json(json!({ "data": { "title": "catalog item" } })),
        )
    }

    async fn link(State(state): State<MockState>) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        (
            StatusCode::CREATED,
            Json(json!({ "data": { "url": "https://evil.test/notes/1" } })),
        )
    }

    async fn spawn() -> (String, Arc<AtomicUsize>) {
        let state = MockState {
            notes: Arc::new(Mutex::new(Vec::new())),
            requests: Arc::new(AtomicUsize::new(0)),
        };
        let requests = Arc::clone(&state.requests);
        let router = Router::new()
            .route("/api/notes", post(create_note))
            .route("/api/notes/{id}", get(read_note))
            .route("/api/shared/{id}", get(shared))
            .route("/api/links", post(link))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (format!("http://{addr}"), requests)
    }

    fn auth() -> AuthContext {
        AuthContext::default()
            .with_role(Role {
                name: "user_a".to_string(),
                headers: [("x-user".to_string(), "1".to_string())]
                    .into_iter()
                    .collect(),
                values: [("uid".to_string(), "1".to_string())].into_iter().collect(),
            })
            .with_role(Role {
                name: "user_b".to_string(),
                headers: [("x-user".to_string(), "2".to_string())]
                    .into_iter()
                    .collect(),
                values: [("uid".to_string(), "2".to_string())].into_iter().collect(),
            })
    }

    fn setup(location: &str, extract: &[(&str, &str)]) -> ChainSetup {
        ChainSetup {
            role: "user_a".to_string(),
            method: "POST".to_string(),
            location: location.to_string(),
            body: Some(json!({ "body": "secret-note" }).to_string()),
            extract: extract
                .iter()
                .map(|(name, spec)| (name.to_string(), spec.to_string()))
                .collect(),
        }
    }

    fn candidate(location: &str, request: Option<RequestTemplate>, setup: ChainSetup) -> Candidate {
        Candidate {
            target: "http://127.0.0.1".to_string(),
            location: location.to_string(),
            class: VulnClass::Idor,
            technique: "chain: create then read".to_string(),
            request,
            setup: Some(setup),
        }
    }

    #[tokio::test]
    async fn confirms_a_dynamic_id_read_across_accounts() {
        let (base, requests) = spawn().await;
        let scope = Scope::new(vec![base.clone()]);
        let context = TargetContext::new(&base, None).with_auth(auth());
        let candidate = candidate(
            "GET /api/notes/{{note_id}}",
            None,
            setup("/api/notes", &[("note_id", "json:data.id")]),
        );

        let verdict = ChainVerifier::new()
            .with_scope(scope)
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("chain recipe");

        match verdict {
            Verdict::Confirmed(proof) => {
                assert_eq!(proof.kind, ProofKind::DataLeak);
                assert!(proof.evidence.contains("stateful cross-account read"));
                assert!(proof.evidence.contains("step 1"));
                assert!(proof.evidence.contains("step 2"));
                assert!(proof
                    .reproducible_steps
                    .iter()
                    .any(|step| step.starts_with("Step 1")));
                assert!(proof
                    .reproducible_steps
                    .iter()
                    .any(|step| step.starts_with("Step 2")));
                let curl = proof.curl.expect("both replay commands");
                assert!(curl.contains("-X POST"), "got {curl}");
                assert!(curl.contains("-X GET"), "got {curl}");
                assert!(curl.contains("/api/notes/"), "got {curl}");
                assert!(!curl.contains("{{note_id}}"), "got {curl}");
            }
            other => panic!("expected a confirmation, got {other:?}"),
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            4,
            "setup, anonymous control, owner control and attack must be the only requests"
        );
    }

    #[tokio::test]
    async fn discards_a_shared_endpoint_without_owner_specific_data() {
        let (base, requests) = spawn().await;
        let scope = Scope::new(vec![base.clone()]);
        let context = TargetContext::new(&base, None).with_auth(auth());
        let candidate = candidate(
            "GET /api/shared/2",
            None,
            setup("/api/notes", &[("note_id", "json:data.id")]),
        );

        let verdict = ChainVerifier::new()
            .with_scope(scope)
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("chain recipe");

        match verdict {
            Verdict::Rejected { reason } => {
                assert!(reason.contains("shared resource"), "got {reason}");
            }
            other => panic!("a shared endpoint must be discarded, got {other:?}"),
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            5,
            "setup, anonymous control, owner control, attack and own-object control"
        );
    }

    #[tokio::test]
    async fn blocks_an_out_of_scope_url_extracted_in_step_one() {
        let (base, requests) = spawn().await;
        let scope = Scope::new(vec![base.clone()]);
        let context = TargetContext::new(&base, None).with_auth(auth());
        let request = RequestTemplate {
            method: "GET".to_string(),
            path: "{{url}}".to_string(),
            headers: BTreeMap::new(),
            body: None,
        };
        let candidate = candidate(
            "GET {{url}}",
            Some(request),
            setup("/api/links", &[("url", "json:data.url")]),
        );

        let verdict = ChainVerifier::new()
            .with_scope(scope)
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("chain recipe");

        match verdict {
            Verdict::Inconclusive { reason } => {
                assert!(reason.contains("blocked by scope"), "got {reason}");
            }
            other => panic!("an out-of-scope step 2 must not run, got {other:?}"),
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "only the setup request may leave the process"
        );
    }

    #[tokio::test]
    async fn setup_extraction_persists_resource_objects_and_bucket_emits_chains() {
        let (base, _requests) = spawn().await;
        let scope = Scope::new(vec![base.clone()]);
        let context = TargetContext::new(&base, None).with_auth(auth());
        let ledger = Ledger::in_memory().await.expect("ledger");
        let bucket = Arc::new(Mutex::new(ObjectBucket::new()));
        let candidate = candidate(
            "GET /api/notes/{{note_id}}",
            None,
            setup("/api/notes", &[("note_id", "json:data.id")]),
        );
        let verdict = ChainVerifier::new()
            .with_scope(scope)
            .with_ledger(ledger.clone())
            .with_bucket(Arc::clone(&bucket))
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("chain recipe");
        assert!(matches!(verdict, Verdict::Confirmed(_)));

        let snapshot = bucket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        assert_eq!(snapshot.objects().len(), 1);
        assert_eq!(snapshot.objects()[0].resource_type, "note");
        assert_eq!(snapshot.objects()[0].role, "user_a");
        let persisted = ledger.resource_objects().await.expect("resource objects");
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].object_id, snapshot.objects()[0].object_id);
        assert_eq!(persisted[0].target, base);

        let mut combined = ObjectBucket::new();
        combined.record("note", "user_b", "note-b-1");
        combined.record("note", "user_a", "note-a-1");
        let bola = cross_role_bola_chains(&combined, &base);
        assert_eq!(bola.len(), 1);
        assert_eq!(bola[0].kind, DeterministicChainKind::CrossRoleBola);
        assert_eq!(bola[0].object_id, "note-b-1");
        assert_eq!(bola[0].steps[0].role, "user_b");
        assert_eq!(bola[0].steps[0].extract["object_id"], "json:id");
        assert!(bola[0]
            .steps
            .iter()
            .skip(1)
            .all(|step| step.role == "user_a" && step.location.contains("{{object_id}}")));
        assert!(bola[0].steps.iter().any(|step| step.method == "DELETE"));

        let uaf = post_delete_uaf_chains(&combined, &base);
        assert_eq!(uaf.len(), 1);
        assert_eq!(uaf[0].kind, DeterministicChainKind::PostDeleteUaf);
        assert_eq!(uaf[0].steps[0].role, "user_a");
        assert_eq!(uaf[0].steps[1].method, "DELETE");
        assert_eq!(uaf[0].steps[2].method, "GET");
        assert_eq!(uaf[0].steps[3].method, "PATCH");
        assert!(uaf[0]
            .steps
            .iter()
            .skip(1)
            .all(|step| step.location.contains("{{object_id}}")));
        let all = deterministic_chains(&combined, &base);
        assert!(all
            .iter()
            .any(|chain| chain.kind == DeterministicChainKind::CrossRoleBola));
        assert!(all
            .iter()
            .any(|chain| chain.kind == DeterministicChainKind::PostDeleteUaf));
    }
}
