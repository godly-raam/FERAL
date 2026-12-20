use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes::cipher::{AsyncStreamCipher, KeyIvInit};
use aes::Aes256;
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use cfb_mode::Decryptor;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::{Generate, PrivateKey, PublicKey};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

use harness_core::config::OastConfig;
use harness_core::ledger::{local_probe_marker, Ledger};
use harness_core::tool::VulnClass;

use crate::auth::{RequestTemplate, Role, REQUEST_TIMEOUT};
use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::http;
use crate::proof::{ProofArtifact, ProofKind, Verdict};

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const URL_PARAMETER_HINTS: [&str; 6] = ["url", "uri", "link", "target", "image", "callback"];

const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastProbe {
    pub id: String,
    pub url: String,
    pub nonce: String,
    pub control: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastInteraction {
    pub protocol: String,
    pub remote_address: String,
    pub request: String,
}

#[async_trait]
pub trait OastProvider: Send + Sync {
    async fn allocate_probe(&self, label: &str) -> Result<OastProbe, VerifyError>;

    async fn poll(
        &self,
        probe: &OastProbe,
        timeout: Duration,
    ) -> Result<Option<OastInteraction>, VerifyError>;

    async fn control_seen(&self, _probe: &OastProbe) -> bool {
        false
    }

    async fn close(&self) -> Result<(), VerifyError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hit {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) peer: String,
    pub(crate) user_agent: String,
}

pub(crate) struct CallbackListener {
    hits: Arc<Mutex<Vec<Hit>>>,
    pub(crate) port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl CallbackListener {
    pub(crate) async fn start() -> Result<Self, VerifyError> {
        let listener = TcpListener::bind("0.0.0.0:0").await?;
        let port = listener.local_addr()?.port();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::clone(&hits);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, peer)) = listener.accept().await else {
                    break;
                };
                let store = Arc::clone(&store);
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 8192];
                    let Ok(read) = socket.read(&mut buffer).await else {
                        return;
                    };
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    let mut lines = request.lines();
                    let first = lines.next().unwrap_or_default();
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let path = parts.next().unwrap_or_default().to_string();
                    let user_agent = lines
                        .find_map(|line| {
                            line.strip_prefix("User-Agent: ")
                                .or_else(|| line.strip_prefix("user-agent: "))
                        })
                        .unwrap_or("")
                        .trim()
                        .to_string();

                    store
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(Hit {
                            method,
                            path,
                            peer: peer.to_string(),
                            user_agent,
                        });

                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        PNG.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(PNG).await;
                });
            }
        });

        Ok(Self { hits, port, task })
    }

    pub(crate) fn url(&self, host: &str, token: &str) -> String {
        format!("http://{host}:{}/{token}.png", self.port)
    }

    pub(crate) async fn wait_for(&self, token: &str, timeout: Duration) -> Option<Hit> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(hit) = self
                .hits
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .find(|hit| path_has_marker(&hit.path, token))
                .cloned()
            {
                return Some(hit);
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub(crate) fn saw(&self, token: &str) -> bool {
        self.hits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .any(|hit| path_has_marker(&hit.path, token))
    }
}

fn path_has_marker(path: &str, marker: &str) -> bool {
    contains_marker(path, marker)
}

fn contains_marker(text: &str, marker: &str) -> bool {
    !marker.is_empty()
        && text.match_indices(marker).any(|(start, _)| {
            let before = text[..start].chars().next_back();
            let after = text[start + marker.len()..].chars().next();
            !before.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '-')
                && !after.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        })
}

impl Drop for CallbackListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct LoopbackOastProvider {
    listener: CallbackListener,
    host: String,
    ledger: Option<Ledger>,
}

impl LoopbackOastProvider {
    pub async fn start(host: impl Into<String>) -> Result<Self, VerifyError> {
        Self::start_with_ledger(host, None).await
    }

    pub async fn start_with_ledger(
        host: impl Into<String>,
        ledger: Option<Ledger>,
    ) -> Result<Self, VerifyError> {
        Ok(Self {
            listener: CallbackListener::start().await?,
            host: host.into(),
            ledger,
        })
    }
}

async fn allocate_markers(
    ledger: Option<&Ledger>,
    nonce_kind: &str,
    control_kind: &str,
) -> Result<(String, String), VerifyError> {
    match ledger {
        Some(ledger) => {
            let nonce = ledger
                .allocate_probe_marker(nonce_kind)
                .await
                .map_err(|err| {
                    VerifyError::Response(format!("probe marker allocation failed: {err}"))
                })?;
            let control = ledger
                .allocate_probe_marker(control_kind)
                .await
                .map_err(|err| {
                    VerifyError::Response(format!("probe marker allocation failed: {err}"))
                })?;
            Ok((nonce, control))
        }
        None => Ok((local_probe_marker(), local_probe_marker())),
    }
}

#[async_trait]
impl OastProvider for LoopbackOastProvider {
    async fn allocate_probe(&self, _label: &str) -> Result<OastProbe, VerifyError> {
        let (nonce, control) =
            allocate_markers(self.ledger.as_ref(), "callback_nonce", "callback_control").await?;
        Ok(OastProbe {
            url: self.listener.url(&self.host, &nonce),
            id: nonce.clone(),
            nonce,
            control,
        })
    }

    async fn poll(
        &self,
        probe: &OastProbe,
        timeout: Duration,
    ) -> Result<Option<OastInteraction>, VerifyError> {
        Ok(self
            .listener
            .wait_for(&probe.nonce, timeout)
            .await
            .map(|hit| OastInteraction {
                protocol: "http".to_string(),
                remote_address: hit.peer,
                request: format!(
                    "{} {} (user-agent '{}')",
                    hit.method, hit.path, hit.user_agent
                ),
            }))
    }

    async fn control_seen(&self, probe: &OastProbe) -> bool {
        self.listener.saw(&probe.control)
    }
}

impl std::fmt::Debug for LoopbackOastProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoopbackOastProvider")
            .field("host", &self.host)
            .field("port", &self.listener.port)
            .finish()
    }
}

pub struct InteractshProvider {
    client: reqwest::Client,
    server: String,
    host: String,
    correlation: String,
    secret: String,
    token: Option<String>,
    private_key: PrivateKey,
    ledger: Option<Ledger>,
}

impl std::fmt::Debug for InteractshProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InteractshProvider")
            .field("server", &self.server)
            .field("correlation", &self.correlation)
            .finish_non_exhaustive()
    }
}

impl InteractshProvider {
    pub async fn connect(config: &OastConfig) -> Result<Self, VerifyError> {
        Self::connect_with_ledger(config, None).await
    }

    pub async fn connect_with_ledger(
        config: &OastConfig,
        ledger: Option<Ledger>,
    ) -> Result<Self, VerifyError> {
        let server_url = config.server_url.clone().ok_or_else(|| {
            VerifyError::Response(
                "verify.oast.server_url is required for provider = \"interactsh\"".to_string(),
            )
        })?;
        let server = server_url.trim_end_matches('/').to_string();
        let host = server
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(&server)
            .split('/')
            .next()
            .unwrap_or_default()
            .split(':')
            .next()
            .unwrap_or_default()
            .to_string();
        if host.is_empty() {
            return Err(VerifyError::Response(format!(
                "cannot derive a host from oast server_url '{server_url}'"
            )));
        }

        let private_key = PrivateKey::generate();
        let pem = PublicKey::from(&private_key)
            .to_public_key_pem(LineEnding::LF)
            .map_err(|err| {
                VerifyError::Response(format!("interactsh public key PEM failed: {err}"))
            })?;
        let public_key = BASE64.encode(pem);
        let correlation = correlation_id();
        let secret = Uuid::new_v4().to_string();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let mut request = client
            .post(format!("{server}/register"))
            .timeout(REQUEST_TIMEOUT)
            .json(&json!({
                "public-key": public_key,
                "secret-key": secret,
                "correlation-id": correlation,
            }));
        if let Some(token) = config.token.as_deref().filter(|token| !token.is_empty()) {
            request = request.header("Authorization", token);
        }
        let response = request
            .send()
            .await
            .map_err(|err| VerifyError::Response(format!("interactsh register failed: {err}")))?;
        if !response.status().is_success() {
            return Err(VerifyError::Response(format!(
                "interactsh register returned HTTP {}",
                response.status().as_u16()
            )));
        }

        Ok(Self {
            client,
            server,
            host,
            correlation,
            secret,
            token: config.token.clone().filter(|token| !token.is_empty()),
            private_key,
            ledger,
        })
    }

    fn secret(&self) -> &str {
        &self.secret
    }

    fn aes_key(&self, body: &Value) -> Option<Vec<u8>> {
        let encoded = body
            .get("aes_key")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())?;
        let encrypted = BASE64.decode(encoded).ok()?;
        let key = self.private_key.oaep_decrypt::<Sha256>(&encrypted).ok()?;
        (key.len() == 32).then_some(key)
    }

    fn decode_entry(
        &self,
        entry: &Value,
        aes_key: Option<&[u8]>,
        nonce: &str,
    ) -> Option<OastInteraction> {
        match entry {
            Value::Object(_) => interaction_from_value(entry, nonce),
            Value::String(text) => {
                if let Some(key) = aes_key {
                    if let Some(record) = decrypt_item(text, key) {
                        return interaction_from_value(&record, nonce);
                    }
                }
                if let Ok(record) = serde_json::from_str::<Value>(text) {
                    return interaction_from_value(&record, nonce);
                }
                let decoded = BASE64.decode(text).ok()?;
                let record = serde_json::from_slice::<Value>(&decoded).ok()?;
                interaction_from_value(&record, nonce)
            }
            _ => None,
        }
    }
}

fn decrypt_item(payload: &str, key: &[u8]) -> Option<Value> {
    let mut raw = BASE64.decode(payload).ok()?;
    if raw.len() <= 16 {
        return None;
    }
    let (iv, ciphertext) = raw.split_at_mut(16);
    let decryptor = Decryptor::<Aes256>::new_from_slices(key, iv).ok()?;
    decryptor.decrypt(ciphertext);
    serde_json::from_slice(ciphertext).ok()
}

fn correlation_id() -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).expect("os rng");
    bytes
        .iter()
        .map(|byte| CHARSET[*byte as usize % CHARSET.len()] as char)
        .collect()
}

#[async_trait]
impl OastProvider for InteractshProvider {
    async fn allocate_probe(&self, _label: &str) -> Result<OastProbe, VerifyError> {
        let (nonce, control) =
            allocate_markers(self.ledger.as_ref(), "callback_nonce", "callback_control").await?;
        Ok(OastProbe {
            url: format!("https://{}.{}.{}", nonce, self.correlation, self.host),
            id: nonce.clone(),
            nonce,
            control,
        })
    }

    async fn poll(
        &self,
        probe: &OastProbe,
        timeout: Duration,
    ) -> Result<Option<OastInteraction>, VerifyError> {
        let deadline = Instant::now() + timeout;
        loop {
            let mut poll = self
                .client
                .get(format!("{}/poll", self.server))
                .query(&[("id", self.correlation.as_str()), ("secret", self.secret())])
                .timeout(REQUEST_TIMEOUT);
            if let Some(token) = &self.token {
                poll = poll.header("Authorization", token);
            }
            let response = poll
                .send()
                .await
                .map_err(|err| VerifyError::Response(format!("interactsh poll failed: {err}")))?;
            if response.status().is_success() {
                let body: Value = response.json().await.unwrap_or(Value::Null);
                let aes_key = self.aes_key(&body);
                let entries = body
                    .get("data")
                    .and_then(Value::as_array)
                    .or_else(|| body.get("interactions").and_then(Value::as_array));
                if let Some(entries) = entries {
                    for entry in entries {
                        if let Some(interaction) =
                            self.decode_entry(entry, aes_key.as_deref(), &probe.nonce)
                        {
                            return Ok(Some(interaction));
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn close(&self) -> Result<(), VerifyError> {
        let mut deregister = self
            .client
            .post(format!("{}/deregister", self.server))
            .timeout(REQUEST_TIMEOUT)
            .json(&json!({
                "correlation-id": self.correlation,
                "secret-key": self.secret,
            }));
        if let Some(token) = &self.token {
            deregister = deregister.header("Authorization", token);
        }
        let response = deregister
            .send()
            .await
            .map_err(|err| VerifyError::Response(format!("interactsh deregister failed: {err}")))?;
        if !response.status().is_success() {
            return Err(VerifyError::Response(format!(
                "interactsh deregister returned HTTP {}",
                response.status().as_u16()
            )));
        }
        Ok(())
    }
}

fn interaction_from_value(entry: &Value, nonce: &str) -> Option<OastInteraction> {
    let full_id = entry
        .get("full-id")
        .or_else(|| entry.get("full_id"))
        .or_else(|| entry.get("unique-id"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !contains_marker(full_id, nonce) {
        if !full_id.is_empty() {
            tracing::warn!(
                expected = %nonce,
                observed = %full_id,
                "ignoring callback interaction with mismatched probe marker"
            );
        }
        return None;
    }
    let protocol = entry
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("dns");
    let remote = entry
        .get("remote-address")
        .or_else(|| entry.get("remote_address"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let request = entry
        .get("raw-request")
        .or_else(|| entry.get("raw_request"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    Some(OastInteraction {
        protocol: protocol.to_string(),
        remote_address: remote.to_string(),
        request: request.chars().take(300).collect(),
    })
}

pub struct CallbackVerifier {
    client: reqwest::Client,
    timeout: Duration,
    oast: Option<OastConfig>,
    provider: tokio::sync::Mutex<Option<Arc<InteractshProvider>>>,
    ledger: Option<Ledger>,
}

impl Default for CallbackVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl CallbackVerifier {
    pub fn new() -> Self {
        Self {
            client: http::client(),
            timeout: CALLBACK_TIMEOUT,
            oast: None,
            provider: tokio::sync::Mutex::new(None),
            ledger: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_oast(mut self, oast: OastConfig) -> Self {
        self.oast = Some(oast);
        self
    }

    pub fn with_ledger(mut self, ledger: Ledger) -> Self {
        self.ledger = Some(ledger);
        self
    }

    fn probes(template: &RequestTemplate, callback: &str) -> Vec<RequestTemplate> {
        let mut values = std::collections::BTreeMap::new();
        values.insert("callback".to_string(), callback.to_string());
        let rendered = template.render(&values);
        let mut probes = vec![rendered.clone()];

        if rendered.path.contains(callback) {
            return probes;
        }

        let (route, query) = match rendered.path.split_once('?') {
            Some((route, query)) => (route.to_string(), query.to_string()),
            None => (rendered.path.clone(), String::new()),
        };
        let mut keys: Vec<String> = query
            .split('&')
            .filter_map(|pair| pair.split_once('=').map(|(key, _)| key.to_string()))
            .collect();
        if keys.is_empty() {
            keys = URL_PARAMETER_HINTS
                .iter()
                .map(|key| key.to_string())
                .collect();
        }
        for key in keys {
            let mut probe = rendered.clone();
            probe.path = format!("{route}?{key}={}", encode(callback));
            probes.push(probe);
        }

        if let Some(Value::Object(body)) = &rendered.body {
            for key in body.keys() {
                let mut probe = rendered.clone();
                probe.body = Some(json!({ key: callback }));
                probes.push(probe);
            }
        }
        probes
    }

    async fn interactsh_provider(
        &self,
        config: &OastConfig,
    ) -> Result<Arc<InteractshProvider>, VerifyError> {
        let mut provider = self.provider.lock().await;
        if let Some(provider) = provider.as_ref() {
            return Ok(Arc::clone(provider));
        }
        let connected =
            Arc::new(InteractshProvider::connect_with_ledger(config, self.ledger.clone()).await?);
        *provider = Some(Arc::clone(&connected));
        Ok(connected)
    }
}

impl Drop for CallbackVerifier {
    fn drop(&mut self) {
        let Some(provider) = self.provider.get_mut().take() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            if let Err(err) = provider.close().await {
                tracing::warn!(%err, "interactsh deregistration failed");
            }
        });
    }
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

impl CallbackVerifier {
    async fn replay(
        &self,
        provider: &dyn OastProvider,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let probe = provider.allocate_probe("ssrf").await?;
        let callback = probe.url.clone();
        let token = probe.nonce.clone();
        let control = probe.control.clone();
        if let Some(ledger) = &self.ledger {
            for marker in [&token, &control] {
                let tracked = ledger.probe_marker_tracked(marker).await.map_err(|err| {
                    VerifyError::Response(format!("probe marker check failed: {err}"))
                })?;
                if !tracked {
                    tracing::warn!(marker = %marker, "rejecting untracked probe marker");
                    return Ok(Some(Verdict::rejected(
                        "probe marker was not allocated in the ledger".to_string(),
                    )));
                }
            }
        }
        let template = candidate.template()?;
        let role = target
            .auth()
            .session_roles()
            .first()
            .map(|role| (*role).clone())
            .unwrap_or_else(Role::anon);

        let mut probes = Vec::new();
        let mut interaction = None;
        for candidate_probe in CallbackVerifier::probes(&template, &callback) {
            match target
                .auth()
                .send(
                    &self.client,
                    target.base_url(),
                    &candidate_probe,
                    &role,
                    REQUEST_TIMEOUT,
                )
                .await
            {
                Ok(response) => probes.push(format!(
                    "{} {} -> HTTP {}",
                    candidate_probe.method, candidate_probe.path, response.status
                )),
                Err(err) => {
                    if let Some(reason) = err.tarpit_reason() {
                        return Ok(Some(Verdict::rejected(format!(
                            "tarpit_or_timeout: {} {}: {reason}",
                            candidate_probe.method, candidate_probe.path
                        ))));
                    }
                    probes.push(format!(
                        "{} {} -> error {err}",
                        candidate_probe.method, candidate_probe.path
                    ))
                }
            }
            match provider.poll(&probe, PROBE_TIMEOUT).await {
                Ok(Some(found)) => {
                    interaction = Some(found);
                    break;
                }
                Ok(None) => {}
                Err(err) => probes.push(format!("callback poll error: {err}")),
            }
        }

        if interaction.is_none() {
            let rendered = template.render(
                &[("callback".to_string(), callback.clone())]
                    .into_iter()
                    .collect(),
            );
            if let Some(Value::Object(body)) = &rendered.body {
                let mut fields = std::collections::BTreeMap::new();
                for (key, value) in body {
                    let text = value
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| value.to_string());
                    fields.insert(key.clone(), text);
                }
                let multipart = RequestTemplate {
                    method: "POST".to_string(),
                    path: rendered.path.clone(),
                    headers: rendered.headers.clone(),
                    body: None,
                };
                match target
                    .auth()
                    .send_multipart(
                        &self.client,
                        target.base_url(),
                        &multipart,
                        &role,
                        &fields,
                        REQUEST_TIMEOUT,
                    )
                    .await
                {
                    Ok(response) => probes.push(format!(
                        "POST {} multipart -> HTTP {}",
                        multipart.path, response.status
                    )),
                    Err(err) => {
                        if let Some(_reason) = err.tarpit_reason() {
                            return Ok(Some(Verdict::rejected(format!(
                                "tarpit_or_timeout: POST {} multipart",
                                multipart.path
                            ))));
                        }
                        probes.push(format!("POST {} multipart -> error {err}", multipart.path))
                    }
                }
                interaction = provider.poll(&probe, PROBE_TIMEOUT).await?;
            }
        }

        if interaction.is_none() {
            interaction = provider.poll(&probe, self.timeout).await?;
        }

        let Some(interaction) = interaction else {
            return Ok(Some(Verdict::rejected(format!(
                "no out-of-band callback reached the provider; probes: {}",
                probes.join("; ")
            ))));
        };
        if !interaction.request.is_empty() && !contains_marker(&interaction.request, &token) {
            tracing::warn!(
                expected = %token,
                observed = %interaction.request,
                "rejecting callback interaction with unexpected probe marker"
            );
            return Ok(Some(Verdict::rejected(
                "provider returned an interaction without this run's token".to_string(),
            )));
        }
        if provider.control_seen(&probe).await {
            tracing::warn!(control = %control, "rejecting callback with premature control probe marker");
            return Ok(Some(Verdict::rejected(
                "control token was requested before it was ever sent".to_string(),
            )));
        }

        let curl = template.render(
            &[("callback".to_string(), callback.clone())]
                .into_iter()
                .collect(),
        );
        let curl = curl.with_role_headers(&role).to_curl(target.base_url());
        let proof = ProofArtifact::new(
            ProofKind::Callback,
            format!(
                "out-of-band callback: target fetched {callback} from {} ({} protocol, request '{}') after {}; control token {control} was never requested",
                interaction.remote_address,
                interaction.protocol,
                interaction.request,
                probes.join("; ")
            ),
            vec![
                "Start a fresh isolated target container".to_string(),
                format!("Allocate an OAST probe and mint token {token} (control {control})"),
                format!("Send the candidate request with the URL parameter set to {callback}"),
                format!(
                    "Observed {} interaction from {}: {}",
                    interaction.protocol, interaction.remote_address, interaction.request
                ),
                format!("Replay: {curl}"),
                format!("Candidate technique from the ledger: {}", candidate.technique),
            ],
        )?
        .with_curl(curl);
        Ok(Some(Verdict::Confirmed(proof)))
    }
}

#[async_trait]
impl Verifier for CallbackVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        class == VulnClass::Ssrf
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        match &self.oast {
            Some(config) if config.is_interactsh() => {
                let provider = self.interactsh_provider(config).await?;
                self.replay(provider.as_ref(), target, candidate).await
            }
            _ => {
                let provider = LoopbackOastProvider::start_with_ledger(
                    target.callback_host(),
                    self.ledger.clone(),
                )
                .await?;
                self.replay(&provider, target, candidate).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn fetch(url: &str) -> reqwest::Response {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
            .get(url)
            .send()
            .await
            .expect("loopback request")
    }

    #[tokio::test]
    async fn builds_callback_urls_and_records_hits() {
        let listener = CallbackListener::start().await.expect("listener");
        let port = listener.port;
        assert_eq!(
            listener.url("172.17.0.1", "abc"),
            format!("http://172.17.0.1:{port}/abc.png")
        );

        let response = fetch(&format!("http://127.0.0.1:{port}/abc.png")).await;
        assert_eq!(response.status(), 200);

        let hit = listener
            .wait_for("abc", Duration::from_secs(2))
            .await
            .expect("hit");
        assert!(hit.path.contains("abc.png"));
        assert!(!listener.saw("another-token"));
    }

    #[tokio::test]
    async fn loopback_provider_allocates_and_polls() {
        let provider = LoopbackOastProvider::start("127.0.0.1")
            .await
            .expect("provider");
        let probe = provider.allocate_probe("ssrf").await.expect("probe");
        assert!(probe.url.starts_with("http://127.0.0.1:"));
        assert!(probe.url.contains(&probe.nonce));

        fetch(&probe.url).await;
        let interaction = provider
            .poll(&probe, Duration::from_secs(2))
            .await
            .expect("poll")
            .expect("interaction");
        assert_eq!(interaction.protocol, "http");
        assert!(!provider.control_seen(&probe).await);
    }

    #[tokio::test]
    async fn interactsh_provider_registers_decrypts_and_deregisters() {
        use std::sync::Mutex;

        use axum::extract::{Query, State};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use cfb_mode::Encryptor;
        use rsa::pkcs8::DecodePublicKey;
        use rsa::PublicKey;

        #[derive(Default)]
        struct Mock {
            correlation: Mutex<String>,
            public_key: Mutex<Option<PublicKey>>,
            interactions: Mutex<Vec<Value>>,
            deregistered: Mutex<u32>,
        }

        async fn register(State(mock): State<Arc<Mock>>, Json(body): Json<Value>) -> Json<Value> {
            let correlation = body
                .get("correlation-id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let pem = BASE64
                .decode(
                    body.get("public-key")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                )
                .expect("base64 public key");
            let pem = String::from_utf8(pem).expect("PEM UTF-8");
            let public_key = PublicKey::from_public_key_pem(&pem).expect("PKCS#8 PEM");
            *mock.public_key.lock().unwrap() = Some(public_key);
            *mock.correlation.lock().unwrap() = correlation.clone();
            assert!(body.get("secret-key").and_then(Value::as_str).is_some());
            Json(json!({ "message": "registration successful" }))
        }

        async fn deregister(State(mock): State<Arc<Mock>>, Json(body): Json<Value>) -> Json<Value> {
            assert!(body.get("correlation-id").is_some());
            assert!(body.get("secret-key").is_some());
            *mock.deregistered.lock().unwrap() += 1;
            Json(json!({ "message": "deregistered" }))
        }

        async fn poll(
            State(mock): State<Arc<Mock>>,
            Query(params): Query<std::collections::HashMap<String, String>>,
        ) -> Json<Value> {
            let correlation = mock.correlation.lock().unwrap().clone();
            if params.get("id").map(String::as_str) != Some(correlation.as_str()) {
                return Json(json!({ "data": [] }));
            }
            let records: Vec<Value> = mock.interactions.lock().unwrap().drain(..).collect();
            if records.is_empty() {
                return Json(json!({ "data": [] }));
            }
            let public_key = mock
                .public_key
                .lock()
                .unwrap()
                .clone()
                .expect("registered public key");

            let mut aes_key = [0u8; 32];
            getrandom::fill(&mut aes_key).expect("os rng");
            let mut encrypted = Vec::new();
            for record in records {
                let mut iv = [0u8; 16];
                getrandom::fill(&mut iv).expect("os rng");
                let mut buffer = record.to_string().into_bytes();
                let encryptor =
                    Encryptor::<Aes256>::new_from_slices(&aes_key, &iv).expect("AES-256-CFB init");
                encryptor.encrypt(&mut buffer);
                let mut payload = iv.to_vec();
                payload.extend(buffer);
                encrypted.push(Value::String(BASE64.encode(payload)));
            }
            let wrapped = public_key
                .oaep_encrypt::<Sha256>(&aes_key)
                .expect("RSA-OAEP wrap");
            Json(json!({
                "data": encrypted,
                "aes_key": BASE64.encode(wrapped),
                "tlddata": [],
            }))
        }

        let mock = Arc::new(Mock::default());
        let app = Router::new()
            .route("/register", post(register))
            .route("/deregister", post(deregister))
            .route("/poll", get(poll))
            .with_state(Arc::clone(&mock));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let config = OastConfig {
            provider: "interactsh".to_string(),
            server_url: Some(format!("http://{addr}")),
            token: Some("registration-token".to_string()),
        };
        let provider = InteractshProvider::connect(&config)
            .await
            .expect("register");
        let correlation = mock.correlation.lock().unwrap().clone();
        assert_eq!(correlation.len(), 20, "interactsh correlation id length");
        assert!(
            correlation
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit()),
            "correlation id must be lowercase alphanumeric: {correlation}"
        );
        assert!(
            mock.public_key.lock().unwrap().is_some(),
            "public key registered"
        );

        let probe = provider.allocate_probe("ssrf").await.expect("probe");
        assert!(probe.url.starts_with("https://"));
        assert!(probe.url.contains(&probe.nonce));
        assert!(probe.url.ends_with(&format!(".{}", "127.0.0.1")));

        assert!(provider
            .poll(&probe, Duration::from_millis(200))
            .await
            .expect("poll")
            .is_none());

        mock.interactions.lock().unwrap().push(json!({
            "full-id": "someone-else",
            "protocol": "dns",
            "remote-address": "203.0.113.9"
        }));
        assert!(provider
            .poll(&probe, Duration::from_millis(200))
            .await
            .expect("poll")
            .is_none());

        mock.interactions.lock().unwrap().push(json!({
            "full-id": format!("{}.{}", probe.nonce, correlation),
            "unique-id": probe.nonce,
            "protocol": "http",
            "remote-address": "203.0.113.7",
            "raw-request": format!("GET / HTTP/1.1\r\nHost: {}", probe.url)
        }));
        let interaction = provider
            .poll(&probe, Duration::from_secs(2))
            .await
            .expect("poll")
            .expect("decrypted interaction");
        assert_eq!(interaction.protocol, "http");
        assert_eq!(interaction.remote_address, "203.0.113.7");
        assert!(interaction.request.contains(&probe.nonce));

        let plain = json!({"full-id": probe.nonce, "protocol": "dns"}).to_string();
        assert!(provider
            .decode_entry(&Value::String(plain), None, &probe.nonce)
            .is_some());
        assert!(provider
            .decode_entry(
                &json!({"full-id": probe.nonce, "remote-address": "198.51.100.2"}),
                None,
                &probe.nonce
            )
            .is_some());

        provider.close().await.expect("deregister");
        assert_eq!(*mock.deregistered.lock().unwrap(), 1);
    }

    #[test]
    fn probes_include_explicit_and_url_shaped_parameters() {
        let template =
            RequestTemplate::from_location(r#"POST /profile/image/url {"imageUrl":"{callback}"}"#)
                .expect("template");
        let probes = CallbackVerifier::probes(&template, "http://cb:9/t.png");
        assert_eq!(
            probes[0].body.as_ref().unwrap()["imageUrl"],
            "http://cb:9/t.png"
        );

        let generic = RequestTemplate::get("/fetch?src=x");
        let probes = CallbackVerifier::probes(&generic, "http://cb:9/t.png");
        assert!(probes
            .iter()
            .any(|probe| probe.path.contains("src=http%3A%2F%2Fcb")));
    }

    #[test]
    fn interactions_are_attributed_to_the_matching_nonce() {
        let entry = json!({ "full-id": "abc123.correlation.example", "protocol": "dns" });
        assert!(interaction_from_value(&entry, "abc123").is_some());
        assert!(interaction_from_value(&entry, "other").is_none());
    }

    #[tokio::test]
    async fn one_registration_serves_multiple_candidates_with_distinct_nonces() {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicU32, Ordering};

        use axum::extract::{Query, State};
        use axum::routing::{get, post};
        use axum::{Json, Router};

        #[derive(Default)]
        struct Mock {
            registers: AtomicU32,
            deregisters: AtomicU32,
        }

        async fn register(State(mock): State<Arc<Mock>>, Json(_body): Json<Value>) -> Json<Value> {
            mock.registers.fetch_add(1, Ordering::SeqCst);
            Json(json!({ "message": "registration successful" }))
        }

        async fn deregister(
            State(mock): State<Arc<Mock>>,
            Json(_body): Json<Value>,
        ) -> Json<Value> {
            mock.deregisters.fetch_add(1, Ordering::SeqCst);
            Json(json!({ "message": "deregistered" }))
        }

        async fn poll() -> Json<Value> {
            Json(json!({ "data": [] }))
        }

        async fn fetch(
            State(seen): State<Arc<Mutex<Vec<String>>>>,
            Query(params): Query<HashMap<String, String>>,
        ) -> &'static str {
            seen.lock()
                .unwrap()
                .push(params.get("url").cloned().unwrap_or_default());
            "ok"
        }

        let mock = Arc::new(Mock::default());
        let app = Router::new()
            .route("/register", post(register))
            .route("/deregister", post(deregister))
            .route("/poll", get(poll))
            .with_state(Arc::clone(&mock));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let target_app = Router::new()
            .route("/fetch", get(fetch))
            .with_state(Arc::clone(&seen));
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(target_listener, target_app).await.unwrap();
        });

        let config = OastConfig {
            provider: "interactsh".to_string(),
            server_url: Some(format!("http://{addr}")),
            token: None,
        };
        let verifier = CallbackVerifier::new()
            .with_timeout(Duration::from_millis(50))
            .with_oast(config);
        let base = format!("http://{target_addr}");
        let target = TargetContext::new(base.clone(), None);
        for technique in ["first candidate", "second candidate"] {
            let candidate = Candidate {
                target: base.clone(),
                location: "/fetch?url={callback}".to_string(),
                class: VulnClass::Ssrf,
                technique: technique.to_string(),
                request: None,
                setup: None,
            };
            let verdict = verifier.verify(&target, &candidate).await.expect("verify");
            assert!(matches!(verdict, Some(Verdict::Rejected { .. })));
        }

        assert_eq!(
            mock.registers.load(Ordering::SeqCst),
            1,
            "one registration must serve every candidate"
        );
        let urls = seen.lock().unwrap().clone();
        assert_eq!(urls.len(), 2, "each candidate sends its own callback URL");
        assert_ne!(urls[0], urls[1]);
        let label = |url: &str, index: usize| {
            url.trim_start_matches("https://")
                .split('.')
                .nth(index)
                .map(str::to_string)
        };
        assert_ne!(label(&urls[0], 0), label(&urls[1], 0));
        assert_eq!(label(&urls[0], 1), label(&urls[1], 1));
        assert!(label(&urls[0], 1).is_some());

        drop(verifier);
        for _ in 0..100 {
            if mock.deregisters.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(mock.deregisters.load(Ordering::SeqCst), 1);
    }
}
