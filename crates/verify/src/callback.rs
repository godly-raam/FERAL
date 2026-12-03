//! Out-of-band callback verifier.
//!
//! The verifier mints a per-run token and replays the candidate request
//! template with that token substituted wherever the template (or a
//! URL-shaped parameter) says `{callback}`. It only confirms when the target
//! itself fetches that exact token, and a control token that was never sent is
//! never requested.
//!
//! Two providers implement the same [`OastProvider`] seam: a local loopback
//! listener (offline / Docker targets) and an external `interactsh` server
//! (real-world targets that cannot reach the verifier host).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes::cipher::{AsyncStreamCipher, KeyIvInit};
use aes::Aes256;
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use cfb_mode::Decryptor;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

use harness_core::config::OastConfig;
use harness_core::tool::VulnClass;

use crate::auth::{RequestTemplate, Role, REQUEST_TIMEOUT};
use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::http;
use crate::proof::{ProofArtifact, ProofKind, Verdict};

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const URL_PARAMETER_HINTS: [&str; 6] = ["url", "uri", "link", "target", "image", "callback"];

/// 1x1 transparent PNG, so image-fetching sinks treat the response as an image.
const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

/// One allocated correlation probe: the URL planted in the target plus the
/// nonce its interaction must carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastProbe {
    pub id: String,
    pub url: String,
    pub nonce: String,
    /// A token that is never sent; any traffic carrying it is a false positive.
    pub control: String,
}

/// One observed out-of-band interaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastInteraction {
    pub protocol: String,
    pub remote_address: String,
    pub request: String,
}

/// Pluggable out-of-band infrastructure.
#[async_trait]
pub trait OastProvider: Send + Sync {
    /// Mint a callback URL whose interactions can be attributed to this probe.
    async fn allocate_probe(&self, label: &str) -> Result<OastProbe, VerifyError>;

    /// Wait up to `timeout` for the first interaction carrying the probe nonce.
    async fn poll(
        &self,
        probe: &OastProbe,
        timeout: Duration,
    ) -> Result<Option<OastInteraction>, VerifyError>;

    /// Whether the never-sent control token was requested (a false positive).
    async fn control_seen(&self, _probe: &OastProbe) -> bool {
        false
    }

    /// Release the provider's server-side session, where one exists.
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

/// Shared with the code-execution verifier, which needs the same per-run
/// listener to prove an injected command really ran inside the target.
pub(crate) struct CallbackListener {
    hits: Arc<Mutex<Vec<Hit>>>,
    pub(crate) port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl CallbackListener {
    pub(crate) async fn start() -> Result<Self, VerifyError> {
        // Bind all interfaces so the Docker bridge can reach the host. The port
        // is random and the token is per-run, so the listener is short-lived.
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
                .find(|hit| hit.path.contains(token))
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
            .any(|hit| hit.path.contains(token))
    }
}

impl Drop for CallbackListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Local HTTP listener: the default provider for offline and Docker targets.
pub struct LoopbackOastProvider {
    listener: CallbackListener,
    host: String,
}

impl LoopbackOastProvider {
    pub async fn start(host: impl Into<String>) -> Result<Self, VerifyError> {
        Ok(Self {
            listener: CallbackListener::start().await?,
            host: host.into(),
        })
    }
}

#[async_trait]
impl OastProvider for LoopbackOastProvider {
    async fn allocate_probe(&self, _label: &str) -> Result<OastProbe, VerifyError> {
        let nonce = Uuid::new_v4().simple().to_string();
        let control = Uuid::new_v4().simple().to_string();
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

/// External `interactsh` provider (projectdiscovery/interactsh).
///
/// Registration publishes an ephemeral RSA-2048 public key and a correlation
/// id; minted probes are `https://<nonce>.<correlation>.<server host>`. Polled
/// interactions arrive in the upstream hybrid envelope: a base64 AES-256 key
/// wrapped with RSA-OAEP-SHA256 (`aes_key`), and base64 `data` items that are
/// `16-byte IV || AES-256-CFB ciphertext` of the interaction JSON.
pub struct InteractshProvider {
    client: reqwest::Client,
    server: String,
    host: String,
    correlation: String,
    secret: String,
    private_key: RsaPrivateKey,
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
    /// Generate a keypair and register a correlation session with the server.
    pub async fn connect(config: &OastConfig) -> Result<Self, VerifyError> {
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

        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|err| VerifyError::Response(format!("interactsh keypair failed: {err}")))?;
        let pem = RsaPublicKey::from(&private_key)
            .to_public_key_pem(LineEnding::LF)
            .map_err(|err| {
                VerifyError::Response(format!("interactsh public key PEM failed: {err}"))
            })?;
        let public_key = BASE64.encode(pem);
        let correlation = correlation_id();
        let secret = Uuid::new_v4().to_string();
        let client = http::client();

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
            private_key,
        })
    }

    fn secret(&self) -> &str {
        &self.secret
    }

    /// Unwrap the polled AES-256 key with the registration private key.
    fn aes_key(&self, body: &Value) -> Option<Vec<u8>> {
        let encoded = body
            .get("aes_key")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())?;
        let encrypted = BASE64.decode(encoded).ok()?;
        let key = self
            .private_key
            .decrypt(Oaep::new::<Sha256>(), &encrypted)
            .ok()?;
        (key.len() == 32).then_some(key)
    }

    /// Decode one `data` item: a hybrid-encrypted string, a plaintext JSON
    /// string, or a plain object from a lightweight mock server.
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

/// `16-byte IV || AES-256-CFB ciphertext` -> interaction JSON.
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

/// 20 lowercase alphanumeric characters, as interactsh expects.
fn correlation_id() -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|byte| CHARSET[*byte as usize % CHARSET.len()] as char)
        .collect()
}

#[async_trait]
impl OastProvider for InteractshProvider {
    async fn allocate_probe(&self, label: &str) -> Result<OastProbe, VerifyError> {
        let nonce = format!(
            "{}{}",
            Uuid::new_v4().simple(),
            label
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric())
                .take(8)
                .collect::<String>()
        );
        Ok(OastProbe {
            url: format!("https://{}.{}.{}", nonce, self.correlation, self.host),
            id: nonce.clone(),
            nonce,
            control: Uuid::new_v4().simple().to_string(),
        })
    }

    async fn poll(
        &self,
        probe: &OastProbe,
        timeout: Duration,
    ) -> Result<Option<OastInteraction>, VerifyError> {
        let deadline = Instant::now() + timeout;
        loop {
            let response = self
                .client
                .get(format!("{}/poll", self.server))
                .query(&[("id", self.correlation.as_str()), ("secret", self.secret())])
                .timeout(REQUEST_TIMEOUT)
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
        let response = self
            .client
            .post(format!("{}/deregister", self.server))
            .timeout(REQUEST_TIMEOUT)
            .json(&json!({
                "correlation-id": self.correlation,
                "secret-key": self.secret,
            }))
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

/// Find the interaction whose `full-id` carries `nonce`.
fn interaction_from_value(entry: &Value, nonce: &str) -> Option<OastInteraction> {
    let full_id = entry
        .get("full-id")
        .or_else(|| entry.get("full_id"))
        .or_else(|| entry.get("unique-id"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !full_id.contains(nonce) {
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

#[derive(Debug)]
pub struct CallbackVerifier {
    client: reqwest::Client,
    timeout: Duration,
    oast: Option<OastConfig>,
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
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Use an external OAST provider instead of the loopback listener.
    pub fn with_oast(mut self, oast: OastConfig) -> Self {
        self.oast = Some(oast);
        self
    }

    /// Templates that name the callback explicitly, plus a generic pass that
    /// swaps every URL-shaped parameter for the callback URL.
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

    async fn provider(&self, target: &TargetContext) -> Result<Box<dyn OastProvider>, VerifyError> {
        match &self.oast {
            Some(config) if config.is_interactsh() => {
                Ok(Box::new(InteractshProvider::connect(config).await?))
            }
            _ => Ok(Box::new(
                LoopbackOastProvider::start(target.callback_host()).await?,
            )),
        }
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
                Err(err) => probes.push(format!(
                    "{} {} -> error {err}",
                    candidate_probe.method, candidate_probe.path
                )),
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

        // Some sinks only parse multipart bodies. Retry the templated body as
        // a form before giving up; the field names come from the candidate,
        // never from a hardcoded target schema.
        if interaction.is_none() {
            if let Some(Value::Object(body)) = &template
                .render(
                    &[("callback".to_string(), callback.clone())]
                        .into_iter()
                        .collect(),
                )
                .body
            {
                let url = format!(
                    "{}{}",
                    target.base_url().trim_end_matches('/'),
                    template.path
                );
                let mut form = reqwest::multipart::Form::new();
                for (key, value) in body {
                    let text = value
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| value.to_string());
                    form = form.text(key.clone(), text);
                }
                let mut request = self
                    .client
                    .post(&url)
                    .timeout(REQUEST_TIMEOUT)
                    .multipart(form);
                for (name, value) in &role.headers {
                    request = request.header(name, value);
                }
                match request.send().await {
                    Ok(response) => probes.push(format!(
                        "POST {} multipart -> HTTP {}",
                        template.path,
                        response.status()
                    )),
                    Err(err) => {
                        probes.push(format!("POST {} multipart -> error {err}", template.path))
                    }
                }
                interaction = provider.poll(&probe, PROBE_TIMEOUT).await?;
            }
        }

        if interaction.is_none() {
            interaction = provider.poll(&probe, self.timeout).await?;
        }

        let Some(interaction) = interaction else {
            return Ok(Some(Verdict::discarded(format!(
                "no out-of-band callback reached the provider; probes: {}",
                probes.join("; ")
            ))));
        };
        if !interaction.request.is_empty() && !interaction.request.contains(&token) {
            return Ok(Some(Verdict::discarded(
                "provider returned an interaction without this run's token".to_string(),
            )));
        }
        if provider.control_seen(&probe).await {
            return Ok(Some(Verdict::discarded(
                "control token was requested before it was ever sent".to_string(),
            )));
        }

        let curl = template.render(
            &[("callback".to_string(), callback.clone())]
                .into_iter()
                .collect(),
        );
        let curl = curl.to_curl(target.base_url());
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
        let provider = self.provider(target).await?;
        let result = self.replay(provider.as_ref(), target, candidate).await;
        // Drop the server-side correlation session even on failure, so
        // self-hosted servers do not accumulate orphaned registrations.
        if let Err(err) = provider.close().await {
            tracing::warn!(%err, "OAST deregistration failed");
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builds_callback_urls_and_records_hits() {
        let listener = CallbackListener::start().await.expect("listener");
        let port = listener.port;
        assert_eq!(
            listener.url("172.17.0.1", "abc"),
            format!("http://172.17.0.1:{port}/abc.png")
        );

        let response = reqwest::get(format!("http://127.0.0.1:{port}/abc.png"))
            .await
            .expect("callback request");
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

        reqwest::get(&probe.url).await.expect("callback");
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
        use rand::RngCore;
        use rsa::pkcs8::DecodePublicKey;
        use rsa::RsaPublicKey;

        #[derive(Default)]
        struct Mock {
            correlation: Mutex<String>,
            public_key: Mutex<Option<RsaPublicKey>>,
            // Plaintext interaction records the mock encrypts on /poll.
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
            let public_key = RsaPublicKey::from_public_key_pem(&pem).expect("PKCS#8 PEM");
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

            // Upstream envelope: random AES-256 key, 16-byte IV per item.
            let mut aes_key = [0u8; 32];
            OsRng.fill_bytes(&mut aes_key);
            let mut encrypted = Vec::new();
            for record in records {
                let mut iv = [0u8; 16];
                OsRng.fill_bytes(&mut iv);
                let mut buffer = record.to_string().into_bytes();
                let encryptor =
                    Encryptor::<Aes256>::new_from_slices(&aes_key, &iv).expect("AES-256-CFB init");
                encryptor.encrypt(&mut buffer);
                let mut payload = iv.to_vec();
                payload.extend(buffer);
                encrypted.push(Value::String(BASE64.encode(payload)));
            }
            let wrapped = public_key
                .encrypt(&mut OsRng, Oaep::new::<Sha256>(), &aes_key)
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

        // No interaction yet: the poll times out cleanly instead of hanging.
        assert!(provider
            .poll(&probe, Duration::from_millis(200))
            .await
            .expect("poll")
            .is_none());

        // An interaction for another nonce decrypts but must not match.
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

        // A matching interaction survives the hybrid envelope intact.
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

        // Plaintext fallbacks still parse for lightweight mock servers.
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
    fn only_ssrf_is_supported() {
        let verifier = CallbackVerifier::new();
        assert!(verifier.supports(VulnClass::Ssrf));
        assert!(!verifier.supports(VulnClass::Idor));
    }
}
