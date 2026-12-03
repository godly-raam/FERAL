//! Out-of-band callback verifier.
//!
//! The verifier starts a listener on the host, mints a per-run token, and
//! replays the candidate request template with that token substituted wherever
//! the template (or a URL-shaped parameter) says `{callback}`. It only confirms
//! when the target itself fetches that exact token, and a control token that
//! was never sent is never requested.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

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

#[derive(Debug)]
pub struct CallbackVerifier {
    client: reqwest::Client,
    timeout: Duration,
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
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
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
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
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
        let listener = CallbackListener::start().await?;
        let token = Uuid::new_v4().simple().to_string();
        let control = Uuid::new_v4().simple().to_string();
        let callback = listener.url(target.callback_host(), &token);
        let template = candidate.template()?;
        let role = target
            .auth()
            .session_roles()
            .first()
            .map(|role| (*role).clone())
            .unwrap_or_else(Role::anon);

        let mut probes = Vec::new();
        let mut hit = None;
        for probe in CallbackVerifier::probes(&template, &callback) {
            match http::send(
                &self.client,
                target.base_url(),
                &probe,
                &role,
                REQUEST_TIMEOUT,
            )
            .await
            {
                Ok(response) => probes.push(format!(
                    "{} {} -> HTTP {}",
                    probe.method, probe.path, response.status
                )),
                Err(err) => probes.push(format!("{} {} -> error {err}", probe.method, probe.path)),
            }
            if let Some(found) = listener.wait_for(&token, PROBE_TIMEOUT).await {
                hit = Some(found);
                break;
            }
        }

        // Some sinks only parse multipart bodies. Retry the templated body as
        // a form before giving up; the field names come from the candidate,
        // never from a hardcoded target schema.
        if hit.is_none() {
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
                hit = listener.wait_for(&token, PROBE_TIMEOUT).await;
            }
        }

        if hit.is_none() {
            hit = listener.wait_for(&token, self.timeout).await;
        }

        let Some(hit) = hit else {
            return Ok(Some(Verdict::discarded(format!(
                "no out-of-band callback reached the verifier listener; probes: {}",
                probes.join("; ")
            ))));
        };
        if !hit.path.contains(&token) {
            return Ok(Some(Verdict::discarded(
                "listener received traffic without this run's token".to_string(),
            )));
        }
        if listener.saw(&control) {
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
                "out-of-band callback: target fetched {callback} from {} ({} {}, UA '{}') after {}; control token {control} was never requested",
                hit.peer,
                hit.method,
                hit.path,
                hit.user_agent,
                probes.join("; ")
            ),
            vec![
                "Start a fresh isolated target container".to_string(),
                format!(
                    "Start a callback listener on the host and mint token {token} (control {control})"
                ),
                format!(
                    "Send the candidate request with the URL parameter set to http://{}:{}/{token}.png",
                    target.callback_host(),
                    listener.port
                ),
                format!("Observed {} {} from {}", hit.method, hit.path, hit.peer),
                format!("Replay: {curl}"),
                format!("Candidate technique from the ledger: {}", candidate.technique),
            ],
        )?
        .with_curl(curl);
        Ok(Some(Verdict::Confirmed(proof)))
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
