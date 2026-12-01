//! Callback verifier: proves a target initiated an out-of-band request that
//! only this verification run could have triggered.
//!
//! The verifier starts a listener on the host, mints a per-run token, points
//! the target's URL sink at `http://<docker-gateway>:<port>/<token>.png`, and
//! only confirms when the target fetches that exact token. A token that was
//! never sent is checked as a control, so a stale or spoofed hit cannot pass.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

use harness_core::tool::VulnClass;

use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::juice::{create_session, path_of, REQUEST_TIMEOUT};
use crate::proof::{ProofArtifact, ProofKind, Verdict};

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MULTIPART_SINK: &str = "/profile/image/url";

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
            client: reqwest::Client::new(),
            timeout: CALLBACK_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Juice Shop's image-link endpoint is multipart-only and takes the URL in
    /// the `imageUrl` field; a JSON body is silently ignored by its parser.
    /// A missing sink (non-Juice-Shop target) is recorded, not fatal.
    async fn try_multipart_sink(
        &self,
        base: &str,
        path: &str,
        callback: &str,
        probes: &mut Vec<String>,
    ) -> Result<(), VerifyError> {
        let session = match create_session(&self.client, base, "callback").await {
            Ok(session) => session,
            Err(err) => {
                probes.push(format!("profile-image sink unavailable: {err}"));
                return Ok(());
            }
        };

        let url = format!("{}{}", base.trim_end_matches('/'), path);
        let form = reqwest::multipart::Form::new().text("imageUrl", callback.to_string());
        let response = self
            .client
            .post(&url)
            .timeout(REQUEST_TIMEOUT)
            .multipart(form)
            .header(reqwest::header::COOKIE, format!("token={}", session.token))
            .send()
            .await?;
        probes.push(format!(
            "POST {path} multipart imageUrl={callback} -> HTTP {}",
            response.status()
        ));
        Ok(())
    }

    /// Generic probes for URL-bearing parameters on the candidate path.
    async fn probe_parameters(
        &self,
        base: &str,
        path: &str,
        callback: &str,
        probes: &mut Vec<String>,
    ) {
        let encoded: String = url::form_urlencoded::byte_serialize(callback.as_bytes()).collect();
        let base_path = path.split('?').next().unwrap_or(path);
        let mut urls = Vec::new();

        if let Some((_, query)) = path.split_once('?') {
            if let Some((key, _)) = query
                .split('&')
                .next()
                .and_then(|pair| pair.split_once('='))
            {
                urls.push(format!("{base_path}?{key}={encoded}"));
            }
        }
        urls.push(format!("{base_path}?url={encoded}"));

        for url in urls {
            let target = format!("{}{}", base.trim_end_matches('/'), url);
            match self
                .client
                .get(&target)
                .timeout(REQUEST_TIMEOUT)
                .send()
                .await
            {
                Ok(response) => probes.push(format!("GET {url} -> HTTP {}", response.status())),
                Err(err) => probes.push(format!("GET {url} -> error {err}")),
            }
        }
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
        let listener = CallbackListener::start().await?;
        let token = Uuid::new_v4().simple().to_string();
        let control = Uuid::new_v4().simple().to_string();
        let callback = listener.url(target.callback_host(), &token);
        let path = path_of(&candidate.location)?;

        let mut probes = Vec::new();
        let mut hit = None;

        let is_sink = path.contains(MULTIPART_SINK);
        // A root-level candidate has no specific path to probe, so the known
        // image-link sink is the meaningful replay for this target.
        if is_sink || path == "/" {
            let sink_path = if is_sink {
                path.as_str()
            } else {
                MULTIPART_SINK
            };
            match self
                .try_multipart_sink(target.base_url(), sink_path, &callback, &mut probes)
                .await
            {
                Ok(()) => hit = listener.wait_for(&token, PROBE_TIMEOUT).await,
                Err(err) => probes.push(format!("sink request failed: {err}")),
            }
        }

        if hit.is_none() && !is_sink {
            self.probe_parameters(target.base_url(), &path, &callback, &mut probes)
                .await;
            hit = listener.wait_for(&token, PROBE_TIMEOUT).await;
        }

        // One longer wait gives slow sinks a chance after the quick probes.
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

        let proof = ProofArtifact::new(
            ProofKind::Callback,
            format!(
                "out-of-band callback: target fetched {callback} from {} ({} {}, UA '{}') after {}; control token {} was never requested",
                hit.peer,
                hit.method,
                hit.path,
                hit.user_agent,
                probes.join("; "),
                control
            ),
            vec![
                "Start a fresh isolated target container".to_string(),
                format!(
                    "Start a callback listener on the host and mint token {token} (control {control})"
                ),
                format!(
                    "Point the target's URL sink at http://{}:{}/{token}.png",
                    target.callback_host(),
                    listener.port
                ),
                format!(
                    "Observed {} {} from {}",
                    hit.method, hit.path, hit.peer
                ),
                format!(
                    "Candidate technique from the ledger: {}",
                    candidate.technique
                ),
            ],
        )?;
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
    fn only_ssrf_is_supported() {
        let verifier = CallbackVerifier::new();
        assert!(verifier.supports(VulnClass::Ssrf));
        assert!(!verifier.supports(VulnClass::Idor));
    }
}
