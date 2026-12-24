use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use feral_core::attestation::sha256_hex;
use feral_core::ledger::{local_probe_marker, Ledger};
use feral_core::scope::{guard_in, Scope};
use feral_core::tool::VulnClass;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::proof::{ProofArtifact, ProofKind, Verdict};

const CANARY_BINDING: &str = "__feralCanary";
const CANARY_SCRIPT: &str = r#"(function(){
  window.__feralCanaryHits = [];
  const originalConsoleLog = console.log.bind(console);
  window.__feralConsoleLog = originalConsoleLog;
  const report = function(value) {
    const text = String(value);
    try { window.__feralCanaryHits.push(text); } catch (_) {}
    try { if (typeof window.__feralCanary === 'function') { window.__feralCanary(text); } } catch (_) {}
    try { originalConsoleLog('FERAL_CANARY:' + text); } catch (_) {}
  };
  window.__feralCanaryReport = report;
  try {
    console.log = function() {
      const text = Array.prototype.map.call(arguments, String).join(' ');
      report(text);
    };
  } catch (_) {}
  try {
    window.alert = function(message) { report(message); };
    window.confirm = function(message) { report(message); return false; };
    window.prompt = function(message) { report(message); return null; };
  } catch (_) {}
})();"#;
const CANARY_EXPRESSION: &str = "JSON.stringify(window.__feralCanaryHits || [])";
const SPA_STATE_EXPRESSION: &str = r#"(function(){
  function entries(storage) {
    const out = {};
    try {
      for (let index = 0; index < storage.length; index += 1) {
        const key = storage.key(index);
        if (key !== null) { out[key] = String(storage.getItem(key) || ''); }
      }
    } catch (_) {}
    return out;
  }
  let html = '';
  try { html = document.documentElement ? document.documentElement.outerHTML : ''; } catch (_) {}
  return JSON.stringify({
    url: String(location.href),
    title: String(document.title || ''),
    html: html,
    cookie: String(document.cookie || ''),
    localStorage: entries(localStorage),
    sessionStorage: entries(sessionStorage)
  });
})()"#;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME: usize = 16 * 1024 * 1024;
const MAX_CDP_EVENTS: usize = 256;
const MAX_DOM_BYTES: usize = 512 * 1024;
const MAX_SCREENSHOT_BYTES: usize = 512 * 1024;

type WsFrame = (bool, u8, Vec<u8>, usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserTimeouts {
    pub command: Duration,
    pub navigation: Duration,
    pub settle: Duration,
}

impl Default for BrowserTimeouts {
    fn default() -> Self {
        Self {
            command: Duration::from_secs(5),
            navigation: Duration::from_secs(5),
            settle: Duration::from_millis(250),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserLimits {
    pub max_dom_bytes: usize,
    pub max_screenshot_bytes: usize,
}

impl Default for BrowserLimits {
    fn default() -> Self {
        Self {
            max_dom_bytes: MAX_DOM_BYTES,
            max_screenshot_bytes: MAX_SCREENSHOT_BYTES,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BrowserOptions {
    pub cdp_url: String,
    pub allow_remote_cdp: bool,
    pub proxy_url: Option<String>,
    pub timeouts: BrowserTimeouts,
    pub limits: BrowserLimits,
}

impl BrowserOptions {
    pub fn new(cdp_url: impl Into<String>) -> Self {
        Self {
            cdp_url: cdp_url.into(),
            allow_remote_cdp: false,
            proxy_url: None,
            timeouts: BrowserTimeouts::default(),
            limits: BrowserLimits::default(),
        }
    }

    pub fn allow_remote_cdp(mut self, allow: bool) -> Self {
        self.allow_remote_cdp = allow;
        self
    }

    pub fn with_proxy(mut self, proxy_url: impl Into<String>) -> Self {
        self.proxy_url = Some(proxy_url.into());
        self
    }

    pub fn with_timeouts(mut self, timeouts: BrowserTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn with_limits(mut self, limits: BrowserLimits) -> Self {
        self.limits = limits;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XssOracleResult {
    pub confirmed: bool,
    pub reason: String,
    pub evidence: String,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
    pub marker: String,
    pub control_marker: String,
    pub marker_observed: bool,
    pub control_observed: bool,
    pub navigation_timeout: bool,
    pub csp_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageSnapshot {
    pub url: String,
    pub dom_sha256: String,
    pub dom_bytes: usize,
    pub dom_truncated: bool,
    pub cookie_sha256: String,
    pub local_storage_sha256: String,
    pub session_storage_sha256: String,
    pub api_sha256: String,
    pub screenshot_sha256: Option<String>,
    pub screenshot_bytes: usize,
    pub screenshot_truncated: bool,
    pub cookie_names: Vec<String>,
    pub local_storage_keys: Vec<String>,
    pub session_storage_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaAuthResult {
    pub confirmed: bool,
    pub reason: String,
    pub evidence: String,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
    pub diff: Vec<String>,
    pub same_site_warnings: Vec<String>,
    pub cors_warnings: Vec<String>,
    pub dom_hashes: Vec<String>,
    pub screenshot_hashes: Vec<String>,
    pub anonymous: Option<PageSnapshot>,
    pub authenticated: Option<PageSnapshot>,
    pub navigation_timeout: bool,
}

pub fn validate_cdp_url(cdp_url: &str, allow_remote_cdp: bool) -> Result<Url, VerifyError> {
    parse_endpoint(cdp_url, allow_remote_cdp).map(|endpoint| endpoint.url)
}

pub fn websocket_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    BASE64.encode(sha1(&input))
}

#[derive(Debug, Clone)]
struct CdpEndpoint {
    url: Url,
    host: String,
    port: u16,
    path: String,
}

fn parse_endpoint(cdp_url: &str, allow_remote_cdp: bool) -> Result<CdpEndpoint, VerifyError> {
    let url = Url::parse(cdp_url)
        .map_err(|err| VerifyError::Response(format!("invalid cdp_url: {err}")))?;
    if url.scheme() != "ws" {
        return Err(VerifyError::Response(
            "cdp_url must use the ws:// scheme".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(VerifyError::Response(
            "cdp_url must not embed credentials".to_string(),
        ));
    }
    let raw_host = url
        .host_str()
        .ok_or_else(|| VerifyError::Response("cdp_url has no host".to_string()))?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = url.port().unwrap_or(80);
    if port == 0 {
        return Err(VerifyError::Response(
            "cdp_url must use a non-zero port".to_string(),
        ));
    }
    let loopback = host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<IpAddr>()
            .map(|address| address.is_loopback())
            .unwrap_or(false);
    if !loopback && !allow_remote_cdp {
        return Err(VerifyError::Response(format!(
            "cdp_url host '{host}' is non-loopback; explicit remote CDP opt-in is required"
        )));
    }
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok(CdpEndpoint {
        url,
        host,
        port,
        path,
    })
}

fn validate_proxy_url(proxy_url: &str) -> Result<String, VerifyError> {
    let parsed = Url::parse(proxy_url)
        .map_err(|err| VerifyError::Response(format!("invalid browser proxy_url: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VerifyError::Response(
            "browser proxy_url must use http:// or https://".to_string(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(VerifyError::Response(
            "browser proxy_url has no host".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VerifyError::Response(
            "browser proxy_url must not embed credentials".to_string(),
        ));
    }
    Ok(proxy_url.trim_end_matches('/').to_string())
}

struct CdpClient {
    stream: TcpStream,
    read_buf: Vec<u8>,
    next_id: u64,
    events: VecDeque<Value>,
    dropped_events: usize,
    timeout: Duration,
    session_id: Option<String>,
}

impl CdpClient {
    async fn connect(endpoint: &CdpEndpoint, timeout: Duration) -> Result<Self, VerifyError> {
        let stream = tokio::time::timeout(
            timeout,
            TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .map_err(|_| VerifyError::Tarpit("browser_cdp_connect_timeout".to_string()))??;
        let _ = stream.set_nodelay(true);
        let mut stream = stream;
        let mut key_bytes = [0u8; 16];
        getrandom::fill(&mut key_bytes)
            .map_err(|err| VerifyError::Response(format!("websocket key failed: {err}")))?;
        let key = BASE64.encode(key_bytes);
        let host_header = if endpoint.host.contains(':') {
            format!("[{}]:{}", endpoint.host, endpoint.port)
        } else {
            format!("{}:{}", endpoint.host, endpoint.port)
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            endpoint.path
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;

        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
                break position;
            }
            if buffer.len() > 16 * 1024 {
                return Err(VerifyError::Response(
                    "CDP websocket handshake response exceeded cap".to_string(),
                ));
            }
            let read = tokio::time::timeout(timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| VerifyError::Tarpit("browser_cdp_handshake_timeout".to_string()))??;
            if read == 0 {
                return Err(VerifyError::Response(
                    "CDP websocket closed during handshake".to_string(),
                ));
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
        let mut lines = header_text.split("\r\n");
        let status = lines.next().unwrap_or_default();
        if !status.starts_with("HTTP/1.1 101") {
            return Err(VerifyError::Response(format!(
                "CDP websocket handshake rejected: {status}"
            )));
        }
        let accept = lines.find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                Some(value.trim().to_string())
            } else {
                None
            }
        });
        if accept.as_deref() != Some(websocket_accept(&key).as_str()) {
            return Err(VerifyError::Response(
                "CDP websocket handshake returned an invalid accept key".to_string(),
            ));
        }
        let leftover = buffer[header_end + 4..].to_vec();
        Ok(Self {
            stream,
            read_buf: leftover,
            next_id: 0,
            events: VecDeque::new(),
            dropped_events: 0,
            timeout,
            session_id: None,
        })
    }

    fn set_session_id(&mut self, session_id: String) {
        self.session_id = Some(session_id);
    }

    fn clear_events(&mut self) {
        self.events.clear();
        self.dropped_events = 0;
    }

    fn drain_events(&mut self) -> Vec<Value> {
        self.events.drain(..).collect()
    }

    fn push_event(&mut self, value: Value) {
        if self.events.len() >= MAX_CDP_EVENTS {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(value);
    }

    fn take_dropped_warning(&mut self) -> Option<String> {
        if self.dropped_events == 0 {
            return None;
        }
        let dropped = std::mem::take(&mut self.dropped_events);
        Some(format!(
            "cdp_events_dropped: dropped {dropped} oldest CDP events after exceeding cap of {MAX_CDP_EVENTS}"
        ))
    }

    async fn send_command(&mut self, method: &str, params: Value) -> Result<Value, VerifyError> {
        self.next_id += 1;
        let id = self.next_id;
        let mut params = match params {
            Value::Object(map) => Value::Object(map),
            Value::Null => json!({}),
            other => json!({ "value": other }),
        };
        if let Some(session_id) = &self.session_id {
            if let Value::Object(map) = &mut params {
                map.insert("sessionId".to_string(), Value::String(session_id.clone()));
            }
        }
        let message = json!({ "id": id, "method": method, "params": params });
        self.write_ws_frame(0x1, message.to_string().as_bytes())
            .await?;
        loop {
            let value = tokio::time::timeout(self.timeout, self.read_json())
                .await
                .map_err(|_| {
                    VerifyError::Tarpit(format!("browser_cdp_command_timeout: {method}"))
                })??;
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(error) = value.get("error") {
                    return Err(VerifyError::Response(format!(
                        "CDP command {method} failed: {error}"
                    )));
                }
                return Ok(value.get("result").cloned().unwrap_or(Value::Null));
            }
            if value.get("method").is_some() {
                self.push_event(value);
            }
        }
    }

    async fn wait_for_event(
        &mut self,
        method: &str,
        timeout: Duration,
    ) -> Result<Option<Value>, VerifyError> {
        if let Some(index) = self
            .events
            .iter()
            .position(|event| event.get("method").and_then(Value::as_str) == Some(method))
        {
            return Ok(self.events.remove(index));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            match tokio::time::timeout(remaining, self.read_json()).await {
                Ok(Ok(value)) => {
                    if value.get("method").and_then(Value::as_str) == Some(method) {
                        return Ok(Some(value));
                    }
                    if value.get("method").is_some() {
                        self.push_event(value);
                    }
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(None),
            }
        }
    }

    async fn read_json(&mut self) -> Result<Value, VerifyError> {
        let payload = self.read_ws_message().await?;
        serde_json::from_slice::<Value>(&payload)
            .map_err(|err| VerifyError::Response(format!("invalid CDP JSON message: {err}")))
    }

    async fn read_ws_message(&mut self) -> Result<Vec<u8>, VerifyError> {
        let mut fragmented: Option<Vec<u8>> = None;
        loop {
            let Some((fin, opcode, payload)) = self.read_frame().await? else {
                return Err(VerifyError::Response(
                    "CDP websocket closed by peer".to_string(),
                ));
            };
            match opcode {
                0x8 => {
                    return Err(VerifyError::Response(
                        "CDP websocket received close frame".to_string(),
                    ));
                }
                0x9 => {
                    self.write_ws_frame(0xA, &payload).await?;
                }
                0xA => {}
                0x0 => {
                    let Some(buffer) = fragmented.as_mut() else {
                        return Err(VerifyError::Response(
                            "CDP websocket received unexpected continuation".to_string(),
                        ));
                    };
                    buffer.extend_from_slice(&payload);
                    if buffer.len() > MAX_WS_FRAME {
                        return Err(VerifyError::Response(
                            "CDP websocket fragmented message exceeded cap".to_string(),
                        ));
                    }
                    if fin {
                        return Ok(fragmented.take().unwrap_or_default());
                    }
                }
                0x1 | 0x2 => {
                    if fin {
                        return Ok(payload);
                    }
                    fragmented = Some(payload);
                }
                _ => {}
            }
        }
    }

    async fn read_frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>, VerifyError> {
        loop {
            if let Some((fin, opcode, payload, consumed)) = parse_ws_frame(&self.read_buf)? {
                self.read_buf.drain(..consumed);
                return Ok(Some((fin, opcode, payload)));
            }
            let mut chunk = [0u8; 4096];
            let read = self.stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok(None);
            }
            self.read_buf.extend_from_slice(&chunk[..read]);
            if self.read_buf.len() > MAX_WS_FRAME + 14 {
                return Err(VerifyError::Response(
                    "CDP websocket frame exceeded cap".to_string(),
                ));
            }
        }
    }

    async fn write_ws_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), VerifyError> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        let length = payload.len();
        if length < 126 {
            frame.push(0x80 | length as u8);
        } else if length <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(length as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(length as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask)
            .map_err(|err| VerifyError::Response(format!("websocket mask failed: {err}")))?;
        frame.extend_from_slice(&mask);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[index % 4]);
        }
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }
}

fn parse_ws_frame(buffer: &[u8]) -> Result<Option<WsFrame>, VerifyError> {
    if buffer.len() < 2 {
        return Ok(None);
    }
    let first = buffer[0];
    let second = buffer[1];
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    if second & 0x80 != 0 {
        return Err(VerifyError::Response(
            "CDP websocket server sent a masked frame".to_string(),
        ));
    }
    let short = (second & 0x7f) as usize;
    let (length, offset) = if short < 126 {
        (short, 2)
    } else if short == 126 {
        if buffer.len() < 4 {
            return Ok(None);
        }
        (u16::from_be_bytes([buffer[2], buffer[3]]) as usize, 4)
    } else {
        if buffer.len() < 10 {
            return Ok(None);
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buffer[2..10]);
        let length = u64::from_be_bytes(bytes);
        if length > MAX_WS_FRAME as u64 {
            return Err(VerifyError::Response(
                "CDP websocket frame exceeded cap".to_string(),
            ));
        }
        (length as usize, 10)
    };
    if length > MAX_WS_FRAME {
        return Err(VerifyError::Response(
            "CDP websocket frame exceeded cap".to_string(),
        ));
    }
    if buffer.len() < offset + length {
        return Ok(None);
    }
    let payload = buffer[offset..offset + length].to_vec();
    Ok(Some((fin, opcode, payload, offset + length)))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 80];
        for (index, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes(*chunk);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;
        for (index, word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub struct BrowserOracle {
    endpoint: CdpEndpoint,
    client: CdpClient,
    proxy_url: Option<String>,
    timeouts: BrowserTimeouts,
    limits: BrowserLimits,
    scope: Option<Scope>,
    initialized: bool,
}

impl BrowserOracle {
    pub async fn connect(cdp_url: &str, allow_remote_cdp: bool) -> Result<Self, VerifyError> {
        Self::from_options(&BrowserOptions::new(cdp_url).allow_remote_cdp(allow_remote_cdp)).await
    }

    pub async fn from_options(options: &BrowserOptions) -> Result<Self, VerifyError> {
        let endpoint = parse_endpoint(&options.cdp_url, options.allow_remote_cdp)?;
        let proxy_url = match &options.proxy_url {
            Some(proxy_url) => Some(validate_proxy_url(proxy_url)?),
            None => None,
        };
        let client = CdpClient::connect(&endpoint, options.timeouts.command).await?;
        Ok(Self {
            endpoint,
            client,
            proxy_url,
            timeouts: options.timeouts,
            limits: options.limits,
            scope: None,
            initialized: false,
        })
    }

    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    pub fn with_proxy(mut self, proxy_url: impl Into<String>) -> Self {
        self.proxy_url = Some(proxy_url.into());
        self
    }

    pub fn with_timeouts(mut self, timeouts: BrowserTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn with_limits(mut self, limits: BrowserLimits) -> Self {
        self.limits = limits;
        self
    }

    fn check_scope(&self, url: &str) -> Result<(), VerifyError> {
        if let Some(scope) = &self.scope {
            guard_in(url, scope).map_err(|err| {
                VerifyError::Response(format!("out_of_scope: browser target rejected: {err}"))
            })?;
        }
        Ok(())
    }

    async fn ensure_initialized(&mut self) -> Result<(), VerifyError> {
        if self.initialized {
            return Ok(());
        }
        let browser_endpoint = self.endpoint.path.starts_with("/devtools/browser");
        if self.proxy_url.is_some() && !browser_endpoint {
            return Err(VerifyError::Response(
                "browser proxy_url requires a browser-level CDP endpoint (/devtools/browser/...)"
                    .to_string(),
            ));
        }
        if browser_endpoint {
            let context = match &self.proxy_url {
                Some(proxy_url) => {
                    let response = self
                        .client
                        .send_command(
                            "Target.createBrowserContext",
                            json!({ "proxyServer": proxy_url, "proxyBypassList": "" }),
                        )
                        .await?;
                    response
                        .get("browserContextId")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                }
                None => None,
            };
            let create_params = match context {
                Some(context_id) => {
                    json!({ "url": "about:blank", "browserContextId": context_id })
                }
                None => json!({ "url": "about:blank" }),
            };
            let target = self
                .client
                .send_command("Target.createTarget", create_params)
                .await?;
            let target_id = target
                .get("targetId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    VerifyError::Response(
                        "CDP Target.createTarget returned no targetId".to_string(),
                    )
                })?
                .to_string();
            let attached = self
                .client
                .send_command(
                    "Target.attachToTarget",
                    json!({ "targetId": target_id, "flatten": true }),
                )
                .await?;
            let session_id = attached
                .get("sessionId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    VerifyError::Response(
                        "CDP Target.attachToTarget returned no sessionId".to_string(),
                    )
                })?
                .to_string();
            self.client.set_session_id(session_id);
        }
        self.client.send_command("Page.enable", json!({})).await?;
        self.client
            .send_command("Runtime.enable", json!({}))
            .await?;
        self.client
            .send_command("Network.enable", json!({}))
            .await?;
        self.client
            .send_command("Runtime.addBinding", json!({ "name": CANARY_BINDING }))
            .await?;
        self.client
            .send_command(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": CANARY_SCRIPT }),
            )
            .await?;
        self.initialized = true;
        Ok(())
    }

    pub async fn xss_oracle(
        &mut self,
        attack_url: &str,
        control_url: &str,
        marker: &str,
        control_marker: &str,
    ) -> Result<XssOracleResult, VerifyError> {
        if marker.trim().is_empty() || control_marker.trim().is_empty() {
            return Err(VerifyError::Response(
                "browser xss oracle requires non-empty markers".to_string(),
            ));
        }
        if marker == control_marker {
            return Err(VerifyError::Response(
                "browser xss oracle requires distinct attack and control markers".to_string(),
            ));
        }
        self.check_scope(attack_url)?;
        self.check_scope(control_url)?;
        self.ensure_initialized().await?;

        let control = self.capture_xss_phase(control_url).await?;
        let control_hits = phase_has_marker(&control, control_marker);
        let control_fake = phase_has_marker(&control, marker);
        if control_hits || control_fake {
            let reason =
                "negative_control_executed: benign control navigation triggered a canary marker"
                    .to_string();
            return Ok(XssOracleResult {
                confirmed: false,
                reason,
                evidence: String::new(),
                steps: Vec::new(),
                warnings: control.warnings.clone(),
                marker: marker.to_string(),
                control_marker: control_marker.to_string(),
                marker_observed: false,
                control_observed: control_hits,
                navigation_timeout: control.timed_out,
                csp_blocked: control.csp_blocked,
            });
        }
        if control.timed_out {
            let reason =
                "navigation_timeout: benign control page did not finish loading".to_string();
            let warnings = merge_warnings(std::slice::from_ref(&control.warnings));
            return Ok(XssOracleResult {
                confirmed: false,
                reason,
                evidence: String::new(),
                steps: Vec::new(),
                warnings,
                marker: marker.to_string(),
                control_marker: control_marker.to_string(),
                marker_observed: false,
                control_observed: false,
                navigation_timeout: true,
                csp_blocked: control.csp_blocked,
            });
        }

        let attack = self.capture_xss_phase(attack_url).await?;
        let marker_observed = phase_has_marker(&attack, marker);
        let csp_blocked = attack.csp_blocked || control.csp_blocked;
        let navigation_timeout = attack.timed_out;
        let mut warnings = merge_warnings(&[control.warnings.clone(), attack.warnings.clone()]);
        if csp_blocked
            && !warnings
                .iter()
                .any(|warning| warning.starts_with("csp_blocked"))
        {
            warnings.push(
                "csp_blocked: Content Security Policy prevented inline marker execution"
                    .to_string(),
            );
        }
        if navigation_timeout
            && !warnings
                .iter()
                .any(|warning| warning.starts_with("navigation_timeout"))
        {
            warnings.push(
                "navigation_timeout: attack page load did not complete within the browser timeout"
                    .to_string(),
            );
        }
        let sources = phase_marker_sources(&attack, marker);
        if marker_observed {
            let source_label = if sources.is_empty() {
                "browser canary".to_string()
            } else {
                sources.join("/")
            };
            let evidence = format!(
                "browser_xss: exact marker {marker} executed in the browser via {source_label}; negative control {control_marker} produced no canary event; attack URL {attack_url}; control URL {control_url}"
            );
            let steps = vec![
                "Start Chromium with remote debugging and route it through the engagement proxy".to_string(),
                format!("Allocate ledger probe marker {marker} and benign control marker {control_marker}"),
                format!("Navigate the browser to the benign control URL {control_url} and verify no canary event fires"),
                format!("Navigate the browser to the attack URL {attack_url}"),
                format!("Observe the exact marker {marker} in a CDP console/dialog/window-canary hook event"),
            ];
            return Ok(XssOracleResult {
                confirmed: true,
                reason: String::new(),
                evidence,
                steps,
                warnings,
                marker: marker.to_string(),
                control_marker: control_marker.to_string(),
                marker_observed: true,
                control_observed: false,
                navigation_timeout,
                csp_blocked,
            });
        }
        let reason = if navigation_timeout {
            "navigation_timeout: attack page did not finish loading before the browser timeout"
                .to_string()
        } else if csp_blocked {
            "csp_blocked: browser reported a Content Security Policy block and the marker did not execute"
                .to_string()
        } else {
            format!("browser_xss marker {marker} did not execute in the browser")
        };
        Ok(XssOracleResult {
            confirmed: false,
            reason,
            evidence: String::new(),
            steps: Vec::new(),
            warnings,
            marker: marker.to_string(),
            control_marker: control_marker.to_string(),
            marker_observed: false,
            control_observed: false,
            navigation_timeout,
            csp_blocked,
        })
    }

    async fn capture_xss_phase(&mut self, url: &str) -> Result<XssPhase, VerifyError> {
        self.client.clear_events();
        let loaded = match self.navigate_for_load(url).await {
            Ok(loaded) => loaded,
            Err(VerifyError::Tarpit(reason)) => {
                let events = self.client.drain_events();
                let mut warnings = vec![format!("navigation_timeout: {reason}")];
                if let Some(warning) = self.client.take_dropped_warning() {
                    warnings.push(warning);
                }
                return Ok(XssPhase {
                    timed_out: true,
                    events,
                    canary: Vec::new(),
                    csp_blocked: false,
                    warnings,
                });
            }
            Err(err) => return Err(err),
        };
        let mut warnings = Vec::new();
        let mut canary = Vec::new();
        if loaded {
            match self.evaluate_canary().await {
                Ok(values) => canary = values,
                Err(VerifyError::Tarpit(reason)) => {
                    warnings.push(format!("canary_evaluation_timeout: {reason}"));
                }
                Err(err) => return Err(err),
            }
        }
        if !self.timeouts.settle.is_zero() && loaded {
            tokio::time::sleep(self.timeouts.settle).await;
        }
        let events = self.client.drain_events();
        let csp_blocked = events_csp_blocked(&events);
        if !loaded && warnings.is_empty() {
            warnings.push(
                "navigation_timeout: page load did not complete within the browser timeout"
                    .to_string(),
            );
        }
        if let Some(warning) = self.client.take_dropped_warning() {
            warnings.push(warning);
        }
        Ok(XssPhase {
            timed_out: !loaded,
            events,
            canary,
            csp_blocked,
            warnings,
        })
    }

    async fn navigate_for_load(&mut self, url: &str) -> Result<bool, VerifyError> {
        let response = self
            .client
            .send_command("Page.navigate", json!({ "url": url }))
            .await?;
        if let Some(error) = response.get("errorText").and_then(Value::as_str) {
            if !error.is_empty() {
                return Err(VerifyError::Response(format!(
                    "CDP Page.navigate failed: {error}"
                )));
            }
        }
        let loaded = self
            .client
            .wait_for_event("Page.loadEventFired", self.timeouts.navigation)
            .await?;
        Ok(loaded.is_some())
    }

    async fn evaluate_canary(&mut self) -> Result<Vec<String>, VerifyError> {
        let value = self
            .client
            .send_command(
                "Runtime.evaluate",
                json!({
                    "expression": CANARY_EXPRESSION,
                    "returnByValue": true,
                    "awaitPromise": false
                }),
            )
            .await?;
        Ok(parse_string_array_result(&value))
    }

    async fn evaluate_spa_state(&mut self) -> Result<Value, VerifyError> {
        let value = self
            .client
            .send_command(
                "Runtime.evaluate",
                json!({
                    "expression": SPA_STATE_EXPRESSION,
                    "returnByValue": true,
                    "awaitPromise": false
                }),
            )
            .await?;
        parse_json_value_result(&value)
    }

    pub async fn spa_auth_oracle(
        &mut self,
        url: &str,
        role_headers: &BTreeMap<String, String>,
    ) -> Result<SpaAuthResult, VerifyError> {
        if role_headers.is_empty() {
            return Ok(SpaAuthResult {
                confirmed: false,
                reason: "no authenticated role headers configured for browser SPA oracle"
                    .to_string(),
                evidence: String::new(),
                steps: Vec::new(),
                warnings: Vec::new(),
                diff: Vec::new(),
                same_site_warnings: Vec::new(),
                cors_warnings: Vec::new(),
                dom_hashes: Vec::new(),
                screenshot_hashes: Vec::new(),
                anonymous: None,
                authenticated: None,
                navigation_timeout: false,
            });
        }
        self.check_scope(url)?;
        self.ensure_initialized().await?;

        let empty = BTreeMap::new();
        let anonymous_outcome = self.capture_spa_page(url, &empty).await?;
        if anonymous_outcome.timed_out {
            let warnings = merge_warnings(&[anonymous_outcome.warnings]);
            return Ok(SpaAuthResult {
                confirmed: false,
                reason: "navigation_timeout: anonymous page capture did not complete".to_string(),
                evidence: String::new(),
                steps: Vec::new(),
                warnings,
                diff: Vec::new(),
                same_site_warnings: Vec::new(),
                cors_warnings: Vec::new(),
                dom_hashes: anonymous_outcome
                    .page
                    .as_ref()
                    .map(|page| vec![page.snapshot.dom_sha256.clone()])
                    .unwrap_or_default(),
                screenshot_hashes: Vec::new(),
                anonymous: anonymous_outcome.page.map(|page| page.snapshot),
                authenticated: None,
                navigation_timeout: true,
            });
        }
        let Some(anonymous) = anonymous_outcome.page else {
            return Ok(SpaAuthResult {
                confirmed: false,
                reason: "anonymous page capture produced no browser state".to_string(),
                evidence: String::new(),
                steps: Vec::new(),
                warnings: anonymous_outcome.warnings,
                diff: Vec::new(),
                same_site_warnings: Vec::new(),
                cors_warnings: Vec::new(),
                dom_hashes: Vec::new(),
                screenshot_hashes: Vec::new(),
                anonymous: None,
                authenticated: None,
                navigation_timeout: false,
            });
        };

        let authenticated_outcome = self.capture_spa_page(url, role_headers).await?;
        let mut warnings = merge_warnings(&[
            anonymous_outcome.warnings,
            authenticated_outcome.warnings.clone(),
        ]);
        let same_site_warnings = merge_warnings(&[
            anonymous.same_site_warnings.clone(),
            authenticated_outcome
                .page
                .as_ref()
                .map(|page| page.same_site_warnings.clone())
                .unwrap_or_default(),
        ]);
        let cors_warnings = merge_warnings(&[
            anonymous.cors_warnings.clone(),
            authenticated_outcome
                .page
                .as_ref()
                .map(|page| page.cors_warnings.clone())
                .unwrap_or_default(),
        ]);
        let anon_snapshot = anonymous.snapshot.clone();
        let anon_dom_hash = anon_snapshot.dom_sha256.clone();
        let anon_screenshot = anon_snapshot.screenshot_sha256.clone();
        let anon_raw = anonymous.raw_state.clone();
        let anon_same_site = anonymous.same_site_warnings.clone();
        let anon_cors = anonymous.cors_warnings.clone();
        if authenticated_outcome.timed_out {
            warnings.push(
                "navigation_timeout: authenticated page capture did not complete".to_string(),
            );
            return Ok(SpaAuthResult {
                confirmed: false,
                reason: "navigation_timeout: authenticated page capture did not complete"
                    .to_string(),
                evidence: String::new(),
                steps: Vec::new(),
                warnings,
                diff: Vec::new(),
                same_site_warnings: anon_same_site,
                cors_warnings: anon_cors,
                dom_hashes: vec![anon_dom_hash],
                screenshot_hashes: anon_screenshot.into_iter().collect(),
                anonymous: Some(anon_snapshot),
                authenticated: authenticated_outcome.page.map(|page| page.snapshot),
                navigation_timeout: true,
            });
        }
        let Some(authenticated) = authenticated_outcome.page else {
            return Ok(SpaAuthResult {
                confirmed: false,
                reason: "authenticated page capture produced no browser state".to_string(),
                evidence: String::new(),
                steps: Vec::new(),
                warnings,
                diff: Vec::new(),
                same_site_warnings: anon_same_site,
                cors_warnings: anon_cors,
                dom_hashes: vec![anon_dom_hash],
                screenshot_hashes: anon_screenshot.into_iter().collect(),
                anonymous: Some(anon_snapshot),
                authenticated: None,
                navigation_timeout: false,
            });
        };

        let diff = snapshot_diff(&anon_snapshot, &authenticated.snapshot);
        let dom_hashes = vec![
            anon_snapshot.dom_sha256.clone(),
            authenticated.snapshot.dom_sha256.clone(),
        ];
        let screenshot_hashes: Vec<String> = [
            anon_snapshot.screenshot_sha256.clone(),
            authenticated.snapshot.screenshot_sha256.clone(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let secrets = role_secrets(role_headers);
        let leaked = secrets
            .iter()
            .find(|(_, secret)| anon_raw.contains(secret.as_str()));
        if let Some((label, _secret)) = leaked {
            let auth_raw_warnings = merge_warnings(&[
                warnings.clone(),
                same_site_warnings.clone(),
                cors_warnings.clone(),
            ]);
            warnings = auth_raw_warnings.clone();
            let warning_text = if auth_raw_warnings.is_empty() {
                "none".to_string()
            } else {
                auth_raw_warnings.join("; ")
            };
            let evidence = format!(
                "browser_spa_auth: authenticated {label} artifact appeared in anonymous DOM/storage state; anonymous_dom_sha256={}; authenticated_dom_sha256={}; anonymous_screenshot_sha256={}; authenticated_screenshot_sha256={}; state_diff=[{}]; warnings=[{warning_text}]",
                anon_snapshot.dom_sha256,
                authenticated.snapshot.dom_sha256,
                anon_snapshot
                    .screenshot_sha256
                    .clone()
                    .unwrap_or_else(|| "unavailable".to_string()),
                authenticated
                    .snapshot
                    .screenshot_sha256
                    .clone()
                    .unwrap_or_else(|| "unavailable".to_string()),
                diff.join(",")
            );
            let steps = vec![
                "Start Chromium with remote debugging and route it through the engagement proxy".to_string(),
                format!("Clear browser cookies and capture the anonymous page state at {url}"),
                format!("Apply authenticated role headers and capture the authenticated page state at {url}"),
                "Compare DOM, cookie, localStorage, sessionStorage, and API response hashes between anonymous and authenticated states".to_string(),
                "Observe that authenticated session material is present in the anonymous DOM/storage state".to_string(),
                format!("Record bounded DOM hashes {dom_hashes:?} and screenshot hashes {screenshot_hashes:?}"),
            ];
            return Ok(SpaAuthResult {
                confirmed: true,
                reason: String::new(),
                evidence,
                steps,
                warnings,
                diff,
                same_site_warnings,
                cors_warnings,
                dom_hashes,
                screenshot_hashes,
                anonymous: Some(anon_snapshot),
                authenticated: Some(authenticated.snapshot),
                navigation_timeout: false,
            });
        }
        let all_warnings =
            merge_warnings(&[warnings, same_site_warnings.clone(), cors_warnings.clone()]);
        let warning_text = if all_warnings.is_empty() {
            "none".to_string()
        } else {
            all_warnings.join("; ")
        };
        let reason = format!(
            "no authenticated browser state leaked to the anonymous context; state_diff=[{}]; sameSite_warnings=[{}]; cors_warnings=[{}]; warnings=[{}]",
            diff.join(","),
            same_site_warnings.join("; "),
            cors_warnings.join("; "),
            warning_text
        );
        Ok(SpaAuthResult {
            confirmed: false,
            reason,
            evidence: String::new(),
            steps: Vec::new(),
            warnings: all_warnings,
            diff,
            same_site_warnings,
            cors_warnings,
            dom_hashes,
            screenshot_hashes,
            anonymous: Some(anon_snapshot),
            authenticated: Some(authenticated.snapshot),
            navigation_timeout: false,
        })
    }

    async fn capture_spa_page(
        &mut self,
        url: &str,
        headers: &BTreeMap<String, String>,
    ) -> Result<SpaCaptureOutcome, VerifyError> {
        self.client
            .send_command("Network.clearBrowserCookies", json!({}))
            .await?;
        self.client
            .send_command("Network.setExtraHTTPHeaders", json!({ "headers": headers }))
            .await?;
        self.client.clear_events();
        let loaded = match self.navigate_for_load(url).await {
            Ok(loaded) => loaded,
            Err(VerifyError::Tarpit(reason)) => {
                let mut warnings = vec![format!("navigation_timeout: {reason}")];
                if let Some(warning) = self.client.take_dropped_warning() {
                    warnings.push(warning);
                }
                return Ok(SpaCaptureOutcome {
                    timed_out: true,
                    page: None,
                    warnings,
                });
            }
            Err(err) => return Err(err),
        };
        if !loaded {
            let mut warnings = vec![
                "navigation_timeout: page load did not complete within the browser timeout"
                    .to_string(),
            ];
            if let Some(warning) = self.client.take_dropped_warning() {
                warnings.push(warning);
            }
            return Ok(SpaCaptureOutcome {
                timed_out: true,
                page: None,
                warnings,
            });
        }
        if !self.timeouts.settle.is_zero() {
            tokio::time::sleep(self.timeouts.settle).await;
        }
        let state = match self.evaluate_spa_state().await {
            Ok(state) => state,
            Err(VerifyError::Tarpit(reason)) => {
                let mut warnings = vec![format!("state_evaluation_timeout: {reason}")];
                if let Some(warning) = self.client.take_dropped_warning() {
                    warnings.push(warning);
                }
                return Ok(SpaCaptureOutcome {
                    timed_out: true,
                    page: None,
                    warnings,
                });
            }
            Err(err) => return Err(err),
        };

        let mut warnings = Vec::new();
        let html = state
            .get("html")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let (truncated_html, dom_truncated) = truncate_utf8(&html, self.limits.max_dom_bytes);
        let dom_bytes = truncated_html.len();
        if dom_truncated {
            warnings.push(format!(
                "dom_truncated: captured DOM was capped at {} bytes",
                self.limits.max_dom_bytes
            ));
        }
        let dom_sha256 = sha256_hex(truncated_html.as_bytes());
        let cookie_text = state
            .get("cookie")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let cookie_sha256 = sha256_hex(cookie_text.as_bytes());
        let (local_storage_sha256, local_storage_keys) =
            storage_hash_and_keys(state.get("localStorage"));
        let (session_storage_sha256, session_storage_keys) =
            storage_hash_and_keys(state.get("sessionStorage"));
        let state_url = state
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(url)
            .to_string();

        let mut screenshot_sha256 = None;
        let mut screenshot_bytes = 0usize;
        let mut screenshot_truncated = false;
        match self.capture_screenshot().await {
            Ok(Some(data)) => {
                let decoded = BASE64.decode(data.as_bytes()).map_err(|err| {
                    VerifyError::Response(format!("invalid CDP screenshot base64: {err}"))
                })?;
                let original_len = decoded.len();
                if original_len > self.limits.max_screenshot_bytes {
                    screenshot_truncated = true;
                    screenshot_bytes = self.limits.max_screenshot_bytes;
                    screenshot_sha256 =
                        Some(sha256_hex(&decoded[..self.limits.max_screenshot_bytes]));
                    warnings.push(format!(
                        "screenshot_truncated: kept {} of {original_len} bytes",
                        self.limits.max_screenshot_bytes
                    ));
                } else {
                    screenshot_bytes = original_len;
                    screenshot_sha256 = Some(sha256_hex(&decoded));
                }
            }
            Ok(None) => warnings.push("screenshot_unavailable: CDP returned no image".to_string()),
            Err(VerifyError::Tarpit(reason)) => {
                warnings.push(format!("screenshot_timeout: {reason}"));
            }
            Err(err) => {
                return Err(err);
            }
        }

        let mut same_site_warnings = Vec::new();
        let mut cookie_names: BTreeSet<String> = cookie_text
            .split(';')
            .filter_map(|part| {
                part.split_once('=')
                    .map(|(name, _)| name.trim().to_string())
            })
            .filter(|name| !name.is_empty())
            .collect();
        match self
            .client
            .send_command("Network.getAllCookies", json!({}))
            .await
        {
            Ok(cookies_value) => {
                let cookies = cookies_value
                    .get("cookies")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                inspect_cookies(&cookies, &mut cookie_names, &mut same_site_warnings);
            }
            Err(VerifyError::Tarpit(reason)) => {
                warnings.push(format!("cookie_inspection_timeout: {reason}"));
            }
            Err(err) => {
                return Err(err);
            }
        }

        let events = self.client.drain_events();
        if let Some(warning) = self.client.take_dropped_warning() {
            warnings.push(warning);
        }
        let (api_urls, cors_warnings) = inspect_network_events(&events);
        let api_sha256 = sha256_hex(api_urls.join("\n").as_bytes());
        let canonical_state = json!({
            "url": state_url,
            "html": truncated_html,
            "cookie": cookie_text,
            "localStorage": state.get("localStorage").cloned().unwrap_or(Value::Null),
            "sessionStorage": state.get("sessionStorage").cloned().unwrap_or(Value::Null)
        });
        let snapshot = PageSnapshot {
            url: state_url,
            dom_sha256,
            dom_bytes,
            dom_truncated,
            cookie_sha256,
            local_storage_sha256,
            session_storage_sha256,
            api_sha256,
            screenshot_sha256,
            screenshot_bytes,
            screenshot_truncated,
            cookie_names: cookie_names.into_iter().collect(),
            local_storage_keys,
            session_storage_keys,
        };
        Ok(SpaCaptureOutcome {
            timed_out: false,
            page: Some(CapturedPage {
                snapshot,
                raw_state: canonical_state.to_string(),
                same_site_warnings,
                cors_warnings,
            }),
            warnings,
        })
    }

    async fn capture_screenshot(&mut self) -> Result<Option<String>, VerifyError> {
        let value = self
            .client
            .send_command("Page.captureScreenshot", json!({ "format": "png" }))
            .await?;
        Ok(value
            .get("data")
            .and_then(Value::as_str)
            .filter(|data| !data.is_empty())
            .map(str::to_string))
    }
}

#[derive(Debug, Clone)]
struct XssPhase {
    timed_out: bool,
    events: Vec<Value>,
    canary: Vec<String>,
    csp_blocked: bool,
    warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct CapturedPage {
    snapshot: PageSnapshot,
    raw_state: String,
    same_site_warnings: Vec<String>,
    cors_warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct SpaCaptureOutcome {
    timed_out: bool,
    page: Option<CapturedPage>,
    warnings: Vec<String>,
}

fn parse_string_array_result(value: &Value) -> Vec<String> {
    let Some(result) = value.pointer("/result/value") else {
        return Vec::new();
    };
    match result {
        Value::String(text) => serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|parsed| parsed.as_array().cloned())
            .map(|items| {
                items
                    .into_iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_json_value_result(value: &Value) -> Result<Value, VerifyError> {
    let Some(result) = value.pointer("/result/value") else {
        return Ok(json!({}));
    };
    match result {
        Value::String(text) => serde_json::from_str::<Value>(text)
            .map_err(|err| VerifyError::Response(format!("invalid browser state JSON: {err}"))),
        other => Ok(other.clone()),
    }
}

fn phase_has_marker(phase: &XssPhase, marker: &str) -> bool {
    phase
        .canary
        .iter()
        .any(|item| contains_marker(item, marker))
        || event_strings(&phase.events)
            .iter()
            .any(|text| contains_marker(text, marker))
}

fn phase_marker_sources(phase: &XssPhase, marker: &str) -> Vec<String> {
    let mut sources = BTreeSet::new();
    if phase
        .canary
        .iter()
        .any(|item| contains_marker(item, marker))
    {
        sources.insert("window-canary".to_string());
    }
    for event in &phase.events {
        let method = event
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let strings = value_strings(event);
        if !strings.iter().any(|text| contains_marker(text, marker)) {
            continue;
        }
        let source = match method {
            "Runtime.consoleAPICalled" => "console",
            "Page.javascriptDialogOpening" => "dialog",
            "Runtime.bindingCalled" => "window-canary",
            "Runtime.exceptionThrown" => "exception",
            "Log.entryAdded" => "log",
            _ => "cdp-event",
        };
        sources.insert(source.to_string());
    }
    sources.into_iter().collect()
}

fn event_strings(events: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for event in events {
        out.extend(value_strings(event));
    }
    out
}

fn value_strings(value: &Value) -> Vec<String> {
    fn walk(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::String(text) => out.push(text.clone()),
            Value::Array(items) => {
                for item in items {
                    walk(item, out);
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    walk(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, &mut out);
    out
}

fn events_csp_blocked(events: &[Value]) -> bool {
    event_strings(events).iter().any(|text| {
        let lower = text.to_ascii_lowercase();
        lower.contains("content security policy")
            || lower.contains("refused to execute")
            || lower.contains("violates the following content security policy")
            || lower.contains("csp-blocked")
    })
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

fn merge_warnings(groups: &[Vec<String>]) -> Vec<String> {
    let mut out = Vec::new();
    for group in groups {
        for warning in group {
            if !out.contains(warning) {
                out.push(warning.clone());
            }
        }
    }
    out
}

fn truncate_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

fn storage_hash_and_keys(value: Option<&Value>) -> (String, Vec<String>) {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    if let Some(Value::Object(map)) = value {
        for (key, item) in map {
            let text = item
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| item.to_string());
            entries.insert(key.clone(), text);
        }
    }
    let keys: Vec<String> = entries.keys().cloned().collect();
    let canonical = serde_json::to_string(&entries).unwrap_or_default();
    (sha256_hex(canonical.as_bytes()), keys)
}

fn inspect_cookies(
    cookies: &[Value],
    cookie_names: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    for cookie in cookies {
        let Some(name) = cookie.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !name.is_empty() {
            cookie_names.insert(name.to_string());
        }
        let same_site = cookie
            .get("sameSite")
            .and_then(Value::as_str)
            .unwrap_or("Unset")
            .to_ascii_lowercase();
        let secure = cookie
            .get("secure")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if same_site.is_empty() || same_site == "unset" {
            warnings.push(format!(
                "same_site_unspecified: cookie {name} has no SameSite attribute"
            ));
        } else if same_site == "none" && !secure {
            warnings.push(format!(
                "same_site_none_insecure: cookie {name} uses SameSite=None without Secure"
            ));
        } else if same_site == "none" {
            warnings.push(format!(
                "same_site_none: cookie {name} allows cross-site requests"
            ));
        }
    }
}

fn inspect_network_events(events: &[Value]) -> (Vec<String>, Vec<String>) {
    let mut api_urls = BTreeSet::new();
    let mut warnings = Vec::new();
    for event in events {
        if event.get("method").and_then(Value::as_str) != Some("Network.responseReceived") {
            continue;
        }
        let Some(response) = event.pointer("/params/response") else {
            continue;
        };
        let url = response
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let headers = response.get("headers").and_then(Value::as_object);
        let content_type = header_value(headers, "content-type").unwrap_or_default();
        if !url.is_empty()
            && (url.contains("/api") || content_type.to_ascii_lowercase().contains("json"))
        {
            api_urls.insert(url);
        }
        let allow_origin = header_value(headers, "access-control-allow-origin");
        let allow_credentials = header_value(headers, "access-control-allow-credentials");
        if let Some(origin) = allow_origin {
            let origin_lower = origin.to_ascii_lowercase();
            if origin_lower == "*" && allow_credentials.as_deref() == Some("true") {
                warnings.push(
                    "cors_wildcard_with_credentials: Access-Control-Allow-Origin * with credentials"
                        .to_string(),
                );
            } else if origin_lower == "*" {
                warnings.push(
                    "cors_wildcard: Access-Control-Allow-Origin allows any origin".to_string(),
                );
            } else if allow_credentials.as_deref() == Some("true") {
                warnings.push(format!(
                    "cors_credentials_origin: credentialed CORS allows origin {origin}"
                ));
            }
        }
    }
    (api_urls.into_iter().collect(), merge_warnings(&[warnings]))
}

fn header_value(headers: Option<&serde_json::Map<String, Value>>, name: &str) -> Option<String> {
    let headers = headers?;
    for (key, value) in headers {
        if key.eq_ignore_ascii_case(name) {
            return value.as_str().map(str::to_string);
        }
    }
    None
}

fn snapshot_diff(anonymous: &PageSnapshot, authenticated: &PageSnapshot) -> Vec<String> {
    let mut diff = Vec::new();
    if anonymous.url != authenticated.url {
        diff.push("url_changed".to_string());
    }
    if anonymous.dom_sha256 != authenticated.dom_sha256 {
        diff.push("dom_changed".to_string());
    }
    if anonymous.cookie_sha256 != authenticated.cookie_sha256
        || anonymous.cookie_names != authenticated.cookie_names
    {
        diff.push("cookies_changed".to_string());
    }
    if anonymous.local_storage_sha256 != authenticated.local_storage_sha256 {
        diff.push("localStorage_changed".to_string());
    }
    if anonymous.session_storage_sha256 != authenticated.session_storage_sha256 {
        diff.push("sessionStorage_changed".to_string());
    }
    if anonymous.api_sha256 != authenticated.api_sha256 {
        diff.push("api_changed".to_string());
    }
    let anon_local: BTreeSet<&String> = anonymous.local_storage_keys.iter().collect();
    let auth_local: BTreeSet<&String> = authenticated.local_storage_keys.iter().collect();
    for key in auth_local.difference(&anon_local) {
        diff.push(format!("localStorage.added:{key}"));
    }
    for key in anon_local.difference(&auth_local) {
        diff.push(format!("localStorage.removed:{key}"));
    }
    diff
}

fn role_secrets(headers: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut secrets = Vec::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "authorization" {
            let token = match value.split_once(' ') {
                Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim(),
                _ => value.trim(),
            };
            if token.len() >= 6 {
                secrets.push((lower, token.to_string()));
            }
        } else if lower == "cookie" {
            for part in value.split(';') {
                if let Some((cookie_name, cookie_value)) = part.trim().split_once('=') {
                    let cookie_value = cookie_value.trim();
                    if cookie_value.len() >= 4 && !cookie_name.trim().is_empty() {
                        secrets.push((
                            format!("cookie:{}", cookie_name.trim()),
                            cookie_value.to_string(),
                        ));
                    }
                }
            }
        } else if (lower.contains("token")
            || lower.contains("key")
            || lower.contains("secret")
            || lower.contains("session"))
            && value.trim().len() >= 6
        {
            secrets.push((lower, value.trim().to_string()));
        }
    }
    secrets
}

fn absolute_candidate_url(
    target: &TargetContext,
    candidate: &Candidate,
) -> Result<String, VerifyError> {
    let template = candidate.template()?;
    let path = template.path;
    if path.starts_with("http://") || path.starts_with("https://") {
        return Ok(path);
    }
    let base = target.base_url().trim_end_matches('/');
    if path.is_empty() {
        Ok(format!("{base}/"))
    } else if path.starts_with('/') {
        Ok(format!("{base}{path}"))
    } else {
        Ok(format!("{base}/{path}"))
    }
}

fn inject_payload(url: &str, payload: &str) -> Result<String, VerifyError> {
    let mut parsed = Url::parse(url)
        .map_err(|err| VerifyError::Response(format!("invalid browser target URL: {err}")))?;
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    if let Some(first) = pairs.first_mut() {
        first.1 = payload.to_string();
    } else {
        pairs.push(("q".to_string(), payload.to_string()));
    }
    parsed.set_query(None);
    {
        let mut query = parsed.query_pairs_mut();
        for (key, value) in pairs {
            query.append_pair(&key, &value);
        }
    }
    Ok(parsed.to_string())
}

async fn allocate_markers(ledger: Option<&Ledger>) -> Result<(String, String), VerifyError> {
    match ledger {
        Some(ledger) => {
            let marker = ledger
                .allocate_probe_marker("browser_xss")
                .await
                .map_err(|err| {
                    VerifyError::Response(format!("probe marker allocation failed: {err}"))
                })?;
            let control = ledger
                .allocate_probe_marker("browser_xss_control")
                .await
                .map_err(|err| {
                    VerifyError::Response(format!("probe marker allocation failed: {err}"))
                })?;
            for candidate in [&marker, &control] {
                let tracked = ledger
                    .probe_marker_tracked(candidate)
                    .await
                    .map_err(|err| {
                        VerifyError::Response(format!("probe marker check failed: {err}"))
                    })?;
                if !tracked {
                    return Err(VerifyError::Response(
                        "probe marker was not tracked in the ledger".to_string(),
                    ));
                }
            }
            Ok((marker, control))
        }
        None => Ok((local_probe_marker(), local_probe_marker())),
    }
}

pub struct BrowserVerifier {
    options: BrowserOptions,
    scope: Option<Scope>,
    ledger: Option<Ledger>,
}

impl BrowserVerifier {
    pub fn new(cdp_url: impl Into<String>) -> Self {
        Self {
            options: BrowserOptions::new(cdp_url),
            scope: None,
            ledger: None,
        }
    }

    pub fn allow_remote_cdp(mut self, allow: bool) -> Self {
        self.options.allow_remote_cdp = allow;
        self
    }

    pub fn with_proxy(mut self, proxy_url: impl Into<String>) -> Self {
        self.options.proxy_url = Some(proxy_url.into());
        self
    }

    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    pub fn with_ledger(mut self, ledger: Ledger) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub fn with_timeouts(mut self, timeouts: BrowserTimeouts) -> Self {
        self.options.timeouts = timeouts;
        self
    }

    pub fn with_limits(mut self, limits: BrowserLimits) -> Self {
        self.options.limits = limits;
        self
    }

    fn xss_verdict(result: XssOracleResult) -> Result<Option<Verdict>, VerifyError> {
        if result.confirmed {
            let mut proof = ProofArtifact::new(
                ProofKind::BrowserXss,
                result.evidence.clone(),
                result.steps.clone(),
            )?;
            for warning in &result.warnings {
                proof = proof.with_warning(warning.clone());
            }
            return Ok(Some(Verdict::Confirmed(proof)));
        }
        if result.navigation_timeout {
            return Ok(Some(Verdict::rejected(format!(
                "tarpit_or_timeout: {}",
                result.reason
            ))));
        }
        Ok(Some(Verdict::rejected(result.reason)))
    }

    fn spa_verdict(result: SpaAuthResult) -> Result<Option<Verdict>, VerifyError> {
        if result.confirmed {
            let mut proof = ProofArtifact::new(
                ProofKind::BrowserSpaAuth,
                result.evidence.clone(),
                result.steps.clone(),
            )?;
            for warning in &result.warnings {
                proof = proof.with_warning(warning.clone());
            }
            return Ok(Some(Verdict::Confirmed(proof)));
        }
        if result.navigation_timeout {
            return Ok(Some(Verdict::rejected(format!(
                "tarpit_or_timeout: {}",
                result.reason
            ))));
        }
        Ok(Some(Verdict::rejected(result.reason)))
    }
}

#[async_trait]
impl Verifier for BrowserVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        matches!(class, VulnClass::Xss | VulnClass::AuthBypass)
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let url = absolute_candidate_url(target, candidate)?;
        let Some(scope) = &self.scope else {
            return Err(VerifyError::Response(
                "browser verifier requires an engagement scope".to_string(),
            ));
        };
        if let Err(err) = guard_in(&url, scope) {
            return Ok(Some(Verdict::rejected(format!(
                "out_of_scope: browser target rejected: {err}"
            ))));
        }
        let mut oracle = BrowserOracle::from_options(&self.options).await?;
        oracle = oracle.with_scope(scope.clone());
        match candidate.class {
            VulnClass::Xss => {
                let (marker, control) = allocate_markers(self.ledger.as_ref()).await?;
                let payload = format!(
                    "<script>window.__feralCanary('{marker}');console.log('FERAL_CANARY:{marker}');alert('{marker}')</script>"
                );
                let attack_url = inject_payload(&url, &payload)?;
                let control_url = inject_payload(&url, &control)?;
                let result = oracle
                    .xss_oracle(&attack_url, &control_url, &marker, &control)
                    .await?;
                Self::xss_verdict(result)
            }
            VulnClass::AuthBypass => {
                let roles = target.auth().session_roles();
                let Some(role) = roles.first() else {
                    return Ok(None);
                };
                let headers = role.headers.clone();
                if headers.is_empty() {
                    return Ok(Some(Verdict::rejected(
                        "authenticated role has no browser request headers".to_string(),
                    )));
                }
                let result = oracle.spa_auth_oracle(&url, &headers).await?;
                Self::spa_verdict(result)
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_rfc_websocket_accept_key() {
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn rejects_non_loopback_cdp_without_opt_in() {
        assert!(validate_cdp_url("ws://192.0.2.10:9222/devtools/page/x", false).is_err());
        assert!(validate_cdp_url("ws://192.0.2.10:9222/devtools/page/x", true).is_ok());
        assert!(validate_cdp_url("ws://127.0.0.1:9222/devtools/page/x", false).is_ok());
        assert!(validate_cdp_url("ws://localhost:9222/devtools/page/x", false).is_ok());
        assert!(validate_cdp_url("ws://[::1]:9222/devtools/page/x", false).is_ok());
        assert!(validate_cdp_url("http://127.0.0.1:9222/devtools/page/x", false).is_err());
    }

    #[test]
    fn injects_payload_into_existing_query_parameter() {
        let url = inject_payload(
            "http://127.0.0.1:8080/search?q=hello&page=2",
            "<script>x</script>",
        )
        .expect("url");
        assert!(url.contains("q=%3Cscript%3Ex%3C%2Fscript%3E"));
        assert!(url.contains("page=2"));
    }
}
