use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use feral_core::ledger::Ledger;
use feral_core::scope::Scope;
use feral_core::tool::VulnClass;
use feral_verify::browser::{
    websocket_accept, BrowserLimits, BrowserOracle, BrowserTimeouts, BrowserVerifier,
};
use feral_verify::{Candidate, ProofKind, TargetContext, Verdict, Verifier};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
struct NavAction {
    load: bool,
    events: Vec<Value>,
    canary: Vec<String>,
    auto_marker_event: bool,
}

#[derive(Debug, Default)]
struct MockState {
    nav_actions: VecDeque<NavAction>,
    states: VecDeque<Value>,
    screenshots: VecDeque<String>,
    cookies: VecDeque<Vec<Value>>,
    current_canary: Vec<String>,
    seen_navs: Vec<String>,
    seen_headers: Vec<Value>,
    flood_events: usize,
}

struct MockCdp {
    url: String,
    state: Arc<Mutex<MockState>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for MockCdp {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl MockCdp {
    async fn start(state: MockState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock CDP");
        let address = listener.local_addr().expect("mock CDP address");
        let shared = Arc::new(Mutex::new(state));
        let accept_state = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let connection_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = serve_connection(socket, connection_state).await;
                });
            }
        });
        Self {
            url: format!("ws://{address}/devtools/page/mock"),
            state: shared,
            task: Some(task),
        }
    }

    fn seen_navs(&self) -> Vec<String> {
        self.state.lock().unwrap().seen_navs.clone()
    }

    fn seen_headers(&self) -> Vec<Value> {
        self.state.lock().unwrap().seen_headers.clone()
    }
}

fn binding_event(payload: &str) -> Value {
    json!({
        "method": "Runtime.bindingCalled",
        "params": { "name": "__feralCanary", "payload": payload }
    })
}

fn console_event(text: &str) -> Value {
    json!({
        "method": "Runtime.consoleAPICalled",
        "params": { "type": "log", "args": [{ "type": "string", "value": text }] }
    })
}

fn dialog_event(text: &str) -> Value {
    json!({
        "method": "Page.javascriptDialogOpening",
        "params": { "message": text, "type": "alert" }
    })
}

fn log_event(text: &str) -> Value {
    json!({
        "method": "Log.entryAdded",
        "params": { "entry": { "text": text, "level": "error" } }
    })
}

fn network_event(url: &str, headers: Value) -> Value {
    json!({
        "method": "Network.responseReceived",
        "params": { "response": { "url": url, "headers": headers } }
    })
}

async fn live_fixture(
    axum::extract::Query(params): axum::extract::Query<BTreeMap<String, String>>,
) -> String {
    let value = params.get("q").cloned().unwrap_or_default();
    format!("<html><body><div id=\"result\">{value}</div></body></html>")
}

fn extract_marker(url: &str) -> Option<String> {
    let start = url.find("feral-")?;
    let marker: String = url[start..]
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
        .collect();
    (!marker.is_empty()).then_some(marker)
}

fn handle_command(state: &Arc<Mutex<MockState>>, request: &Value) -> Vec<String> {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let mut state = state.lock().unwrap();
    match method.as_str() {
        "Page.navigate" => {
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            state.seen_navs.push(url.clone());
            let action = state.nav_actions.pop_front().unwrap_or(NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            });
            state.current_canary = action.canary.clone();
            let mut frames = Vec::new();
            for index in 0..state.flood_events {
                frames.push(console_event(&format!("flood-{index}")).to_string());
            }
            frames.push(json!({ "id": id, "result": { "frameId": "mock-frame" } }).to_string());
            if action.auto_marker_event {
                if let Some(marker) = extract_marker(&url) {
                    frames.push(binding_event(&marker).to_string());
                    frames.push(console_event(&format!("FERAL_CANARY:{marker}")).to_string());
                }
            }
            for event in action.events {
                frames.push(event.to_string());
            }
            if action.load {
                frames.push(
                    json!({ "method": "Page.loadEventFired", "params": { "timestamp": 1.0 } })
                        .to_string(),
                );
            }
            frames
        }
        "Runtime.evaluate" => {
            let expression = params
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let value = if expression.contains("__feralCanary") {
                serde_json::to_string(&state.current_canary).unwrap_or_else(|_| "[]".to_string())
            } else {
                state
                    .states
                    .pop_front()
                    .unwrap_or_else(|| json!({}))
                    .to_string()
            };
            vec![json!({
                "id": id,
                "result": { "result": { "type": "string", "value": value } }
            })
            .to_string()]
        }
        "Page.captureScreenshot" => {
            let data = state
                .screenshots
                .pop_front()
                .unwrap_or_else(|| "ZmFrZS1wbmc=".to_string());
            vec![json!({ "id": id, "result": { "data": data } }).to_string()]
        }
        "Network.getAllCookies" => {
            let cookies = state.cookies.pop_front().unwrap_or_default();
            vec![json!({ "id": id, "result": { "cookies": cookies } }).to_string()]
        }
        "Network.setExtraHTTPHeaders" => {
            state
                .seen_headers
                .push(params.get("headers").cloned().unwrap_or(Value::Null));
            vec![json!({ "id": id, "result": {} }).to_string()]
        }
        _ => vec![json!({ "id": id, "result": {} }).to_string()],
    }
}

async fn serve_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<MockState>>,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
            break position;
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let key = header_text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("sec-websocket-key") {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        websocket_accept(&key)
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let mut read_buf = buffer[header_end + 4..].to_vec();

    loop {
        let Some((opcode, payload)) = read_client_frame(&mut stream, &mut read_buf).await? else {
            return Ok(());
        };
        match opcode {
            0x8 => return Ok(()),
            0x9 => {
                write_server_frame(&mut stream, 0xA, &payload).await?;
            }
            0x1 => {
                let Ok(request) = serde_json::from_slice::<Value>(&payload) else {
                    continue;
                };
                let frames = handle_command(&state, &request);
                for frame in frames {
                    write_server_text(&mut stream, &frame).await?;
                }
            }
            _ => {}
        }
    }
}

async fn read_client_frame(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    loop {
        if let Some((consumed, opcode, payload)) = parse_masked_frame(buffer) {
            buffer.drain(..consumed);
            return Ok(Some((opcode, payload)));
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn parse_masked_frame(buffer: &[u8]) -> Option<(usize, u8, Vec<u8>)> {
    if buffer.len() < 2 {
        return None;
    }
    let opcode = buffer[0] & 0x0f;
    let masked = buffer[1] & 0x80 != 0;
    let short = (buffer[1] & 0x7f) as usize;
    let (length, mut offset) = if short < 126 {
        (short, 2)
    } else if short == 126 {
        if buffer.len() < 4 {
            return None;
        }
        (u16::from_be_bytes([buffer[2], buffer[3]]) as usize, 4)
    } else {
        if buffer.len() < 10 {
            return None;
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buffer[2..10]);
        (u64::from_be_bytes(bytes) as usize, 10)
    };
    let mask_offset = offset;
    if masked {
        offset += 4;
    }
    if buffer.len() < offset + length {
        return None;
    }
    let mut payload = buffer[offset..offset + length].to_vec();
    if masked {
        let mask = &buffer[mask_offset..mask_offset + 4];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Some((offset + length, opcode, payload))
}

async fn write_server_text(stream: &mut TcpStream, text: &str) -> std::io::Result<()> {
    write_server_frame(stream, 0x1, text.as_bytes()).await
}

async fn write_server_frame(
    stream: &mut TcpStream,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | (opcode & 0x0f));
    let length = payload.len();
    if length < 126 {
        frame.push(length as u8);
    } else if length <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(length as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await?;
    stream.flush().await
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn fast_timeouts() -> BrowserTimeouts {
    BrowserTimeouts {
        command: Duration::from_millis(600),
        navigation: Duration::from_millis(120),
        settle: Duration::ZERO,
    }
}

fn target_scope() -> Scope {
    Scope::new(vec!["http://127.0.0.1:18080".to_string()])
}

const ATTACK_BASE: &str = "http://127.0.0.1:18080/search?q=hello";

async fn connect_oracle(server: &MockCdp) -> BrowserOracle {
    BrowserOracle::connect(&server.url, false)
        .await
        .expect("connect mock CDP")
        .with_scope(target_scope())
        .with_timeouts(fast_timeouts())
}

#[tokio::test]
async fn marker_execution_from_ledger_confirms_browser_xss() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let marker = ledger
        .allocate_probe_marker("browser_xss")
        .await
        .expect("marker");
    let control = ledger
        .allocate_probe_marker("browser_xss_control")
        .await
        .expect("control");
    assert!(marker.starts_with("feral-"));
    assert!(control.starts_with("feral-"));
    assert_ne!(marker, control);

    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: vec![
                    binding_event(&marker),
                    console_event(&format!("FERAL_CANARY:{marker}")),
                    dialog_event(&marker),
                ],
                canary: vec![marker.clone()],
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let attack_url =
        format!("{ATTACK_BASE}&payload=<script>window.__feralCanary('{marker}')</script>");
    let control_url = format!("{ATTACK_BASE}&payload={control}");
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(&attack_url, &control_url, &marker, &control)
        .await
        .expect("xss oracle");
    assert!(result.confirmed, "expected confirmed: {}", result.reason);
    assert!(result.marker_observed);
    assert!(!result.control_observed);
    assert!(result.evidence.contains(&marker));
    let navs = server.seen_navs();
    assert_eq!(navs.len(), 2);
    assert!(navs[0].contains(&control));
    assert!(navs[1].contains(&marker));
}

#[tokio::test]
async fn unexecuted_marker_rejects_cleanly() {
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: vec![console_event("ordinary page log without canary")],
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let marker = "feral-abc12345-1";
    let control = "feral-abc12345-2";
    let attack_url = format!("{ATTACK_BASE}&payload=marker-{marker}");
    let control_url = format!("{ATTACK_BASE}&payload={control}");
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(&attack_url, &control_url, marker, control)
        .await
        .expect("xss oracle");
    assert!(!result.confirmed);
    assert!(!result.marker_observed);
    assert!(!result.navigation_timeout);
    assert!(
        result.reason.contains("did not execute"),
        "{}",
        result.reason
    );
}

#[tokio::test]
async fn negative_control_prevents_fake_positive() {
    let marker = "feral-abc12345-3";
    let control = "feral-abc12345-4";
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: vec![binding_event(marker)],
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: Vec::new(),
                canary: vec![marker.to_string()],
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let attack_url = format!("{ATTACK_BASE}&payload={marker}");
    let control_url = format!("{ATTACK_BASE}&payload={control}");
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(&attack_url, &control_url, marker, control)
        .await
        .expect("xss oracle");
    assert!(!result.confirmed);
    assert!(
        result.reason.contains("negative_control"),
        "{}",
        result.reason
    );
    assert_eq!(server.seen_navs().len(), 1);
}

#[tokio::test]
async fn navigation_timeout_rejects_and_verifier_downgrades_cleanly() {
    let marker = "feral-abc12345-5";
    let control = "feral-abc12345-6";
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: false,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(
            &format!("{ATTACK_BASE}&payload={marker}"),
            &format!("{ATTACK_BASE}&payload={control}"),
            marker,
            control,
        )
        .await
        .expect("xss oracle");
    assert!(!result.confirmed);
    assert!(result.navigation_timeout);
    assert!(
        result.reason.contains("navigation_timeout"),
        "{}",
        result.reason
    );
    assert!(result
        .warnings
        .iter()
        .any(|warning| warning.starts_with("navigation_timeout")));

    let timeout_server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: false,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let ledger = Ledger::in_memory().await.expect("ledger");
    let verifier = BrowserVerifier::new(&timeout_server.url)
        .with_scope(target_scope())
        .with_ledger(ledger)
        .with_timeouts(fast_timeouts());
    let target = TargetContext::new("http://127.0.0.1:18080", None);
    let candidate = Candidate {
        target: "http://127.0.0.1:18080".to_string(),
        location: "/search?q=hello".to_string(),
        class: VulnClass::Xss,
        technique: "browser".to_string(),
        request: None,
        setup: None,
    };
    let verdict = verifier
        .verify(&target, &candidate)
        .await
        .expect("verifier")
        .expect("verdict");
    match verdict {
        Verdict::Rejected { reason } => {
            assert!(reason.contains("tarpit_or_timeout"), "{reason}");
            assert!(reason.contains("navigation_timeout"), "{reason}");
        }
        other => panic!("expected rejected timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn confirmed_verifier_proof_preserves_timeout_warning_metadata() {
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: false,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: true,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let ledger = Ledger::in_memory().await.expect("ledger");
    let verifier = BrowserVerifier::new(&server.url)
        .with_scope(target_scope())
        .with_ledger(ledger)
        .with_timeouts(fast_timeouts());
    let target = TargetContext::new("http://127.0.0.1:18080", None);
    let candidate = Candidate {
        target: "http://127.0.0.1:18080".to_string(),
        location: "/search?q=hello".to_string(),
        class: VulnClass::Xss,
        technique: "browser".to_string(),
        request: None,
        setup: None,
    };
    let verdict = verifier
        .verify(&target, &candidate)
        .await
        .expect("verifier")
        .expect("verdict");
    match verdict {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::BrowserXss);
            assert!(proof.evidence.contains("browser_xss"));
            assert!(
                proof
                    .warnings
                    .iter()
                    .any(|warning| warning.starts_with("navigation_timeout")),
                "warnings: {:?}",
                proof.warnings
            );
        }
        other => panic!("expected confirmed browser_xss, got {other:?}"),
    }
}

#[tokio::test]
async fn csp_block_rejects_and_confirmed_csp_keeps_warning() {
    let marker = "feral-abc12345-7";
    let control = "feral-abc12345-8";
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: vec![log_event(
                    "Refused to execute inline script because it violates the following Content Security Policy directive: script-src 'self'",
                )],
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(
            &format!("{ATTACK_BASE}&payload={marker}"),
            &format!("{ATTACK_BASE}&payload={control}"),
            marker,
            control,
        )
        .await
        .expect("xss oracle");
    assert!(!result.confirmed);
    assert!(result.csp_blocked);
    assert!(result.reason.contains("csp_blocked"), "{}", result.reason);
    assert!(result
        .warnings
        .iter()
        .any(|warning| warning.starts_with("csp_blocked")));

    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: vec![
                    log_event("Content Security Policy report-only violation"),
                    binding_event(marker),
                ],
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(
            &format!("{ATTACK_BASE}&payload={marker}"),
            &format!("{ATTACK_BASE}&payload={control}"),
            marker,
            control,
        )
        .await
        .expect("xss oracle");
    assert!(result.confirmed, "{}", result.reason);
    assert!(result.csp_blocked);
    assert!(result
        .warnings
        .iter()
        .any(|warning| warning.starts_with("csp_blocked")));
}

#[tokio::test]
async fn spa_auth_oracle_diffs_state_bounds_screenshots_and_checks_cookies_cors() {
    let secret = "spa-secret-token-123";
    let target_url = "http://127.0.0.1:18080/app";
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: vec![network_event(
                    "http://127.0.0.1:18080/api/me",
                    json!({
                        "content-type": "application/json",
                        "access-control-allow-origin": "*",
                        "access-control-allow-credentials": "true"
                    }),
                )],
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: vec![network_event(
                    "http://127.0.0.1:18080/api/me",
                    json!({
                        "content-type": "application/json",
                        "access-control-allow-origin": "*",
                        "access-control-allow-credentials": "true"
                    }),
                )],
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        states: VecDeque::from([
            json!({
                "url": target_url,
                "html": format!("<html><body>anonymous {secret}</body></html>"),
                "cookie": "sid=abc",
                "localStorage": { "token": secret },
                "sessionStorage": {}
            }),
            json!({
                "url": target_url,
                "html": "<html><body>authenticated dashboard</body></html>",
                "cookie": "sid=auth",
                "localStorage": { "token": secret },
                "sessionStorage": { "tab": "settings" }
            }),
        ]),
        screenshots: VecDeque::from([
            BASE64.encode(b"anonymous-screenshot"),
            BASE64.encode(b"authenticated-screenshot"),
        ]),
        cookies: VecDeque::from([
            vec![json!({ "name": "sid", "sameSite": "None", "secure": false })],
            vec![json!({ "name": "sid", "sameSite": "Lax", "secure": true })],
        ]),
        ..MockState::default()
    })
    .await;
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_string(), format!("Bearer {secret}"));
    let mut oracle = connect_oracle(&server).await.with_limits(BrowserLimits {
        max_dom_bytes: 512 * 1024,
        max_screenshot_bytes: 4,
    });
    let result = oracle
        .spa_auth_oracle(target_url, &headers)
        .await
        .expect("spa auth oracle");
    assert!(result.confirmed, "{}", result.reason);
    assert!(!result.evidence.contains(secret));
    assert!(result.evidence.contains("browser_spa_auth"));
    assert!(result.diff.contains(&"dom_changed".to_string()));
    assert!(result.diff.contains(&"cookies_changed".to_string()));
    assert!(result.diff.contains(&"sessionStorage_changed".to_string()));
    assert!(result.dom_hashes.len() == 2);
    assert!(result.screenshot_hashes.len() == 2);
    assert!(result
        .same_site_warnings
        .iter()
        .any(|warning| warning.starts_with("same_site_none_insecure")));
    assert!(result
        .cors_warnings
        .iter()
        .any(|warning| warning.starts_with("cors_wildcard_with_credentials")));
    assert!(result
        .warnings
        .iter()
        .any(|warning| warning.starts_with("screenshot_truncated")));
    assert!(result
        .anonymous
        .as_ref()
        .is_some_and(|snapshot| snapshot.screenshot_truncated));
    let headers_seen = server.seen_headers();
    assert_eq!(headers_seen.len(), 2);
    assert_eq!(headers_seen[0], json!({}));
    let expected_auth = format!("Bearer {secret}");
    assert_eq!(
        headers_seen[1].get("Authorization").and_then(Value::as_str),
        Some(expected_auth.as_str())
    );
}

#[tokio::test]
async fn spa_auth_oracle_rejects_when_authenticated_state_is_not_leaked() {
    let target_url = "http://127.0.0.1:18080/app";
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        states: VecDeque::from([
            json!({
                "url": target_url,
                "html": "<html><body>login</body></html>",
                "cookie": "",
                "localStorage": {},
                "sessionStorage": {}
            }),
            json!({
                "url": target_url,
                "html": "<html><body>dashboard</body></html>",
                "cookie": "sid=auth",
                "localStorage": { "role": "admin" },
                "sessionStorage": {}
            }),
        ]),
        ..MockState::default()
    })
    .await;
    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_string(),
        "Bearer dashboard-secret".to_string(),
    );
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .spa_auth_oracle(target_url, &headers)
        .await
        .expect("spa auth oracle");
    assert!(!result.confirmed);
    assert!(result
        .reason
        .contains("no authenticated browser state leaked"));
}

#[tokio::test]
async fn out_of_scope_browser_target_fails_closed_before_cdp_connect() {
    let verifier = BrowserVerifier::new("ws://127.0.0.1:9/devtools/page/mock")
        .with_scope(target_scope())
        .with_timeouts(fast_timeouts());
    let target = TargetContext::new("http://192.0.2.5:18080", None);
    let candidate = Candidate {
        target: "http://192.0.2.5:18080".to_string(),
        location: "/search?q=hello".to_string(),
        class: VulnClass::Xss,
        technique: "browser".to_string(),
        request: None,
        setup: None,
    };
    let verdict = verifier
        .verify(&target, &candidate)
        .await
        .expect("verifier")
        .expect("verdict");
    match verdict {
        Verdict::Rejected { reason } => assert!(reason.contains("out_of_scope"), "{reason}"),
        other => panic!("expected out-of-scope rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn cdp_event_overflow_is_bounded_and_warned() {
    let marker = "feral-overflow-1";
    let control = "feral-overflow-2";
    let attack_url = format!("{ATTACK_BASE}&payload={marker}");
    let control_url = format!("{ATTACK_BASE}&payload={control}");
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: Vec::new(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        flood_events: 300,
        ..MockState::default()
    })
    .await;
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(&attack_url, &control_url, marker, control)
        .await
        .expect("xss oracle");
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.starts_with("cdp_events_dropped")),
        "warnings: {:?}",
        result.warnings
    );

    let flooded: Vec<Value> = (0..300)
        .map(|index| console_event(&format!("late-flood-{index}")))
        .collect();
    let server = MockCdp::start(MockState {
        nav_actions: VecDeque::from([
            NavAction {
                load: true,
                events: flooded.clone(),
                canary: Vec::new(),
                auto_marker_event: false,
            },
            NavAction {
                load: true,
                events: flooded,
                canary: Vec::new(),
                auto_marker_event: false,
            },
        ]),
        ..MockState::default()
    })
    .await;
    let mut oracle = connect_oracle(&server).await;
    let result = oracle
        .xss_oracle(&attack_url, &control_url, marker, control)
        .await
        .expect("xss oracle");
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.starts_with("cdp_events_dropped")),
        "warnings: {:?}",
        result.warnings
    );
}

#[tokio::test]
#[ignore = "requires a live Chromium CDP endpoint and a local reflected-XSS fixture"]
async fn live_chromium_xss_fixture() {
    let cdp_url = std::env::var("FERAL_LIVE_CDP_URL").unwrap_or_else(|_| {
        panic!(
            "set FERAL_LIVE_CDP_URL to a Chromium page websocket; launch: chromium --headless=new --remote-debugging-port=9222 --no-sandbox --proxy-server=http://127.0.0.1:8888 about:blank, then open http://127.0.0.1:9222/json and copy webSocketDebuggerUrl"
        )
    });
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fixture bind");
    let fixture_addr = listener.local_addr().expect("fixture address");
    let fixture = axum::Router::new().route("/", axum::routing::get(live_fixture));
    tokio::spawn(async move {
        let _ = axum::serve(listener, fixture).await;
    });
    let fixture_url = format!("http://{fixture_addr}/");
    let origin = url::Url::parse(&fixture_url)
        .expect("fixture URL")
        .origin()
        .ascii_serialization();
    let ledger = Ledger::in_memory().await.expect("ledger");
    let marker = ledger
        .allocate_probe_marker("browser_xss")
        .await
        .expect("marker");
    let control = ledger
        .allocate_probe_marker("browser_xss_control")
        .await
        .expect("control");
    let payload = format!(
        "<script>window.__feralCanary('{marker}');console.log('FERAL_CANARY:{marker}');alert('{marker}')</script>"
    );
    let attack_url = format!(
        "{fixture_url}?q={}",
        url::form_urlencoded::byte_serialize(payload.as_bytes()).collect::<String>()
    );
    let control_url = format!("{fixture_url}?q={control}");
    let mut oracle = BrowserOracle::connect(&cdp_url, false)
        .await
        .expect("live CDP connection")
        .with_scope(Scope::new(vec![origin]))
        .with_timeouts(BrowserTimeouts {
            command: Duration::from_secs(10),
            navigation: Duration::from_secs(10),
            settle: Duration::from_millis(500),
        });
    let result = oracle
        .xss_oracle(&attack_url, &control_url, &marker, &control)
        .await
        .expect("live xss oracle");
    assert!(result.confirmed, "live fixture failed: {}", result.reason);
}
