use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use feral_core::ledger::Ledger;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

struct FixtureState {
    hits: AtomicUsize,
    broadcast_hits: AtomicUsize,
    last_engagement: Mutex<Option<String>>,
    last_authorization: Mutex<Option<String>>,
    last_cookie: Mutex<Option<String>>,
    last_feral_token: Mutex<Option<String>>,
    last_proxy_authorization: Mutex<Option<String>>,
}

async fn ok(State(state): State<Arc<FixtureState>>, headers: HeaderMap) -> Json<Value> {
    state.hits.fetch_add(1, Ordering::SeqCst);
    let engagement = headers
        .get("x-feral-engagement")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *state.last_engagement.lock().unwrap() = engagement.clone();
    *state.last_authorization.lock().unwrap() = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *state.last_cookie.lock().unwrap() = headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *state.last_feral_token.lock().unwrap() = headers
        .get("x-feral-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *state.last_proxy_authorization.lock().unwrap() = headers
        .get("proxy-authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    Json(json!({ "ok": true, "engagement": engagement }))
}

async fn broadcast(State(state): State<Arc<FixtureState>>) -> StatusCode {
    state.broadcast_hits.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

async fn spawn_fixture() -> (SocketAddr, Arc<FixtureState>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(FixtureState {
        hits: AtomicUsize::new(0),
        broadcast_hits: AtomicUsize::new(0),
        last_engagement: Mutex::new(None),
        last_authorization: Mutex::new(None),
        last_cookie: Mutex::new(None),
        last_feral_token: Mutex::new(None),
        last_proxy_authorization: Mutex::new(None),
    });
    let app = Router::new()
        .route("/", get(ok))
        .route("/api/notes", get(ok).post(ok))
        .route("/api/notifications/broadcast", post(broadcast))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("fixture serve");
    });
    (address, state, server)
}

fn root_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("feral-proxy-{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).expect("temp root");
    path
}

fn config_toml(target: &str, extra: &str, ledger: &Path) -> String {
    format!(
        "name = \"proxy-test\"\n\n[scope]\ntargets = [\"{target}\"]\nmax_requests_per_sec = 1000\n\n[planner]\nbackend = \"mock\"\n\n[agents]\nrequests_per_second = 1000.0\n\n[tools]\nenabled = [\"mock\"]\n\n{extra}\n[ledger]\npath = \"{}\"\n",
        ledger.display()
    )
}

async fn spawn_proxy(config: &Path, token_env: Option<&str>) -> (Child, SocketAddr) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_feral"));
    command
        .args([
            "proxy",
            "--config",
            config.to_str().expect("config path"),
            "--bind",
            "127.0.0.1:0",
        ])
        .env_remove("FERAL_PROXY_TOKEN")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(token) = token_env {
        command.env("FERAL_PROXY_TOKEN", token);
    }
    let mut child = command.spawn().expect("spawn proxy");
    let stdout = child.stdout.take().expect("proxy stdout");
    let mut lines = BufReader::new(stdout).lines();
    let line = match tokio::time::timeout(Duration::from_secs(15), lines.next_line()).await {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => {
            let _ = child.kill().await;
            panic!("proxy exited before reporting its listen address");
        }
        Ok(Err(err)) => {
            let _ = child.kill().await;
            panic!("proxy startup output failed: {err}");
        }
        Err(_) => {
            let _ = child.kill().await;
            panic!("proxy did not report its listen address in time");
        }
    };
    let Some(address) = line
        .split("http://")
        .nth(1)
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<SocketAddr>().ok())
    else {
        let _ = child.kill().await;
        panic!("proxy reported an invalid listen address: {line}");
    };
    (child, address)
}

async fn stop_proxy(mut child: Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

async fn send_raw(address: SocketAddr, request: String) -> String {
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut stream = TcpStream::connect(address).await.expect("connect proxy");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write proxy request");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("read proxy");
        String::from_utf8_lossy(&response).into_owned()
    })
    .await
    .expect("proxy response timed out")
}

async fn open_tunnel(address: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.expect("connect proxy");
    let connect = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream
        .write_all(connect.as_bytes())
        .await
        .expect("write CONNECT");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let read = stream.read(&mut byte).await.expect("read CONNECT head");
        assert!(read > 0, "proxy closed during CONNECT");
        head.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "CONNECT must succeed: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

fn absolute_request(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut request = format!("{method} {url} HTTP/1.1\r\n");
    let authority = url
        .strip_prefix("http://")
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("");
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        request.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    request.push_str("Connection: close\r\n\r\n");
    request.push_str(body);
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_scope_host_is_rejected_before_dialing() {
    let root = root_dir("out-of-scope");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(&base, "[proxy]\nallow_loopback_lab = true\n", &ledger_path),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let response = send_raw(
        proxy,
        absolute_request("GET", "http://127.0.0.2:9/secret", &[], ""),
    )
    .await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "out-of-scope host must return 403: {response}"
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 0);
    let ledger = Ledger::open(&ledger_path).await.expect("ledger");
    let logs = ledger.proxy_requests().await.expect("logs");
    assert!(
        logs.iter()
            .any(|entry| entry.status == 403 && entry.target.contains("127.0.0.2")),
        "missing blocked request log: {logs:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_ip_is_blocked_even_when_a_scope_rule_matches_it() {
    let root = root_dir("metadata");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(&config, config_toml("169.254.0.0/16", "", &ledger_path)).expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let response = send_raw(
        proxy,
        absolute_request("GET", "http://169.254.169.254/latest/meta-data/", &[], ""),
    )
    .await;
    stop_proxy(child).await;
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "metadata address must return 403: {response}"
    );
    assert!(
        response.contains("metadata") && response.contains("blocked"),
        "metadata block reason must be explicit: {response}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_is_blocked_by_default_and_allowed_for_lab_targets() {
    let root = root_dir("loopback");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let blocked_ledger = root.join("blocked.sqlite");
    let blocked_config = root.join("blocked.toml");
    std::fs::write(&blocked_config, config_toml(&base, "", &blocked_ledger)).expect("config");
    let (child, proxy) = spawn_proxy(&blocked_config, None).await;
    let blocked = send_raw(proxy, absolute_request("GET", &base, &[], "")).await;
    stop_proxy(child).await;
    assert!(
        blocked.starts_with("HTTP/1.1 403"),
        "loopback must be blocked by default: {blocked}"
    );
    assert!(
        blocked.contains("allow_loopback_lab"),
        "block reason must name the opt-in: {blocked}"
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 0);

    let allowed_ledger = root.join("allowed.sqlite");
    let allowed_config = root.join("allowed.toml");
    std::fs::write(
        &allowed_config,
        config_toml(
            &base,
            "[proxy]\nallow_loopback_lab = true\nengagement_header = \"X-Feral-Engagement: eng-42\"\n",
            &allowed_ledger,
        ),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&allowed_config, None).await;
    let allowed = send_raw(
        proxy,
        absolute_request("GET", &format!("{base}/api/notes"), &[], ""),
    )
    .await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        allowed.starts_with("HTTP/1.1 200"),
        "lab loopback request must succeed when opted in: {allowed}"
    );
    assert!(
        allowed.contains("eng-42"),
        "engagement header missing: {allowed}"
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture.last_engagement.lock().unwrap().clone().as_deref(),
        Some("eng-42")
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn side_effects_broadcast_post_is_blocked() {
    let root = root_dir("side-effects");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(
            &base,
            "[proxy]\nallow_loopback_lab = true\n\n[side_effects]\nmode = \"block\"\n",
            &ledger_path,
        ),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let response = send_raw(
        proxy,
        absolute_request(
            "POST",
            &format!("{base}/api/notifications/broadcast"),
            &[("Content-Type", "application/json")],
            "{\"message\":\"hi\"}",
        ),
    )
    .await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "broadcast POST must be blocked: {response}"
    );
    assert!(
        response.contains("side_effect_policy_blocked"),
        "block reason must identify the side-effect policy: {response}"
    );
    assert_eq!(fixture.broadcast_hits.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pacing_cap_returns_429() {
    let root = root_dir("pacing");
    let (fixture_addr, _fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(
            &base,
            "[proxy]\nallow_loopback_lab = true\n\n[pacing]\nmax_rps = 1000.0\nmax_campaign_requests = 1\n",
            &ledger_path,
        ),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let first = send_raw(proxy, absolute_request("GET", &base, &[], "")).await;
    let second = send_raw(proxy, absolute_request("GET", &base, &[], "")).await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        first.starts_with("HTTP/1.1 200"),
        "first request must pass: {first}"
    );
    assert!(
        second.starts_with("HTTP/1.1 429"),
        "campaign cap must return 429: {second}"
    );
    assert!(
        second.to_ascii_lowercase().contains("retry-after:"),
        "429 must include Retry-After: {second}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_loopback_bind_fails_closed_without_token() {
    let root = root_dir("bind");
    let config = root.join("engagement.toml");
    let ledger_path = root.join("ledger.sqlite");
    std::fs::write(
        &config,
        config_toml("http://127.0.0.1:3000", "", &ledger_path),
    )
    .expect("config");
    let output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args([
            "proxy",
            "--config",
            config.to_str().expect("config path"),
            "--bind",
            "0.0.0.0:0",
        ])
        .env_remove("FERAL_PROXY_TOKEN")
        .output()
        .await
        .expect("run proxy");
    assert!(
        !output.status.success(),
        "non-loopback bind without token must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("proxy bind refused") && stderr.contains("auth token"),
        "stderr must explain the fail-closed startup: {stderr}"
    );
    assert!(!ledger_path.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_tunnel_reaches_allowed_lab_and_blocks_metadata() {
    let root = root_dir("connect");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(&base, "[proxy]\nallow_loopback_lab = true\n", &ledger_path),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let tunneled = tokio::time::timeout(Duration::from_secs(8), async {
        let mut stream = TcpStream::connect(proxy).await.expect("connect proxy");
        let connect = format!("CONNECT {fixture_addr} HTTP/1.1\r\nHost: {fixture_addr}\r\n\r\n");
        stream
            .write_all(connect.as_bytes())
            .await
            .expect("write CONNECT");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut byte).await.expect("read CONNECT head");
            assert!(read > 0, "proxy closed during CONNECT");
            head.push(byte[0]);
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
            "CONNECT must succeed: {}",
            String::from_utf8_lossy(&head)
        );
        stream
            .write_all(b"GET /api/notes HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n")
            .await
            .expect("write tunneled request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read tunneled");
        String::from_utf8_lossy(&response).into_owned()
    })
    .await
    .expect("CONNECT tunnel timed out");
    stop_proxy(child).await;
    server.abort();
    assert!(
        tunneled.starts_with("HTTP/1.1 200"),
        "tunneled request must succeed: {tunneled}"
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);

    let metadata_config = root.join("metadata.toml");
    let metadata_ledger = root.join("metadata.sqlite");
    std::fs::write(
        &metadata_config,
        config_toml("169.254.0.0/16", "", &metadata_ledger),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&metadata_config, None).await;
    let blocked = send_raw(
        proxy,
        "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n".to_string(),
    )
    .await;
    stop_proxy(child).await;
    assert!(
        blocked.starts_with("HTTP/1.1 403"),
        "metadata CONNECT must be blocked: {blocked}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_token_env_auth_and_logs_are_redacted() {
    let root = root_dir("auth-logs");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(&base, "[proxy]\nallow_loopback_lab = true\n", &ledger_path),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, Some("proxy-secret-token")).await;
    let unauthorized = send_raw(proxy, absolute_request("GET", &base, &[], "")).await;
    assert!(
        unauthorized.starts_with("HTTP/1.1 407"),
        "missing proxy token must return 407: {unauthorized}"
    );
    assert!(
        unauthorized
            .to_ascii_lowercase()
            .contains("proxy-authenticate:"),
        "407 must advertise proxy auth: {unauthorized}"
    );
    let authorized = send_raw(
        proxy,
        absolute_request(
            "GET",
            &format!("{base}/api/notes?token=supersecret"),
            &[
                ("Proxy-Authorization", "Bearer proxy-secret-token"),
                ("Authorization", "Bearer upstream-secret-123"),
                ("Cookie", "session=cookie-secret"),
            ],
            "",
        ),
    )
    .await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        authorized.starts_with("HTTP/1.1 200"),
        "valid proxy token must pass: {authorized}"
    );
    assert_eq!(
        fixture.last_authorization.lock().unwrap().as_deref(),
        Some("Bearer upstream-secret-123")
    );
    assert_eq!(
        fixture.last_cookie.lock().unwrap().as_deref(),
        Some("session=cookie-secret")
    );
    let ledger = Ledger::open(&ledger_path).await.expect("ledger");
    let logs = ledger.proxy_requests().await.expect("logs");
    assert!(logs.iter().any(|entry| entry.status == 407));
    assert!(logs
        .iter()
        .any(|entry| { entry.status == 200 && entry.target.contains("token=<redacted>") }));
    for entry in &logs {
        let combined = format!(
            "{} {} {:?} {}",
            entry.method, entry.target, entry.resolved_ip, entry.detail
        );
        assert!(
            !combined.contains("supersecret"),
            "raw query secret leaked: {combined}"
        );
        assert!(
            !combined.contains("proxy-secret-token"),
            "proxy token leaked: {combined}"
        );
        assert!(
            !combined.contains("upstream-secret-123"),
            "upstream token leaked: {combined}"
        );
        assert!(
            !combined.contains("cookie-secret"),
            "cookie leaked: {combined}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_auth_headers_are_stripped_before_upstream() {
    let root = root_dir("strip-auth");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(&base, "[proxy]\nallow_loopback_lab = true\n", &ledger_path),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, Some("proxy-secret-token")).await;
    let response = send_raw(
        proxy,
        absolute_request(
            "GET",
            &format!("{base}/api/notes"),
            &[
                ("X-Feral-Token", "proxy-secret-token"),
                ("Proxy-Authorization", "Bearer proxy-secret-token"),
            ],
            "",
        ),
    )
    .await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "authorized request must pass: {response}"
    );
    assert!(fixture.last_feral_token.lock().unwrap().is_none());
    assert!(fixture.last_proxy_authorization.lock().unwrap().is_none());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_host_headers_are_rejected() {
    let root = root_dir("duplicate-host");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(&base, "[proxy]\nallow_loopback_lab = true\n", &ledger_path),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let response = send_raw(
        proxy,
        absolute_request(
            "GET",
            &base,
            &[("Host", "one.test"), ("Host", "two.test")],
            "",
        ),
    )
    .await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "duplicate Host headers must return 400: {response}"
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunked_trailers_are_bounded() {
    let root = root_dir("trailers");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(&base, "[proxy]\nallow_loopback_lab = true\n", &ledger_path),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let trailers = "X-Trailer: value\r\n".repeat(200);
    let request = format!(
        "POST http://{fixture_addr}/api/notes HTTP/1.1\r\nHost: {fixture_addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n{trailers}"
    );
    let response = send_raw(proxy, request).await;
    stop_proxy(child).await;
    server.abort();
    assert!(
        response.starts_with("HTTP/1.1 431"),
        "endless trailers must be rejected: {response}"
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_upstream_responses_time_out_without_wedging_permits() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled upstream");
    let addr = listener.local_addr().expect("stalled upstream addr");
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                if request.starts_with("GET /stall-head ") {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else if request.starts_with("GET /stall-body ") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial",
                        )
                        .await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            });
        }
    });
    let base = format!("http://{addr}");
    let root = root_dir("stalled-upstream");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(&base, "[proxy]\nallow_loopback_lab = true\n", &ledger_path),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let head = send_raw(
        proxy,
        absolute_request("GET", &format!("{base}/stall-head"), &[], ""),
    )
    .await;
    assert!(
        head.starts_with("HTTP/1.1 504"),
        "stalled upstream head must return 504: {head}"
    );
    let body = send_raw(
        proxy,
        absolute_request("GET", &format!("{base}/stall-body"), &[], ""),
    )
    .await;
    assert!(
        body.starts_with("HTTP/1.1 200") && body.contains("partial"),
        "stalled upstream body must close after partial response: {body}"
    );
    let healthy = send_raw(
        proxy,
        absolute_request("GET", &format!("{base}/ok"), &[], ""),
    )
    .await;
    assert!(
        healthy.starts_with("HTTP/1.1 200") && healthy.ends_with("ok"),
        "healthy request must pass after upstream timeouts: {healthy}"
    );
    stop_proxy(child).await;
    server.abort();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_connect_tunnels_do_not_consume_request_concurrency() {
    let root = root_dir("idle-tunnels");
    let (fixture_addr, fixture, server) = spawn_fixture().await;
    let base = format!("http://{fixture_addr}");
    let ledger_path = root.join("ledger.sqlite");
    let config = root.join("engagement.toml");
    std::fs::write(
        &config,
        config_toml(
            &base,
            "[proxy]\nallow_loopback_lab = true\n\n[pacing]\nmax_rps = 1000.0\nmax_concurrent_per_host = 2\n",
            &ledger_path,
        ),
    )
    .expect("config");
    let (child, proxy) = spawn_proxy(&config, None).await;
    let tunnel_one = open_tunnel(proxy, fixture_addr).await;
    let tunnel_two = open_tunnel(proxy, fixture_addr).await;
    let response = send_raw(
        proxy,
        absolute_request("GET", &format!("{base}/api/notes"), &[], ""),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "idle CONNECT tunnels must not starve HTTP requests: {response}"
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
    drop(tunnel_one);
    drop(tunnel_two);
    stop_proxy(child).await;
    server.abort();
    let _ = std::fs::remove_dir_all(&root);
}
