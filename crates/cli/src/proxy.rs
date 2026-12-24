use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use feral_core::config::EngagementConfig;
use feral_core::ledger::Ledger;
use feral_core::scope::{self, HostRateLimiter, Scope};
use feral_core::FeralError;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::sync::Semaphore;
use url::Url;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_TRAILER_LINES: usize = 128;
const MAX_TUNNELS: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(100, 100, 100, 200),
];
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

struct ProxyState {
    scope: Scope,
    limiter: Arc<HostRateLimiter>,
    ledger: Ledger,
    token: Option<String>,
    allow_loopback_lab: bool,
    engagement_header: Option<(String, String)>,
    tunnel_slots: Arc<Semaphore>,
}

impl ProxyState {
    fn new(
        config: EngagementConfig,
        ledger: Ledger,
        token: Option<String>,
    ) -> Result<Self, FeralError> {
        let rate = config.pacing.rate_per_second(
            config
                .scope
                .max_requests_per_sec
                .map(f64::from)
                .or(config.agents.requests_per_second),
        );
        let limiter = Arc::new(HostRateLimiter::new(rate).with_pacing_limits(
            config.pacing.max_concurrent_per_host,
            config.pacing.max_consecutive_auth_failures,
            config.pacing.max_campaign_requests,
        ));
        let scope = Scope::new(config.scope.targets.clone())
            .with_exclude(config.scope.exclude.clone())
            .with_rate_limit(config.scope.max_requests_per_sec)
            .with_authorization(config.scope.authorization().map_err(FeralError::Config)?)
            .with_destructive(config.scope.allow_destructive)
            .with_side_effects(config.side_effects.policy());
        let token = token
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty());
        let engagement_header = parse_engagement_header(config.proxy.engagement_header.as_deref())?;
        Ok(Self {
            scope,
            limiter,
            ledger,
            token,
            allow_loopback_lab: config.proxy.allow_loopback_lab,
            engagement_header,
            tunnel_slots: Arc::new(Semaphore::new(MAX_TUNNELS)),
        })
    }
}

fn parse_engagement_header(raw: Option<&str>) -> Result<Option<(String, String)>, FeralError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let (name, value) = raw.split_once(':').ok_or_else(|| {
        FeralError::Config("proxy.engagement_header must use the 'Name: value' format".to_string())
    })?;
    let name = name.trim();
    let value = value.trim();
    if !is_token(name) || value.is_empty() || value.contains(['\r', '\n']) {
        return Err(FeralError::Config(
            "proxy.engagement_header is not a valid single-line header".to_string(),
        ));
    }
    Ok(Some((name.to_string(), value.to_string())))
}

pub async fn run(
    config_path: &Path,
    bind: &str,
    allow_remote: bool,
    auth_token: Option<&str>,
) -> Result<(), FeralError> {
    let token = auth_token
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string);
    let address = feral_api::validate_bind(bind, allow_remote, token.as_deref())
        .map_err(|err| FeralError::Config(format!("proxy bind refused: {err}")))?;
    let config = EngagementConfig::load(config_path)?;
    let ledger_path = config.ledger.path.clone();
    let ledger = Ledger::open(&ledger_path).await?;
    let state = Arc::new(ProxyState::new(config, ledger, token)?);
    let listener = TcpListener::bind(address)
        .await
        .map_err(|err| FeralError::Config(format!("proxy bind failed: {err}")))?;
    let bound = listener.local_addr().unwrap_or(address);
    println!(
        "proxy: http://{bound}  (ledger {}, scope-guarded)",
        ledger_path.display()
    );
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|err| FeralError::Config(format!("proxy accept failed: {err}")))?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            handle_connection(stream, state).await;
        });
    }
}

struct RequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

enum Route {
    Http {
        host: String,
        port: u16,
        full_url: String,
        origin_form: String,
    },
    Connect {
        host: String,
        port: u16,
        url: String,
    },
}

struct BodyError {
    status: u16,
    message: String,
}

enum ResolveError {
    Blocked { ip: String, reason: &'static str },
    Failed(String),
}

async fn handle_connection(mut stream: TcpStream, state: Arc<ProxyState>) {
    let _ = stream.set_nodelay(true);
    let (head, pending) = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream)).await {
        Ok(Ok(Some(value))) => value,
        Ok(Ok(None)) => return,
        Ok(Err(err)) => {
            reject(
                &state,
                &mut stream,
                "-",
                "-",
                None,
                400,
                &format!("invalid request head: {err}"),
            )
            .await;
            return;
        }
        Err(_) => return,
    };
    let head = match parse_head(&head) {
        Ok(head) => head,
        Err(err) => {
            reject(&state, &mut stream, "-", "-", None, 400, &err).await;
            return;
        }
    };
    let method = head.method.to_ascii_uppercase();
    let target_for_log = head.target.clone();
    if !is_authorized(&head.headers, state.token.as_deref()) {
        reject(
            &state,
            &mut stream,
            &method,
            &target_for_log,
            None,
            407,
            "proxy authentication required",
        )
        .await;
        return;
    }
    if method == "CONNECT" {
        handle_connect(&mut stream, &state, &head, &method, pending).await;
    } else {
        handle_http(&mut stream, &state, &head, &method, pending).await;
    }
}

async fn handle_http(
    stream: &mut TcpStream,
    state: &ProxyState,
    head: &RequestHead,
    method: &str,
    mut pending: Vec<u8>,
) {
    let route = match route_of(head) {
        Ok(route) => route,
        Err(err) => {
            reject(state, stream, method, &head.target, None, 400, &err).await;
            return;
        }
    };
    let Route::Http {
        host,
        port,
        full_url,
        origin_form,
    } = route
    else {
        return;
    };
    if let Err(err) = scope::guard_in(&full_url, &state.scope) {
        reject(
            state,
            stream,
            method,
            &full_url,
            None,
            403,
            &err.to_string(),
        )
        .await;
        return;
    }
    if let Err(err) = state.scope.check_method(method) {
        reject(
            state,
            stream,
            method,
            &full_url,
            None,
            403,
            &err.to_string(),
        )
        .await;
        return;
    }
    let (raw_body, decoded_body) = match read_body(stream, &mut pending, &head.headers).await {
        Ok(body) => body,
        Err(err) => {
            reject(
                state,
                stream,
                method,
                &full_url,
                None,
                err.status,
                &err.message,
            )
            .await;
            return;
        }
    };
    let body_value: Option<Value> = if decoded_body.is_empty() {
        None
    } else {
        serde_json::from_slice(&decoded_body).ok()
    };
    if let Err(err) = state
        .scope
        .check_side_effects(method, &full_url, body_value.as_ref())
    {
        reject(
            state,
            stream,
            method,
            &full_url,
            None,
            403,
            &err.to_string(),
        )
        .await;
        return;
    }
    let addresses = match resolve_pinned(&host, port, state.allow_loopback_lab).await {
        Ok(addresses) => addresses,
        Err(ResolveError::Blocked { ip, reason }) => {
            reject(
                state,
                stream,
                method,
                &full_url,
                Some(&ip),
                403,
                &format!("proxy address policy blocked {ip}: {reason}"),
            )
            .await;
            return;
        }
        Err(ResolveError::Failed(detail)) => {
            reject(state, stream, method, &full_url, None, 502, &detail).await;
            return;
        }
    };
    let resolved_ip = addresses.first().map(|addr| addr.ip().to_string());
    let _permit = match state.limiter.acquire_permit(&full_url).await {
        Ok(permit) => permit,
        Err(err) => {
            reject(
                state,
                stream,
                method,
                &full_url,
                resolved_ip.as_deref(),
                429,
                &err,
            )
            .await;
            return;
        }
    };
    let mut upstream = match connect_pinned(&addresses).await {
        Ok(upstream) => upstream,
        Err(err) => {
            reject(
                state,
                stream,
                method,
                &full_url,
                resolved_ip.as_deref(),
                502,
                &format!("upstream connect failed: {err}"),
            )
            .await;
            return;
        }
    };
    let request_bytes = build_upstream_request(
        head,
        method,
        &origin_form,
        &host,
        port,
        &raw_body,
        state.engagement_header.as_ref(),
    );
    if let Err(err) = upstream.write_all(&request_bytes).await {
        reject(
            state,
            stream,
            method,
            &full_url,
            resolved_ip.as_deref(),
            502,
            &format!("upstream write failed: {err}"),
        )
        .await;
        return;
    }
    if let Err(err) = upstream.flush().await {
        reject(
            state,
            stream,
            method,
            &full_url,
            resolved_ip.as_deref(),
            502,
            &format!("upstream flush failed: {err}"),
        )
        .await;
        return;
    }
    let (response_head, leftover) =
        match tokio::time::timeout(UPSTREAM_TIMEOUT, read_head(&mut upstream)).await {
            Ok(Ok(Some(value))) => value,
            Ok(Ok(None)) => {
                reject(
                    state,
                    stream,
                    method,
                    &full_url,
                    resolved_ip.as_deref(),
                    502,
                    "upstream closed without a response",
                )
                .await;
                return;
            }
            Ok(Err(err)) => {
                reject(
                    state,
                    stream,
                    method,
                    &full_url,
                    resolved_ip.as_deref(),
                    502,
                    &format!("upstream response head failed: {err}"),
                )
                .await;
                return;
            }
            Err(_) => {
                reject(
                    state,
                    stream,
                    method,
                    &full_url,
                    resolved_ip.as_deref(),
                    504,
                    "upstream response head timed out",
                )
                .await;
                return;
            }
        };
    let status = parse_status(&response_head);
    if stream.write_all(&response_head).await.is_err()
        || (!leftover.is_empty() && stream.write_all(&leftover).await.is_err())
    {
        return;
    }
    let detail = match tokio::time::timeout(
        UPSTREAM_TIMEOUT,
        tokio::io::copy(&mut upstream, stream),
    )
    .await
    {
        Ok(Ok(_)) => "forwarded",
        Ok(Err(_)) => "upstream_body_error",
        Err(_) => "upstream_body_timeout",
    };
    let _ = stream.flush().await;
    log_request(
        state,
        method,
        &full_url,
        resolved_ip.as_deref(),
        status,
        detail,
    )
    .await;
}

async fn handle_connect(
    stream: &mut TcpStream,
    state: &ProxyState,
    head: &RequestHead,
    method: &str,
    pending: Vec<u8>,
) {
    let route = match route_of(head) {
        Ok(route) => route,
        Err(err) => {
            reject(state, stream, method, &head.target, None, 400, &err).await;
            return;
        }
    };
    let Route::Connect { host, port, url } = route else {
        return;
    };
    if let Err(err) = scope::guard_in(&url, &state.scope) {
        reject(state, stream, method, &url, None, 403, &err.to_string()).await;
        return;
    }
    if let Err(err) = state.scope.check_method(method) {
        reject(state, stream, method, &url, None, 403, &err.to_string()).await;
        return;
    }
    let addresses = match resolve_pinned(&host, port, state.allow_loopback_lab).await {
        Ok(addresses) => addresses,
        Err(ResolveError::Blocked { ip, reason }) => {
            reject(
                state,
                stream,
                method,
                &url,
                Some(&ip),
                403,
                &format!("proxy address policy blocked {ip}: {reason}"),
            )
            .await;
            return;
        }
        Err(ResolveError::Failed(detail)) => {
            reject(state, stream, method, &url, None, 502, &detail).await;
            return;
        }
    };
    let resolved_ip = addresses.first().map(|addr| addr.ip().to_string());
    state.limiter.acquire(&url).await;
    let _tunnel_slot = match state.tunnel_slots.clone().try_acquire_owned() {
        Ok(slot) => slot,
        Err(_) => {
            reject(
                state,
                stream,
                method,
                &url,
                resolved_ip.as_deref(),
                429,
                "proxy tunnel capacity reached",
            )
            .await;
            return;
        }
    };
    let mut upstream = match connect_pinned(&addresses).await {
        Ok(upstream) => upstream,
        Err(err) => {
            reject(
                state,
                stream,
                method,
                &url,
                resolved_ip.as_deref(),
                502,
                &format!("upstream connect failed: {err}"),
            )
            .await;
            return;
        }
    };
    let established = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: feral\r\n\r\n";
    if stream.write_all(established).await.is_err() {
        return;
    }
    if !pending.is_empty() && upstream.write_all(&pending).await.is_err() {
        log_request(
            state,
            method,
            &url,
            resolved_ip.as_deref(),
            200,
            "tunnel_write_failed",
        )
        .await;
        return;
    }
    log_request(
        state,
        method,
        &url,
        resolved_ip.as_deref(),
        200,
        "tunnel_established",
    )
    .await;
    let _ = tokio::io::copy_bidirectional(stream, &mut upstream).await;
}

async fn log_request(
    state: &ProxyState,
    method: &str,
    target: &str,
    resolved_ip: Option<&str>,
    status: u16,
    detail: &str,
) {
    let _ = state
        .ledger
        .record_proxy_request(method, target, resolved_ip, status, detail)
        .await;
}

async fn reject(
    state: &ProxyState,
    stream: &mut TcpStream,
    method: &str,
    target: &str,
    resolved_ip: Option<&str>,
    status: u16,
    detail: &str,
) {
    log_request(state, method, target, resolved_ip, status, detail).await;
    let extra: &[(&str, &str)] = if status == 407 {
        &[("Proxy-Authenticate", "Basic realm=\"feral\", Bearer")]
    } else if status == 429 {
        &[("Retry-After", "1")]
    } else {
        &[]
    };
    let _ = respond(stream, status, detail, extra).await;
}

async fn respond(
    stream: &mut TcpStream,
    status: u16,
    body: &str,
    extra: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        reason_phrase(status),
        body.len()
    );
    for (name, value) in extra {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    response.push_str(body);
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

fn parse_head(raw: &[u8]) -> Result<RequestHead, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "request head is not UTF-8".to_string())?;
    let mut lines = text.split('\n').map(|line| line.trim_end_matches('\r'));
    let request_line = lines
        .next()
        .ok_or_else(|| "missing request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing request method".to_string())?;
    let target = parts
        .next()
        .ok_or_else(|| "missing request target".to_string())?;
    let version = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_string())?;
    if parts.next().is_some() || !is_token(method) || !version.starts_with("HTTP/1.") {
        return Err("malformed request line".to_string());
    }
    let mut headers = Vec::new();
    let mut host_headers = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err("too many request headers".to_string());
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("folded request headers are not accepted".to_string());
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed request header".to_string())?;
        let name = name.trim();
        let value = value.trim();
        if !is_token(name)
            || value
                .bytes()
                .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err("invalid request header".to_string());
        }
        if name.eq_ignore_ascii_case("host") {
            host_headers += 1;
            if host_headers > 1 {
                return Err("multiple Host headers are not accepted".to_string());
            }
        }
        headers.push((name.to_string(), value.to_string()));
    }
    Ok(RequestHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    })
}

fn route_of(head: &RequestHead) -> Result<Route, String> {
    let method = head.method.to_ascii_uppercase();
    if method == "CONNECT" {
        if head.target.is_empty()
            || head
                .target
                .chars()
                .any(|ch| matches!(ch, '/' | '?' | '#' | '@'))
        {
            return Err("CONNECT requires host:port authority form".to_string());
        }
        let (host, port) = parse_authority(&head.target, 443)?;
        let url = url_for(&host, port, "https", "/");
        return Ok(Route::Connect { host, port, url });
    }
    if head.target.starts_with("https://") {
        return Err("HTTPS requests must use CONNECT".to_string());
    }
    if let Some(rest) = head.target.strip_prefix("http://") {
        let parsed = Url::parse(&format!("http://{rest}"))
            .map_err(|err| format!("invalid absolute request URL: {err}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("userinfo in proxy request URLs is not accepted".to_string());
        }
        let host = normalize_host(
            parsed
                .host_str()
                .ok_or_else(|| "request URL has no host".to_string())?,
        );
        if host.is_empty() {
            return Err("request URL has no host".to_string());
        }
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut origin_form = parsed.path().to_string();
        if origin_form.is_empty() {
            origin_form.push('/');
        }
        if let Some(query) = parsed.query() {
            origin_form.push('?');
            origin_form.push_str(query);
        }
        let full_url = url_for(&host, port, "http", &origin_form);
        return Ok(Route::Http {
            host,
            port,
            full_url,
            origin_form,
        });
    }
    if !head.target.starts_with('/') || head.target.contains('#') {
        return Err("unsupported proxy request target".to_string());
    }
    let host_header = find_header(&head.headers, "host")
        .ok_or_else(|| "origin-form request is missing Host".to_string())?;
    let (host, port) = parse_authority(host_header, 80)?;
    let full_url = url_for(&host, port, "http", &head.target);
    Ok(Route::Http {
        host,
        port,
        full_url,
        origin_form: head.target.clone(),
    })
}

fn parse_authority(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    let value = raw.trim();
    if value.is_empty() || value.contains('@') {
        return Err("invalid authority".to_string());
    }
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "unterminated IPv6 authority".to_string())?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            let text = after
                .strip_prefix(':')
                .ok_or_else(|| "invalid authority port".to_string())?;
            parse_port(text)?
        };
        if host.parse::<Ipv6Addr>().is_err() {
            return Err("bracketed authority is not an IPv6 address".to_string());
        }
        return Ok((normalize_host(host), port));
    }
    if let Some((host, port_text)) = value.rsplit_once(':') {
        if host.contains(':') {
            return Err("IPv6 literals must be bracketed".to_string());
        }
        let port = parse_port(port_text)?;
        return Ok((authority_host(host)?, port));
    }
    Ok((authority_host(value)?, default_port))
}

fn authority_host(raw: &str) -> Result<String, String> {
    let host = normalize_host(raw);
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '\\'))
    {
        return Err("invalid authority host".to_string());
    }
    Ok(host)
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or_else(|| raw.trim());
    trimmed.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid authority port".to_string());
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| "authority port is out of range".to_string())?;
    if port == 0 {
        return Err("authority port must be at least 1".to_string());
    }
    Ok(port)
}

fn url_for(host: &str, port: u16, scheme: &str, path: &str) -> String {
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    if port == default_port {
        format!("{scheme}://{host_part}{path}")
    } else {
        format!("{scheme}://{host_part}:{port}{path}")
    }
}

fn parse_status(response_head: &[u8]) -> u16 {
    std::str::from_utf8(response_head)
        .ok()
        .and_then(|text| text.lines().next())
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .unwrap_or(502)
}

fn find_header<'a>(headers: &'a [(String, String)], wanted: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
        .map(|(_, value)| value.as_str())
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn is_authorized(headers: &[(String, String)], expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-feral-token") {
            if constant_time_eq(value.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
            continue;
        }
        if !name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let value = value.trim();
        if let Some(rest) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        {
            if constant_time_eq(rest.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
            continue;
        }
        if let Some(rest) = value
            .strip_prefix("Basic ")
            .or_else(|| value.strip_prefix("basic "))
        {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(rest.trim()) {
                if let Ok(text) = String::from_utf8(bytes) {
                    if let Some((user, password)) = text.split_once(':') {
                        if constant_time_eq(user.as_bytes(), expected.as_bytes())
                            || constant_time_eq(password.as_bytes(), expected.as_bytes())
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn build_upstream_request(
    head: &RequestHead,
    method: &str,
    origin_form: &str,
    host: &str,
    port: u16,
    body: &[u8],
    engagement_header: Option<&(String, String)>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {origin_form} HTTP/1.1\r\n").as_bytes());
    let mut saw_host = false;
    let mut saw_engagement = false;
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-authorization"
                | "x-feral-token"
                | "proxy-connection"
                | "connection"
                | "keep-alive"
                | "upgrade"
                | "expect"
        ) {
            continue;
        }
        if lower == "host" {
            saw_host = true;
        }
        if engagement_header.is_some_and(|(configured, _)| configured.eq_ignore_ascii_case(name)) {
            saw_engagement = true;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !saw_host {
        let host_header = if port == 80 {
            host.to_string()
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        out.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    }
    if let Some((name, value)) = engagement_header {
        if !saw_engagement {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

fn ip_policy(ip: IpAddr, allow_loopback_lab: bool) -> Result<(), &'static str> {
    match ip {
        IpAddr::V4(ip) => ip_policy_v4(ip, allow_loopback_lab),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return ip_policy_v4(mapped, allow_loopback_lab);
            }
            ip_policy_v6(ip, allow_loopback_lab)
        }
    }
}

fn ip_policy_v4(ip: Ipv4Addr, allow_loopback_lab: bool) -> Result<(), &'static str> {
    if METADATA_V4.contains(&ip) {
        return Err("cloud metadata address is blocked");
    }
    if ip.is_link_local() {
        return Err("link-local address is blocked");
    }
    let octets = ip.octets();
    if octets[0] == 100 && (octets[1] & 0xc0) == 0x40 {
        return Err("CGNAT address is blocked");
    }
    if ip.is_unspecified() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST || octets[0] == 0 {
        return Err("unspecified, multicast or broadcast address is blocked");
    }
    if ip.is_loopback() || ip.is_private() {
        if allow_loopback_lab {
            return Ok(());
        }
        return Err("loopback or private lab address requires [proxy] allow_loopback_lab = true");
    }
    Ok(())
}

fn ip_policy_v6(ip: Ipv6Addr, allow_loopback_lab: bool) -> Result<(), &'static str> {
    if ip == METADATA_V6 {
        return Err("cloud metadata address is blocked");
    }
    let segments = ip.segments();
    if ip.is_unspecified() || ip.is_multicast() || (segments[0] & 0xffc0) == 0xfe80 {
        return Err("IPv6 link-local, unspecified or multicast address is blocked");
    }
    if ip.is_loopback() || (segments[0] & 0xfe00) == 0xfc00 {
        if allow_loopback_lab {
            return Ok(());
        }
        return Err("loopback or private lab address requires [proxy] allow_loopback_lab = true");
    }
    Ok(())
}

async fn resolve_pinned(
    host: &str,
    port: u16,
    allow_loopback_lab: bool,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let addresses: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        match tokio::time::timeout(DNS_TIMEOUT, lookup_host((host, port))).await {
            Ok(Ok(found)) => found.collect(),
            Ok(Err(err)) => {
                return Err(ResolveError::Failed(format!(
                    "DNS lookup for {host} failed: {err}"
                )))
            }
            Err(_) => {
                return Err(ResolveError::Failed(format!(
                    "DNS lookup for {host} timed out"
                )))
            }
        }
    };
    if addresses.is_empty() {
        return Err(ResolveError::Failed(format!(
            "DNS lookup for {host} returned no addresses"
        )));
    }
    for address in &addresses {
        if let Err(reason) = ip_policy(address.ip(), allow_loopback_lab) {
            return Err(ResolveError::Blocked {
                ip: address.ip().to_string(),
                reason,
            });
        }
    }
    Ok(addresses)
}

async fn connect_pinned(addresses: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_error = None;
    for address in addresses {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(err)) => last_error = Some(err),
            Err(_) => {
                last_error = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connect to {address} timed out"),
                ))
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved address")
    }))
}

async fn read_head(stream: &mut TcpStream) -> std::io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = buffer[..position + 4].to_vec();
            let rest = buffer[position + 4..].to_vec();
            return Ok(Some((head, rest)));
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request or response head is too large",
            ));
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed during head",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request or response head is too large",
            ));
        }
    }
}

async fn read_pending_line(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    loop {
        if let Some(position) = pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=position).collect();
            if line.len() > limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line is too large",
                ));
            }
            return Ok(line);
        }
        if pending.len() > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line is too large",
            ));
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client body ended early",
            ));
        }
        pending.extend_from_slice(&chunk[..read]);
    }
}

async fn read_exact_pending(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    length: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(length);
    if !pending.is_empty() {
        let take = length.min(pending.len());
        out.extend(pending.drain(..take));
    }
    let mut chunk = [0u8; 8192];
    while out.len() < length {
        let need = (length - out.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..need]).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client body ended early",
            ));
        }
        out.extend_from_slice(&chunk[..read]);
    }
    Ok(out)
}

fn body_io_error(err: std::io::Error) -> BodyError {
    BodyError {
        status: 400,
        message: format!("cannot read request body: {err}"),
    }
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), BodyError> {
    let mut raw = Vec::new();
    let mut decoded = Vec::new();
    loop {
        let line = read_pending_line(stream, pending, 1024)
            .await
            .map_err(body_io_error)?;
        raw.extend_from_slice(&line);
        let text = std::str::from_utf8(&line).map_err(|_| BodyError {
            status: 400,
            message: "chunk size line is not UTF-8".to_string(),
        })?;
        let size_text = text
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| BodyError {
            status: 400,
            message: "invalid chunk size".to_string(),
        })?;
        if size == 0 {
            let mut trailer_bytes = 0usize;
            let mut trailer_lines = 0usize;
            loop {
                let trailer = read_pending_line(stream, pending, MAX_HEADER_BYTES)
                    .await
                    .map_err(body_io_error)?;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                trailer_lines += 1;
                if trailer_bytes > MAX_HEADER_BYTES || trailer_lines > MAX_TRAILER_LINES {
                    return Err(BodyError {
                        status: 431,
                        message: "chunked trailers are too large".to_string(),
                    });
                }
                raw.extend_from_slice(&trailer);
                if trailer.as_slice() == b"\r\n" || trailer.as_slice() == b"\n" {
                    break;
                }
            }
            break;
        }
        if decoded.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err(BodyError {
                status: 413,
                message: "request body is too large".to_string(),
            });
        }
        let data = read_exact_pending(stream, pending, size + 2)
            .await
            .map_err(body_io_error)?;
        raw.extend_from_slice(&data);
        if &data[size..] != b"\r\n" {
            return Err(BodyError {
                status: 400,
                message: "invalid chunk terminator".to_string(),
            });
        }
        decoded.extend_from_slice(&data[..size]);
    }
    Ok((raw, decoded))
}

async fn read_body(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    headers: &[(String, String)],
) -> Result<(Vec<u8>, Vec<u8>), BodyError> {
    let content_lengths: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim())
        .collect();
    if let Some(transfer_encoding) = find_header(headers, "transfer-encoding") {
        if !content_lengths.is_empty() {
            return Err(BodyError {
                status: 400,
                message: "conflicting transfer-encoding and content-length".to_string(),
            });
        }
        let mut chunked = false;
        for part in transfer_encoding.split(',') {
            let part = part.trim();
            if part.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if !part.is_empty() {
                return Err(BodyError {
                    status: 400,
                    message: "unsupported transfer-encoding".to_string(),
                });
            }
        }
        if !chunked {
            return Err(BodyError {
                status: 400,
                message: "unsupported transfer-encoding".to_string(),
            });
        }
        return read_chunked_body(stream, pending).await;
    }
    if content_lengths.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut length = None;
    for value in content_lengths {
        let parsed: usize = value.parse().map_err(|_| BodyError {
            status: 400,
            message: "invalid content-length".to_string(),
        })?;
        if let Some(existing) = length {
            if existing != parsed {
                return Err(BodyError {
                    status: 400,
                    message: "conflicting content-length headers".to_string(),
                });
            }
        } else {
            length = Some(parsed);
        }
    }
    let length = length.unwrap_or(0);
    if length > MAX_BODY_BYTES {
        return Err(BodyError {
            status: 413,
            message: "request body is too large".to_string(),
        });
    }
    let data = read_exact_pending(stream, pending, length)
        .await
        .map_err(body_io_error)?;
    Ok((data.clone(), data))
}
