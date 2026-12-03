//! Scope guard: enforces the hard rule that intrusive tool modes only ever run
//! against localhost/Docker/lab targets, never against public hosts.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use url::Url;

use crate::tool::{ToolError, ToolMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOrigin {
    /// 127.0.0.0/8, ::1, localhost.
    Loopback,
    /// RFC1918 ranges, link-local, and bare Docker service names.
    Lab,
    /// Anything routable on the internet.
    Public,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetAddress {
    pub host: String,
    pub origin: TargetOrigin,
}

/// Engagement scope: the targets the planner may decompose.
///
/// Targets may be exact URLs, bare hosts, `*.example.com` wildcards or CIDR
/// blocks. `exclude` always wins, which is how a bug-bounty programme's
/// out-of-scope hosts (`billing.example.com`) and destructive routes
/// (`*/logout`) are kept untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub targets: Vec<String>,
    pub exclude: Vec<String>,
    pub max_requests_per_sec: Option<u32>,
}

impl Scope {
    pub fn new(targets: Vec<String>) -> Self {
        Self {
            targets,
            exclude: Vec::new(),
            max_requests_per_sec: None,
        }
    }

    pub fn with_exclude(mut self, exclude: Vec<String>) -> Self {
        self.exclude = exclude;
        self
    }

    pub fn with_rate_limit(mut self, per_second: Option<u32>) -> Self {
        self.max_requests_per_sec = per_second.filter(|rate| *rate > 0);
        self
    }

    /// Wildcard patterns (`*.example.com`) that need an expansion pass.
    pub fn wildcards(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|target| target.contains('*'))
            .cloned()
            .collect()
    }

    /// Concrete targets only: wildcard patterns are expanded by discovery
    /// before they reach the planner.
    pub fn concrete_targets(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|target| !target.contains('*'))
            .cloned()
            .collect()
    }

    /// A URL/host is in scope when any target matches and no exclusion does.
    pub fn allows(&self, target: &str) -> bool {
        if self.exclude.iter().any(|rule| matches(rule, target)) {
            return false;
        }
        self.targets.iter().any(|rule| matches(rule, target))
    }
}

/// Glob-style match used for both `targets` and `exclude`.
///
pub fn matches(pattern: &str, target: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    let (host, path) = split_target(target);

    if let Some((network, prefix)) = parse_cidr(pattern) {
        return host
            .as_deref()
            .and_then(|host| host.parse::<IpAddr>().ok())
            .map(|ip| cidr_contains(network, prefix, ip))
            .unwrap_or(false);
    }

    if let Some(suffix) = pattern.strip_prefix("*.") {
        let suffix = suffix.to_ascii_lowercase();
        return host
            .as_deref()
            .map(|host| host == suffix || host.ends_with(&format!(".{suffix}")))
            .unwrap_or(false);
    }

    if let Some(suffix) = pattern.strip_prefix('*') {
        let suffix = suffix.trim_start_matches('/');
        let path = path.trim_start_matches('/');
        return !suffix.is_empty()
            && (path == suffix
                || path.ends_with(&format!("/{suffix}"))
                || path.is_empty() && suffix.is_empty());
    }

    // Exact URL or path.
    if pattern.starts_with('/') {
        let target_path = format!("/{}", path.trim_start_matches('/'));
        return target_path == pattern
            || target_path.starts_with(&format!("{}/", pattern.trim_end_matches('/')));
    }
    if pattern.starts_with("http://") || pattern.starts_with("https://") {
        return target.starts_with(pattern.trim_end_matches('/'));
    }

    // Exact host, with or without an explicit port.
    let pattern_lower = pattern.to_ascii_lowercase();
    let pattern_host = pattern_lower.split('/').next().unwrap_or(&pattern_lower);
    match &host {
        Some(host) => {
            if host == pattern_host {
                return true;
            }
            let without_port = host.split(':').next().unwrap_or(host);
            without_port == pattern_host.split(':').next().unwrap_or(pattern_host)
        }
        None => false,
    }
}

fn split_target(target: &str) -> (Option<String>, String) {
    let target = target.trim();
    if target.starts_with("/") {
        let path = target.split('?').next().unwrap_or(target);
        return (None, path.to_string());
    }
    if target.starts_with("http://") || target.starts_with("https://") {
        if let Ok(url) = Url::parse(target) {
            return (
                url.host_str().map(|host| host.to_ascii_lowercase()),
                url.path().to_string(),
            );
        }
    }
    let (host, path) = match target.split_once('/') {
        Some((host, rest)) => (host, format!("/{rest}")),
        None => (target, "/".to_string()),
    };
    (
        Some(host.to_ascii_lowercase()),
        path.split('?').next().unwrap_or(&path).to_string(),
    )
}

fn parse_cidr(pattern: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = pattern.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix <= max).then_some((ip, prefix))
}

fn cidr_contains(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(network) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(network) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

/// Parse a target (with or without a scheme) and classify where it lives.
pub fn inspect(target: &str) -> Result<TargetAddress, ToolError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(ToolError::OutOfScope("empty target".to_string()));
    }

    let url = parse_http_url(trimmed)?;

    let host = url
        .host_str()
        .ok_or_else(|| ToolError::OutOfScope(format!("target '{trimmed}' has no host")))?;

    Ok(TargetAddress {
        host: host.to_string(),
        origin: classify(host),
    })
}

/// Accept `host:port/path` and `scheme://host` shapes. A bare `host:port` parses
/// as a URL with scheme "host", so only http(s) URLs with a host are trusted.
fn parse_http_url(target: &str) -> Result<Url, ToolError> {
    let mut last_error = None;
    for candidate in [target.to_string(), format!("http://{target}")] {
        match Url::parse(&candidate) {
            Ok(url) if url.host_str().is_some() && matches!(url.scheme(), "http" | "https") => {
                return Ok(url)
            }
            Ok(_) => continue,
            Err(err) => last_error = Some(err),
        }
    }

    let detail = last_error
        .map(|err| err.to_string())
        .unwrap_or_else(|| "no usable host".to_string());
    Err(ToolError::OutOfScope(format!(
        "cannot parse target '{target}': {detail}"
    )))
}

fn classify(host: &str) -> TargetOrigin {
    let host = host.trim_end_matches('.').to_ascii_lowercase();

    if host == "localhost" || host.ends_with(".localhost") {
        return TargetOrigin::Loopback;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) if v4.is_loopback() => TargetOrigin::Loopback,
            IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => TargetOrigin::Lab,
            IpAddr::V6(v6) if v6.is_loopback() => TargetOrigin::Loopback,
            IpAddr::V6(v6)
                if (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80 =>
            {
                TargetOrigin::Lab
            }
            _ => TargetOrigin::Public,
        };
    }

    // A dotless hostname is a container/service name (docker compose), which can
    // only resolve inside the local network.
    if host.contains('.') {
        TargetOrigin::Public
    } else {
        TargetOrigin::Lab
    }
}

/// Methods that change or remove server state. The harness never replays them
/// unless an operator explicitly opts in; a planner cannot talk its way past
/// this, because it is checked in Rust before any adapter is invoked.
pub const DESTRUCTIVE_METHODS: [&str; 2] = ["DELETE", "PURGE"];

/// Deterministic request policy. Scope allowlists come from the engagement,
/// destructive methods are blocked here, and the rate limiter caps how fast a
/// lab target is hit. Nothing about this is delegated to a model.
#[derive(Debug, Clone)]
pub struct Policy {
    pub allowed_targets: Vec<String>,
    pub exclude: Vec<String>,
    pub allow_destructive_methods: bool,
    pub max_requests_per_second: Option<f64>,
}

impl Policy {
    pub fn for_scope(scope: &Scope) -> Self {
        Self {
            allowed_targets: scope.targets.clone(),
            exclude: scope.exclude.clone(),
            allow_destructive_methods: false,
            max_requests_per_second: scope.max_requests_per_sec.map(f64::from).or(Some(5.0)),
        }
    }

    pub fn with_destructive_methods(mut self, allow: bool) -> Self {
        self.allow_destructive_methods = allow;
        self
    }

    pub fn with_rate_limit(mut self, per_second: Option<f64>) -> Self {
        self.max_requests_per_second = per_second.filter(|rate| *rate > 0.0);
        self
    }

    /// A target is only touched when it is one the operator configured, and
    /// never when an exclusion matches it.
    pub fn allows_target(&self, target: &str) -> bool {
        !self.exclude.iter().any(|rule| matches(rule, target))
            && self
                .allowed_targets
                .iter()
                .any(|allowed| matches(allowed, target))
    }

    pub fn check_method(&self, method: &str) -> Result<(), ToolError> {
        if self.allow_destructive_methods {
            return Ok(());
        }
        let upper = method.to_ascii_uppercase();
        if DESTRUCTIVE_METHODS.contains(&upper.as_str()) {
            return Err(ToolError::OutOfScope(format!(
                "{upper} is a destructive method; enable it explicitly in policy to replay it"
            )));
        }
        Ok(())
    }
}

/// Default policy: destructive methods blocked.
pub fn guard_method(method: &str) -> Result<(), ToolError> {
    let policy = Policy {
        allowed_targets: Vec::new(),
        exclude: Vec::new(),
        allow_destructive_methods: false,
        max_requests_per_second: None,
    };
    policy.check_method(method)
}

/// Spacing between outbound requests to one target. `acquire` never allows two
/// callers inside the same interval.
#[derive(Debug)]
pub struct RateLimiter {
    interval: Option<Duration>,
    next: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(per_second: Option<f64>) -> Self {
        let interval = per_second
            .filter(|rate| *rate > 0.0)
            .map(|rate| Duration::from_secs_f64(1.0 / rate));
        Self {
            interval,
            next: Mutex::new(Instant::now()),
        }
    }

    pub async fn acquire(&self) {
        let Some(interval) = self.interval else {
            return;
        };
        let wait = {
            let mut next = self
                .next
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = Instant::now();
            let scheduled = (*next).max(now);
            *next = scheduled + interval;
            scheduled.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Refuse intrusive modes against public targets. Returns the inspected address.
pub fn guard(target: &str, mode: ToolMode) -> Result<TargetAddress, ToolError> {
    let address = inspect(target)?;
    if mode.is_intrusive() && address.origin == TargetOrigin::Public {
        return Err(ToolError::OutOfScope(format!(
            "{} is a public host; {} tools only run against localhost/Docker/lab targets",
            address.host,
            mode.as_str()
        )));
    }
    Ok(address)
}

/// Scope-aware variant: a public host is allowed only when the engagement
/// explicitly names it (exact host, wildcard or CIDR) and no exclusion matches.
pub fn guard_in(target: &str, mode: ToolMode, scope: &Scope) -> Result<TargetAddress, ToolError> {
    let address = inspect(target)?;
    if address.origin == TargetOrigin::Public && !scope.allows(target) {
        return Err(ToolError::OutOfScope(format!(
            "{} is a public host that this engagement does not name",
            address.host
        )));
    }
    if mode.is_intrusive() && address.origin == TargetOrigin::Public && !scope.allows(target) {
        return Err(ToolError::OutOfScope(format!(
            "{} is out of scope for {} tools",
            address.host,
            mode.as_str()
        )));
    }
    Ok(address)
}

/// Per-host pacing: each host gets its own interval limiter, so a wide wildcard
/// scope cannot concentrate requests on one host.
#[derive(Debug)]
pub struct HostRateLimiter {
    per_second: Option<f64>,
    hosts: Mutex<HashMap<String, Arc<RateLimiter>>>,
}

impl HostRateLimiter {
    pub fn new(per_second: Option<f64>) -> Self {
        Self {
            per_second: per_second.filter(|rate| *rate > 0.0),
            hosts: Mutex::new(HashMap::new()),
        }
    }

    pub async fn acquire(&self, target: &str) {
        let host = host_of(target);
        let limiter = {
            let mut hosts = self
                .hosts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(
                hosts
                    .entry(host)
                    .or_insert_with(|| Arc::new(RateLimiter::new(self.per_second))),
            )
        };
        limiter.acquire().await;
    }
}

/// Host component of a URL, bare host or path target.
pub fn host_of(target: &str) -> String {
    let (host, _) = split_target(target);
    host.unwrap_or_else(|| "local".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_loopback_and_lab_hosts() {
        assert_eq!(
            inspect("http://127.0.0.1:3000").unwrap().origin,
            TargetOrigin::Loopback
        );
        assert_eq!(
            inspect("localhost:8080/api").unwrap().origin,
            TargetOrigin::Loopback
        );
        assert_eq!(
            inspect("http://172.17.0.4:3000").unwrap().origin,
            TargetOrigin::Lab
        );
        assert_eq!(
            inspect("juice-shop:3000").unwrap().origin,
            TargetOrigin::Lab
        );
        assert_eq!(
            inspect("https://example.com/login").unwrap().origin,
            TargetOrigin::Public
        );
    }

    #[test]
    fn destructive_methods_are_blocked_by_default() {
        assert!(guard_method("GET").is_ok());
        assert!(guard_method("POST").is_ok());
        assert!(guard_method("delete").is_err());

        let policy = Policy {
            allowed_targets: vec!["http://127.0.0.1:3000".to_string()],
            exclude: Vec::new(),
            allow_destructive_methods: true,
            max_requests_per_second: Some(5.0),
        };
        assert!(policy.check_method("DELETE").is_ok());
        assert!(policy.allows_target("http://127.0.0.1:3000"));
        assert!(!policy.allows_target("http://127.0.0.1:4000"));
    }

    #[test]
    fn wildcard_targets_match_subdomains_without_suffix_spoofing() {
        let scope = Scope::new(vec!["*.example.com".to_string()]);
        assert!(scope.allows("https://api.example.com/users"));
        assert!(scope.allows("https://staging.v2.example.com"));
        assert!(scope.allows("example.com"));

        assert!(!scope.allows("https://evil-example.com"));
        assert!(!scope.allows("https://notexample.com"));
        assert!(!scope.allows("https://example.com.evil.test"));
        assert_eq!(scope.wildcards(), vec!["*.example.com".to_string()]);
        assert!(scope.concrete_targets().is_empty());
    }

    #[test]
    fn exclude_patterns_always_win() {
        let scope = Scope::new(vec!["*.example.com".to_string()]).with_exclude(vec![
            "billing.example.com".to_string(),
            "*/logout".to_string(),
            "*/delete-account".to_string(),
        ]);
        assert!(scope.allows("https://api.example.com/orders"));
        assert!(!scope.allows("https://billing.example.com/invoices"));
        assert!(!scope.allows("https://api.example.com/logout"));
        assert!(!scope.allows("https://api.example.com/account/delete-account"));

        let policy = Policy::for_scope(&scope);
        assert!(policy.allows_target("https://api.example.com/orders"));
        assert!(!policy.allows_target("https://billing.example.com/invoices"));
        assert!(!policy.allows_target("https://api.example.com/logout"));
    }

    #[test]
    fn cidr_targets_match_only_their_network() {
        let scope = Scope::new(vec![
            "10.20.0.0/16".to_string(),
            "*.example.com".to_string(),
        ]);
        assert!(scope.allows("http://10.20.4.7:8080/api"));
        assert!(!scope.allows("http://10.21.4.7:8080/api"));
        assert!(!scope.allows("http://11.20.4.7"));
    }

    #[test]
    fn scope_aware_guard_only_permits_named_public_hosts() {
        let scope = Scope::new(vec!["*.example.com".to_string()]);
        assert!(guard_in("https://api.example.com", ToolMode::Active, &scope).is_ok());
        assert!(guard_in("https://unlisted.test", ToolMode::Active, &scope).is_err());
        assert!(guard_in("http://127.0.0.1:3000", ToolMode::Active, &scope).is_ok());
    }

    #[tokio::test]
    async fn per_host_rate_limit_paces_each_host_independently() {
        // 50 req/s => a 20 ms interval per host.
        let limiter = HostRateLimiter::new(Some(50.0));
        let started = std::time::Instant::now();
        limiter.acquire("https://api.example.com/a").await;
        limiter.acquire("https://api.example.com/b").await;
        let first_host = started.elapsed();
        assert!(
            first_host >= Duration::from_millis(15),
            "second request to the same host must wait, took {first_host:?}"
        );

        // A different host has its own bucket and is not slowed down by it.
        let other_start = std::time::Instant::now();
        limiter.acquire("https://staging.example.com/a").await;
        assert!(
            other_start.elapsed() < Duration::from_millis(15),
            "other hosts must not share the interval"
        );
    }

    #[tokio::test]
    async fn rate_limiter_spaces_requests() {
        let limiter = RateLimiter::new(Some(100.0));
        let started = std::time::Instant::now();
        limiter.acquire().await;
        limiter.acquire().await;
        limiter.acquire().await;
        assert!(started.elapsed() >= Duration::from_millis(15));
    }

    #[test]
    fn intrusive_modes_are_lab_only() {
        assert!(guard("https://example.com", ToolMode::Active).is_err());
        assert!(guard("https://example.com", ToolMode::Exploit).is_err());
        assert!(guard("http://127.0.0.1:3000", ToolMode::Active).is_ok());
        assert!(guard("https://example.com", ToolMode::Passive).is_ok());
    }
}
