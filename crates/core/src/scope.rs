//! Scope guard: enforces the hard rule that intrusive tool modes only ever run
//! against localhost/Docker/lab targets, never against public hosts.

use std::net::IpAddr;
use std::sync::Mutex;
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub targets: Vec<String>,
}

impl Scope {
    pub fn new(targets: Vec<String>) -> Self {
        Self { targets }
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
    pub allow_destructive_methods: bool,
    pub max_requests_per_second: Option<f64>,
}

impl Policy {
    pub fn for_scope(scope: &Scope) -> Self {
        Self {
            allowed_targets: scope.targets.clone(),
            allow_destructive_methods: false,
            max_requests_per_second: Some(5.0),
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

    /// A target is only touched when it is one the operator configured.
    pub fn allows_target(&self, target: &str) -> bool {
        self.allowed_targets.iter().any(|allowed| allowed == target)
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
            allow_destructive_methods: true,
            max_requests_per_second: Some(5.0),
        };
        assert!(policy.check_method("DELETE").is_ok());
        assert!(policy.allows_target("http://127.0.0.1:3000"));
        assert!(!policy.allows_target("http://127.0.0.1:4000"));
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
