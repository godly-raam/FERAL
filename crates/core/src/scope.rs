//! Scope guard: enforces the hard rule that intrusive tool modes only ever run
//! against localhost/Docker/lab targets, never against public hosts.

use std::net::IpAddr;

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
    fn intrusive_modes_are_lab_only() {
        assert!(guard("https://example.com", ToolMode::Active).is_err());
        assert!(guard("https://example.com", ToolMode::Exploit).is_err());
        assert!(guard("http://127.0.0.1:3000", ToolMode::Active).is_ok());
        assert!(guard("https://example.com", ToolMode::Passive).is_ok());
    }
}
