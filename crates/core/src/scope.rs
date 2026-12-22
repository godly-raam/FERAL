use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::{OwnedMutexGuard, Semaphore};
use url::Url;

use crate::tool::{ToolError, ToolMode, VulnClass};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOrigin {
    Loopback,
    Lab,
    Public,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetAddress {
    pub host: String,
    pub origin: TargetOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyViolation {
    Expired,
    OutsideTestingWindow,
    DisallowedClass,
}

impl PolicyViolation {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyViolation::Expired => "expired",
            PolicyViolation::OutsideTestingWindow => "outside_testing_window",
            PolicyViolation::DisallowedClass => "disallowed_class",
        }
    }
}

impl std::fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authorization {
    pub expires_at: Option<OffsetDateTime>,
    pub testing_window: Option<(u16, u16)>,
    pub allowed_classes: Vec<VulnClass>,
}

impl Authorization {
    pub fn parse(
        expires_at: Option<&str>,
        testing_window: Option<(&str, &str)>,
        allowed_classes: &[String],
    ) -> Result<Self, String> {
        let expires_at = expires_at.map(parse_timestamp).transpose()?;
        let testing_window = testing_window
            .map(|(start, end)| {
                Ok::<_, String>((parse_minute_of_day(start)?, parse_minute_of_day(end)?))
            })
            .transpose()?;
        if testing_window.is_some_and(|(start, end)| start == end) {
            return Err("scope.testing_window start_utc and end_utc must differ".to_string());
        }
        let mut classes = Vec::new();
        for name in allowed_classes {
            let class = parse_class(name)?;
            if !classes.contains(&class) {
                classes.push(class);
            }
        }
        Ok(Self {
            expires_at,
            testing_window,
            allowed_classes: classes,
        })
    }
}

fn parse_timestamp(value: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(value.trim(), &Rfc3339)
        .map_err(|err| format!("scope.expires_at '{value}' is not an RFC 3339 timestamp: {err}"))
}

fn parse_minute_of_day(value: &str) -> Result<u16, String> {
    let (hours, minutes) = value
        .trim()
        .split_once(':')
        .ok_or_else(|| format!("scope.testing_window '{value}' must use the HH:MM UTC format"))?;
    let bad = || format!("scope.testing_window '{value}' must use the HH:MM UTC format");
    if hours.len() != 2 || minutes.len() != 2 {
        return Err(bad());
    }
    let hours: u16 = hours.parse().map_err(|_| bad())?;
    let minutes: u16 = minutes.parse().map_err(|_| bad())?;
    if hours > 23 || minutes > 59 {
        return Err(bad());
    }
    Ok(hours * 60 + minutes)
}

fn parse_class(name: &str) -> Result<VulnClass, String> {
    let normalised = name.trim().to_ascii_lowercase();
    match normalised.as_str() {
        "code_exec" | "code-exec" => Ok(VulnClass::Rce),
        other => other
            .parse::<VulnClass>()
            .map_err(|_| format!("scope.allowed_classes has unknown class '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SideEffectMode {
    #[default]
    Block,
    Allow,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SideEffectPolicy {
    pub mode: SideEffectMode,
    pub allow_patterns: Vec<String>,
    pub allow_single_recipient: bool,
    pub allowed_recipient_domains: Vec<String>,
}

const SENSITIVE_ACTION_TERMS: [&str; 12] = [
    "notify",
    "broadcast",
    "email",
    "mail",
    "sms",
    "invite",
    "webhook",
    "charge",
    "billing",
    "refund",
    "bulk",
    "batch",
];
const BULK_ACTION_TERMS: [&str; 4] = ["broadcast", "bulk", "batch", "mass"];

impl SideEffectPolicy {
    pub fn check(&self, method: &str, target: &str, body: Option<&Value>) -> Result<(), String> {
        let upper = method.to_ascii_uppercase();
        if matches!(upper.as_str(), "GET" | "HEAD" | "OPTIONS") {
            return Ok(());
        }
        if self.mode == SideEffectMode::Allow {
            return Ok(());
        }
        let url = target.trim();
        let path = Url::parse(url)
            .map(|parsed| {
                let mut path = parsed.path().to_string();
                if let Some(query) = parsed.query() {
                    path.push('?');
                    path.push_str(query);
                }
                path
            })
            .unwrap_or_else(|_| url.split('#').next().unwrap_or(url).to_string());
        let mutation_fields = body
            .and_then(|value| value.get("query"))
            .and_then(Value::as_str)
            .and_then(graphql_mutation_names)
            .unwrap_or_default();
        let haystack = format!("{} {}", path.to_ascii_lowercase(), mutation_fields);
        let matched: Vec<&str> = SENSITIVE_ACTION_TERMS
            .iter()
            .copied()
            .filter(|term| haystack.contains(term))
            .collect();
        if matched.is_empty() {
            return Ok(());
        }
        let path_only = path.split('?').next().unwrap_or(&path);
        if self.allow_patterns.iter().any(|pattern| {
            matches(pattern, url)
                || matches(pattern, path_only)
                || path_only
                    .to_ascii_lowercase()
                    .contains(&pattern.trim().to_ascii_lowercase())
        }) {
            return Ok(());
        }
        let bulk = matched
            .iter()
            .any(|term| BULK_ACTION_TERMS.contains(term) || haystack.contains("mass-delete"));
        if !bulk && recipients_in_allowed_domains(body, &self.allowed_recipient_domains) {
            return Ok(());
        }
        if self.allow_single_recipient && !bulk && is_single_recipient(body) {
            return Ok(());
        }
        Err(format!(
            "side_effect_policy_blocked: {upper} {path} matches sensitive action pattern(s) {}",
            matched.join(", ")
        ))
    }
}

fn graphql_mutation_names(query: &str) -> Option<String> {
    let trimmed = query.trim_start();
    if !trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mutation"))
    {
        return None;
    }
    let mut names = Vec::new();
    let header_end = trimmed.find(['(', '{']).unwrap_or(trimmed.len());
    for word in trimmed[..header_end].split_whitespace().skip(1) {
        names.push(word.to_ascii_lowercase());
    }
    if let Some(start) = trimmed.find('{') {
        let field: String = trimmed[start + 1..]
            .trim_start()
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        if !field.is_empty() {
            names.push(field.to_ascii_lowercase());
        }
    }
    Some(names.join(" "))
}

fn recipients_in_allowed_domains(body: Option<&Value>, domains: &[String]) -> bool {
    if domains.is_empty() {
        return false;
    }
    let Some(Value::Object(map)) = body else {
        return false;
    };
    for key in ["cc", "bcc"] {
        match map.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) if items.is_empty() => {}
            Some(Value::String(text)) if text.trim().is_empty() => {}
            _ => return false,
        }
    }
    let mut addresses = Vec::new();
    for key in ["to", "recipient", "recipients", "email", "emails"] {
        let Some(value) = map.get(key) else {
            continue;
        };
        match value {
            Value::String(text) if !text.trim().is_empty() => {
                addresses.push(text.trim().to_string())
            }
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::String(text) if !text.trim().is_empty() => {
                            addresses.push(text.trim().to_string())
                        }
                        _ => return false,
                    }
                }
            }
            Value::Null => {}
            _ => return false,
        }
    }
    if addresses.len() != 1 {
        return false;
    }
    let address = &addresses[0];
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    if !local.to_ascii_lowercase().starts_with("feral-") || domain.contains('@') {
        return false;
    }
    domains
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(domain.trim()))
}

fn is_single_recipient(body: Option<&Value>) -> bool {
    let Some(Value::Object(map)) = body else {
        return false;
    };
    let recipient_keys = [
        "to",
        "recipient",
        "recipients",
        "email",
        "emails",
        "phone",
        "phones",
        "sms",
    ];
    let mut count = 0usize;
    for (key, value) in map {
        let lower = key.to_ascii_lowercase();
        if lower == "cc" || lower == "bcc" {
            match value {
                Value::Array(items) if items.len() <= 1 => {}
                Value::Null => {}
                _ => return false,
            }
            continue;
        }
        if !recipient_keys.contains(&lower.as_str()) {
            continue;
        }
        match value {
            Value::String(text) if !text.trim().is_empty() => count += 1,
            Value::Number(_) => count += 1,
            Value::Array(items) => count += items.len(),
            _ => return false,
        }
    }
    count == 1
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub targets: Vec<String>,
    pub exclude: Vec<String>,
    pub max_requests_per_sec: Option<u32>,
    pub authorization: Authorization,
    pub allow_destructive: bool,
    pub side_effects: SideEffectPolicy,
}

impl Scope {
    pub fn new(targets: Vec<String>) -> Self {
        Self {
            targets,
            exclude: Vec::new(),
            max_requests_per_sec: None,
            authorization: Authorization::default(),
            allow_destructive: false,
            side_effects: SideEffectPolicy::default(),
        }
    }

    pub fn with_side_effects(mut self, side_effects: SideEffectPolicy) -> Self {
        self.side_effects = side_effects;
        self
    }

    pub fn check_side_effects(
        &self,
        method: &str,
        target: &str,
        body: Option<&Value>,
    ) -> Result<(), ToolError> {
        self.side_effects
            .check(method, target, body)
            .map_err(ToolError::OutOfScope)
    }

    pub fn with_exclude(mut self, exclude: Vec<String>) -> Self {
        self.exclude = exclude;
        self
    }

    pub fn with_rate_limit(mut self, per_second: Option<u32>) -> Self {
        self.max_requests_per_sec = per_second.filter(|rate| *rate > 0);
        self
    }

    pub fn with_authorization(mut self, authorization: Authorization) -> Self {
        self.authorization = authorization;
        self
    }

    pub fn with_destructive(mut self, allow: bool) -> Self {
        self.allow_destructive = allow;
        self
    }

    pub fn allows_destructive(&self) -> bool {
        self.allow_destructive
    }

    pub fn check_method(&self, method: &str) -> Result<(), ToolError> {
        Policy::for_scope(self).check_method(method)
    }

    pub fn guard_request(
        &self,
        target: &str,
        method: &str,
        body: Option<&Value>,
    ) -> Result<TargetAddress, ToolError> {
        let address = guard_in(target, self)?;
        self.check_side_effects(method, target, body)?;
        Ok(address)
    }

    pub fn time_violation(&self, now: OffsetDateTime) -> Option<PolicyViolation> {
        if self
            .authorization
            .expires_at
            .is_some_and(|expires_at| now >= expires_at)
        {
            return Some(PolicyViolation::Expired);
        }
        let (start, end) = self.authorization.testing_window?;
        let minute = now.hour() as u16 * 60 + now.minute() as u16;
        let inside = if start < end {
            minute >= start && minute < end
        } else {
            minute >= start || minute < end
        };
        (!inside).then_some(PolicyViolation::OutsideTestingWindow)
    }

    pub fn policy_violation(
        &self,
        class: VulnClass,
        now: OffsetDateTime,
    ) -> Option<PolicyViolation> {
        self.time_violation(now).or_else(|| {
            (!self.authorization.allowed_classes.is_empty()
                && !self.authorization.allowed_classes.contains(&class))
            .then_some(PolicyViolation::DisallowedClass)
        })
    }

    pub fn policy_check(&self, class: VulnClass) -> Result<(), ToolError> {
        match self.policy_violation(class, OffsetDateTime::now_utc()) {
            Some(violation) => Err(ToolError::OutOfScope(format!(
                "engagement authorization policy: {violation}"
            ))),
            None => Ok(()),
        }
    }

    pub fn wildcards(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|target| target.contains('*'))
            .cloned()
            .collect()
    }

    pub fn concrete_targets(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|target| !target.contains('*'))
            .cloned()
            .collect()
    }

    pub fn allows(&self, target: &str) -> bool {
        if self.exclude.iter().any(|rule| matches(rule, target)) {
            return false;
        }
        self.targets.iter().any(|rule| matches(rule, target))
    }
}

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

    if pattern.starts_with('/') {
        let target_path = format!("/{}", path.trim_start_matches('/'));
        return target_path == pattern
            || target_path.starts_with(&format!("{}/", pattern.trim_end_matches('/')));
    }
    if pattern.starts_with("http://") || pattern.starts_with("https://") {
        let Ok(pattern_url) = Url::parse(pattern) else {
            return false;
        };
        let Ok(target_url) = Url::parse(target.trim()) else {
            return false;
        };
        if pattern_url.scheme() != target_url.scheme() {
            return false;
        }
        let pattern_host = pattern_url.host_str().map(str::to_ascii_lowercase);
        let target_host = target_url.host_str().map(str::to_ascii_lowercase);
        if pattern_host.is_none() || pattern_host != target_host {
            return false;
        }
        if pattern_url.port_or_known_default() != target_url.port_or_known_default() {
            return false;
        }
        let pattern_path = pattern_url.path();
        let target_path = target_url.path();
        return target_path.starts_with(pattern_path)
            && (target_path == pattern_path
                || pattern_path.ends_with('/')
                || target_path.as_bytes().get(pattern_path.len()) == Some(&b'/'));
    }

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

    if host.contains('.') {
        TargetOrigin::Public
    } else {
        TargetOrigin::Lab
    }
}

pub const DESTRUCTIVE_METHODS: [&str; 2] = ["DELETE", "PURGE"];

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
            allow_destructive_methods: scope.allows_destructive(),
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

pub fn guard_method(method: &str) -> Result<(), ToolError> {
    let policy = Policy {
        allowed_targets: Vec::new(),
        exclude: Vec::new(),
        allow_destructive_methods: false,
        max_requests_per_second: None,
    };
    policy.check_method(method)
}

const MAX_BACKOFF: Duration = Duration::from_secs(30);
const BASE_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct ThrottleState {
    failures: u32,
    until: Option<Instant>,
}

#[derive(Debug)]
pub struct RateLimiter {
    interval: Option<Duration>,
    next: Mutex<Instant>,
    throttle: Mutex<ThrottleState>,
}

impl RateLimiter {
    pub fn new(per_second: Option<f64>) -> Self {
        let interval = per_second
            .filter(|rate| *rate > 0.0)
            .map(|rate| Duration::from_secs_f64(1.0 / rate));
        Self {
            interval,
            next: Mutex::new(Instant::now()),
            throttle: Mutex::new(ThrottleState::default()),
        }
    }

    pub async fn acquire(&self) {
        self.wait_for_backoff().await;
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
        let wait = wait.saturating_add(jitter(interval));
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    async fn wait_for_backoff(&self) {
        let wait = {
            let state = self
                .throttle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state
                .until
                .map(|until| until.saturating_duration_since(Instant::now()))
                .unwrap_or_default()
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    pub fn record_throttle(&self, retry_after: Option<Duration>) {
        let mut state = self
            .throttle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.failures = state.failures.saturating_add(1);
        let delay = retry_after
            .unwrap_or_else(|| backoff_for(state.failures))
            .min(MAX_BACKOFF);
        let delay = delay.saturating_add(jitter(delay)).min(MAX_BACKOFF);
        let until = Instant::now() + delay;
        state.until = Some(
            state
                .until
                .map(|existing| existing.max(until))
                .unwrap_or(until),
        );
    }

    pub fn record_success(&self) {
        let mut state = self
            .throttle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.failures = 0;
        state.until = None;
    }
}

fn backoff_for(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(5);
    BASE_BACKOFF
        .saturating_mul(1u32 << exponent)
        .min(MAX_BACKOFF)
}

fn jitter(interval: Duration) -> Duration {
    let span = interval.as_nanos() / 4;
    if span == 0 {
        return Duration::ZERO;
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let tick = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let mixed = now ^ u128::from(tick).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    Duration::from_nanos((mixed % (span + 1)) as u64)
}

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

pub fn guard_request_in(
    target: &str,
    method: &str,
    scope: &Scope,
    body: Option<&Value>,
) -> Result<TargetAddress, ToolError> {
    let address = guard_in(target, scope)?;
    scope.check_side_effects(method, target, body)?;
    Ok(address)
}

pub fn guard_in(target: &str, scope: &Scope) -> Result<TargetAddress, ToolError> {
    let address = inspect(target)?;
    if address.origin == TargetOrigin::Public {
        if !scope.allows(target) {
            return Err(ToolError::OutOfScope(format!(
                "{} is a public host that this engagement does not name",
                address.host
            )));
        }
        return Ok(address);
    }
    if address.origin == TargetOrigin::Loopback {
        let has_loopback_target = scope.targets.iter().any(|candidate| {
            inspect(candidate)
                .map(|parsed| parsed.origin == TargetOrigin::Loopback)
                .unwrap_or(false)
        });
        let host_allowed = scope.targets.iter().any(|candidate| {
            inspect(candidate)
                .map(|parsed| parsed.host.eq_ignore_ascii_case(&address.host))
                .unwrap_or(false)
        });
        if has_loopback_target && !host_allowed {
            return Err(ToolError::OutOfScope(format!(
                "{} is outside the engagement's loopback scope",
                address.host
            )));
        }
        return Ok(address);
    }
    if !scope.allows(target) {
        return Err(ToolError::OutOfScope(format!(
            "{} is a lab host that this engagement does not name",
            address.host
        )));
    }
    Ok(address)
}

const CIRCUIT_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct CircuitState {
    failures: u32,
    open_until: Option<Instant>,
}

pub struct HostPermit {
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

#[derive(Debug)]
pub struct HostRateLimiter {
    per_second: Option<f64>,
    hosts: Mutex<HashMap<String, Arc<RateLimiter>>>,
    max_concurrent_per_host: Option<usize>,
    semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
    max_consecutive_failures: Option<u32>,
    circuit: Mutex<HashMap<String, CircuitState>>,
    max_campaign_requests: Option<u64>,
    campaign_requests: AtomicU64,
}

impl HostRateLimiter {
    pub fn new(per_second: Option<f64>) -> Self {
        Self {
            per_second: per_second.filter(|rate| *rate > 0.0),
            hosts: Mutex::new(HashMap::new()),
            max_concurrent_per_host: None,
            semaphores: Mutex::new(HashMap::new()),
            max_consecutive_failures: None,
            circuit: Mutex::new(HashMap::new()),
            max_campaign_requests: None,
            campaign_requests: AtomicU64::new(0),
        }
    }

    pub fn with_pacing_limits(
        mut self,
        max_concurrent_per_host: Option<usize>,
        max_consecutive_failures: Option<u32>,
        max_campaign_requests: Option<u64>,
    ) -> Self {
        self.max_concurrent_per_host = max_concurrent_per_host.filter(|limit| *limit > 0);
        self.max_consecutive_failures = max_consecutive_failures.filter(|limit| *limit > 0);
        self.max_campaign_requests = max_campaign_requests.filter(|limit| *limit > 0);
        self
    }

    pub async fn acquire(&self, target: &str) {
        self.limiter_for(target).acquire().await;
    }

    pub async fn acquire_permit(&self, target: &str) -> Result<HostPermit, String> {
        self.circuit_allows(target)?;
        self.reserve_campaign_request()?;
        self.limiter_for(target).acquire().await;
        let permit = match self.semaphore_for(target) {
            Some(semaphore) => Some(
                semaphore
                    .acquire_owned()
                    .await
                    .map_err(|_| "host concurrency limiter closed".to_string())?,
            ),
            None => None,
        };
        Ok(HostPermit { _permit: permit })
    }

    pub fn circuit_allows(&self, key: &str) -> Result<(), String> {
        let circuit = self
            .circuit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(state) = circuit.get(key) {
            if state.open_until.is_some_and(|until| Instant::now() < until) {
                return Err(format!(
                    "circuit_breaker_open: repeated throttling or authentication failures for {key}"
                ));
            }
        }
        Ok(())
    }

    pub fn record_failure(&self, key: &str) {
        let Some(limit) = self.max_consecutive_failures else {
            return;
        };
        let mut circuit = self
            .circuit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = circuit.entry(key.to_string()).or_default();
        state.failures = state.failures.saturating_add(1);
        if state.failures >= limit {
            state.open_until = Some(Instant::now() + CIRCUIT_COOLDOWN);
        }
    }

    pub fn record_circuit_success(&self, key: &str) {
        let mut circuit = self
            .circuit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        circuit.remove(key);
    }

    pub fn record_throttle(&self, target: &str, retry_after: Option<Duration>) {
        self.limiter_for(target).record_throttle(retry_after);
        self.record_failure(target);
    }

    pub fn record_success(&self, target: &str) {
        self.limiter_for(target).record_success();
        self.record_circuit_success(target);
    }

    fn reserve_campaign_request(&self) -> Result<(), String> {
        let Some(max) = self.max_campaign_requests else {
            return Ok(());
        };
        loop {
            let current = self.campaign_requests.load(Ordering::SeqCst);
            if current >= max {
                return Err(format!(
                    "campaign_request_cap_reached: limit {max} requests reached"
                ));
            }
            if self
                .campaign_requests
                .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    fn limiter_for(&self, target: &str) -> Arc<RateLimiter> {
        let host = host_of(target);
        let mut hosts = self
            .hosts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            hosts
                .entry(host)
                .or_insert_with(|| Arc::new(RateLimiter::new(self.per_second))),
        )
    }

    fn semaphore_for(&self, target: &str) -> Option<Arc<Semaphore>> {
        let limit = self.max_concurrent_per_host?;
        let host = host_of(target);
        let mut semaphores = self
            .semaphores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Some(Arc::clone(
            semaphores
                .entry(host)
                .or_insert_with(|| Arc::new(Semaphore::new(limit))),
        ))
    }
}

pub fn host_of(target: &str) -> String {
    let (host, _) = split_target(target);
    host.unwrap_or_else(|| "local".to_string())
}

#[derive(Debug, Default)]
pub struct MutationLeases {
    leases: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl MutationLeases {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn acquire(&self, method: &str, url: &str) -> Option<OwnedMutexGuard<()>> {
        if !matches!(
            method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return None;
        }
        let key = mutation_lease_key(url)?;
        let lease = {
            let mut leases = self
                .leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(
                leases
                    .entry(key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        Some(lease.lock_owned().await)
    }
}

pub fn global_mutation_leases() -> &'static MutationLeases {
    static LEASES: OnceLock<MutationLeases> = OnceLock::new();
    LEASES.get_or_init(MutationLeases::new)
}

pub async fn acquire_mutation_lease(method: &str, url: &str) -> Option<OwnedMutexGuard<()>> {
    global_mutation_leases().acquire(method, url).await
}

pub fn mutation_lease_key(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    let segments: Vec<&str> = parsed
        .path()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.is_empty() {
        return Some(format!("{host}{port}|/"));
    }
    let (id, prefix) = segments.split_last()?;
    Some(format!("{host}{port}|{}|{id}", prefix.join("/")))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn scope_guard_never_permits_out_of_scope_hosts(
            host in "[A-Za-z0-9.:\\[\\]-]{1,40}",
            port in 1u16..9000,
            path in "[A-Za-z0-9_./%-]{0,60}",
        ) {
            let scope = Scope::new(vec!["http://127.0.0.1:3000".to_string()]);
            let target = format!("http://{host}:{port}/{path}");
            if let Ok(parsed) = Url::parse(&target) {
                let normalized_host = parsed.host_str().unwrap_or_default();
                if normalized_host != "127.0.0.1" {
                    prop_assert!(guard_in(&target, &scope).is_err());
                }
            }
        }

        #[test]
        fn scope_guard_blocks_loopback_aliases_and_traversal(alias in "[A-Za-z0-9.:\\[\\]-]{1,30}", path in prop::collection::vec(any::<prop::sample::Index>(), 0..8)) {
            let scope = Scope::new(vec!["http://127.0.0.1:3000".to_string()]);
            let suffix = path.iter().map(|index| ["..", "%2e%2e", "api", "users"][index.index(4)]).collect::<Vec<_>>().join("/");
            let target = format!("http://{alias}:3000/{suffix}");
            if let Ok(parsed) = Url::parse(&target) {
                if parsed.host_str() != Some("127.0.0.1") {
                    prop_assert!(guard_in(&target, &scope).is_err());
                }
            }
        }
    }

    fn at(value: &str) -> OffsetDateTime {
        OffsetDateTime::parse(value, &Rfc3339).expect("timestamp")
    }

    fn policy_with(
        expires_at: Option<&str>,
        window: Option<(&str, &str)>,
        classes: &[&str],
    ) -> Scope {
        let classes: Vec<String> = classes.iter().map(|class| class.to_string()).collect();
        Scope::new(vec!["http://127.0.0.1:3000".to_string()])
            .with_authorization(Authorization::parse(expires_at, window, &classes).expect("policy"))
    }

    #[test]
    fn expiry_blocks_past_and_allows_future_instants() {
        let expired = policy_with(Some("2026-01-01T00:00:00Z"), None, &[]);
        assert_eq!(
            expired.time_violation(at("2026-01-01T00:00:00Z")),
            Some(PolicyViolation::Expired)
        );
        assert_eq!(expired.time_violation(at("2025-12-31T23:59:59Z")), None);

        let future = policy_with(Some("2030-01-01T00:00:00Z"), None, &[]);
        assert_eq!(
            future.policy_violation(VulnClass::Idor, at("2026-06-01T12:00:00Z")),
            None
        );
    }

    #[test]
    fn malformed_authorization_fails_closed() {
        assert!(Authorization::parse(Some("2026-12-31 23:59:59"), None, &[]).is_err());
        assert!(Authorization::parse(None, Some(("9:00", "17:00")), &[]).is_err());
        assert!(Authorization::parse(None, Some(("09:00", "24:00")), &[]).is_err());
        assert!(Authorization::parse(None, Some(("09:00", "09:00")), &[]).is_err());
        assert!(Authorization::parse(None, None, &["nonsense".to_string()]).is_err());
    }

    #[test]
    fn testing_windows_allow_only_their_hours() {
        let scope = policy_with(None, Some(("09:00", "17:00")), &[]);
        assert_eq!(scope.time_violation(at("2026-06-01T09:00:00Z")), None);
        assert_eq!(scope.time_violation(at("2026-06-01T16:59:00Z")), None);
        assert_eq!(
            scope.time_violation(at("2026-06-01T08:59:00Z")),
            Some(PolicyViolation::OutsideTestingWindow)
        );
        assert_eq!(
            scope.time_violation(at("2026-06-01T17:00:00Z")),
            Some(PolicyViolation::OutsideTestingWindow)
        );

        let scope = policy_with(None, Some(("22:00", "06:00")), &[]);
        assert_eq!(scope.time_violation(at("2026-06-01T23:30:00Z")), None);
        assert_eq!(scope.time_violation(at("2026-06-01T02:00:00Z")), None);
        assert_eq!(
            scope.time_violation(at("2026-06-01T06:00:00Z")),
            Some(PolicyViolation::OutsideTestingWindow)
        );
        assert_eq!(
            scope.time_violation(at("2026-06-01T12:00:00Z")),
            Some(PolicyViolation::OutsideTestingWindow)
        );
    }

    #[test]
    fn allowed_classes_restrict_per_hypothesis_classes() {
        let scope = policy_with(None, None, &["idor", "code_exec"]);
        let now = at("2026-06-01T12:00:00Z");
        assert_eq!(scope.policy_violation(VulnClass::Idor, now), None);
        assert_eq!(scope.policy_violation(VulnClass::Rce, now), None);
        assert_eq!(
            scope.policy_violation(VulnClass::AuthBypass, now),
            Some(PolicyViolation::DisallowedClass)
        );
        let open = policy_with(None, None, &[]);
        assert_eq!(open.policy_violation(VulnClass::AuthBypass, now), None);
    }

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
    fn scope_allow_destructive_defaults_false_and_opts_in() {
        let scope = Scope::new(vec!["http://127.0.0.1:3000".to_string()]);
        assert!(!scope.allows_destructive());
        assert!(scope.check_method("DELETE").is_err());
        assert!(scope.check_method("GET").is_ok());
        let granted = scope.with_destructive(true);
        assert!(granted.allows_destructive());
        assert!(granted.check_method("DELETE").is_ok());
        assert!(Policy::for_scope(&granted).allow_destructive_methods);
    }

    #[test]
    fn url_prefixes_match_scheme_host_port_and_path_boundary() {
        let scope = Scope::new(vec!["https://example.com".to_string()]);
        assert!(scope.allows("https://example.com/login"));
        assert!(scope.allows("https://EXAMPLE.com:443/login"));
        assert!(!scope.allows("https://example.com.attacker.com/login"));
        assert!(!scope.allows("https://example.com@attacker.com"));
        assert!(!scope.allows("http://example.com/login"));

        let scoped = Scope::new(vec!["http://127.0.0.1:300".to_string()]);
        assert!(scoped.allows("http://127.0.0.1:300/api"));
        assert!(!scoped.allows("http://127.0.0.1:3000/api"));

        let path_scoped = Scope::new(vec!["https://example.com/api".to_string()]);
        assert!(path_scoped.allows("https://example.com/api/users"));
        assert!(!path_scoped.allows("https://example.com/apix"));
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
        assert!(guard_in("https://api.example.com", &scope).is_ok());
        assert!(guard_in("https://unlisted.test", &scope).is_err());
        assert!(guard_in("http://127.0.0.1:3000", &scope).is_ok());
        let loopback = Scope::new(vec!["http://127.0.0.1:3000".to_string()]);
        assert!(guard_in("http://localhost:3000", &loopback).is_err());
        assert!(guard_in("http://[::1]:3000", &loopback).is_err());
        assert!(guard_in("http://127.0.0.1:3000/../admin", &loopback).is_ok());
        assert!(guard_in("http://127.0.0.1:4000", &loopback).is_ok());
    }

    #[tokio::test]
    async fn per_host_rate_limit_paces_each_host_independently() {
        let limiter = HostRateLimiter::new(Some(50.0));
        let started = std::time::Instant::now();
        limiter.acquire("https://api.example.com/a").await;
        limiter.acquire("https://api.example.com/b").await;
        let first_host = started.elapsed();
        assert!(
            first_host >= Duration::from_millis(15),
            "second request to the same host must wait, took {first_host:?}"
        );

        let other_start = std::time::Instant::now();
        limiter.acquire("https://staging.example.com/a").await;
        assert!(
            other_start.elapsed() < Duration::from_millis(15),
            "other hosts must not share the interval"
        );
    }

    #[test]
    fn intrusive_modes_are_lab_only() {
        assert!(guard("https://example.com", ToolMode::Active).is_err());
        assert!(guard("https://example.com", ToolMode::Exploit).is_err());
        assert!(guard("http://127.0.0.1:3000", ToolMode::Active).is_ok());
        assert!(guard("https://example.com", ToolMode::Passive).is_ok());
    }

    #[test]
    fn exponential_backoff_is_bounded() {
        assert_eq!(backoff_for(1), Duration::from_secs(1));
        assert_eq!(backoff_for(2), Duration::from_secs(2));
        assert_eq!(backoff_for(3), Duration::from_secs(4));
        assert_eq!(backoff_for(9), MAX_BACKOFF);
    }

    #[tokio::test]
    async fn throttling_honors_retry_after_and_success_resets_it() {
        let limiter = HostRateLimiter::new(None);
        let host = "https://throttled.example";
        let started = std::time::Instant::now();
        limiter.record_throttle(host, Some(Duration::from_millis(80)));
        limiter.acquire(host).await;
        assert!(started.elapsed() >= Duration::from_millis(70));

        limiter.record_success(host);
        let reset = std::time::Instant::now();
        limiter.acquire(host).await;
        assert!(reset.elapsed() < Duration::from_millis(50));

        let other = std::time::Instant::now();
        limiter.acquire("https://clear.example").await;
        assert!(other.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test]
    async fn throttling_without_retry_after_waits_the_exponential_step() {
        let limiter = HostRateLimiter::new(None);
        let host = "https://slow.example";
        limiter.record_throttle(host, None);
        let started = std::time::Instant::now();
        limiter.acquire(host).await;
        assert!(started.elapsed() >= Duration::from_millis(950));
    }
}
