use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ledger::redact_secrets;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Running,
    Verified,
    Failed,
    Pruned,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskStatus::Pending => "pending",
            TaskStatus::Running => "running",
            TaskStatus::Verified => "verified",
            TaskStatus::Failed => "failed",
            TaskStatus::Pruned => "pruned",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(TaskStatus::Pending),
            "running" => Some(TaskStatus::Running),
            "verified" => Some(TaskStatus::Verified),
            "failed" => Some(TaskStatus::Failed),
            "pruned" => Some(TaskStatus::Pruned),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskNode {
    pub id: String,
    pub label: String,
    pub parents: Vec<String>,
    pub target: String,
    pub method: String,
    pub route: String,
    pub vuln_class: String,
    pub status: TaskStatus,
    pub detail: String,
}

impl TaskNode {
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        target: impl Into<String>,
        method: impl Into<String>,
        route: impl Into<String>,
        vuln_class: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            parents: Vec::new(),
            target: target.into(),
            method: method.into(),
            route: route.into(),
            vuln_class: vuln_class.into(),
            status: TaskStatus::Pending,
            detail: String::new(),
        }
    }

    pub fn with_parents(mut self, parents: Vec<String>) -> Self {
        self.parents = parents;
        self
    }

    pub fn with_status(mut self, status: TaskStatus) -> Self {
        self.status = status;
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGraph {
    nodes: BTreeMap<String, TaskNode>,
}

impl TaskGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_nodes(nodes: impl IntoIterator<Item = TaskNode>) -> Self {
        let mut graph = Self::new();
        for node in nodes {
            graph.nodes.insert(node.id.clone(), node);
        }
        graph
    }

    pub fn nodes(&self) -> impl Iterator<Item = &TaskNode> {
        self.nodes.values()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn node(&self, id: &str) -> Option<&TaskNode> {
        self.nodes.get(id)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.nodes.contains_key(id)
    }

    pub fn ensure_node(&mut self, node: TaskNode) -> bool {
        if self.nodes.contains_key(&node.id) {
            return false;
        }
        self.nodes.insert(node.id.clone(), node);
        true
    }

    pub fn upsert(&mut self, node: TaskNode) {
        self.nodes.insert(node.id.clone(), node);
    }

    pub fn mark(&mut self, id: &str, status: TaskStatus, detail: &str) -> bool {
        let Some(node) = self.nodes.get_mut(id) else {
            return false;
        };
        if node.status == status && node.detail == detail {
            return false;
        }
        node.status = status;
        node.detail = detail.to_string();
        true
    }

    pub fn mark_running(&mut self, id: &str, detail: &str) -> bool {
        self.mark(id, TaskStatus::Running, detail)
    }

    pub fn mark_verified(&mut self, id: &str, detail: &str) -> bool {
        self.mark(id, TaskStatus::Verified, detail)
    }

    pub fn mark_failed(&mut self, id: &str, detail: &str) -> bool {
        self.mark(id, TaskStatus::Failed, detail)
    }

    pub fn mark_pruned(&mut self, id: &str, detail: &str) -> bool {
        self.mark(id, TaskStatus::Pruned, detail)
    }

    pub fn edges(&self) -> Vec<(String, String)> {
        let mut edges = Vec::new();
        for node in self.nodes.values() {
            for parent in &node.parents {
                if self.nodes.contains_key(parent) {
                    edges.push((parent.clone(), node.id.clone()));
                }
            }
        }
        edges
    }

    pub fn children(&self, id: &str) -> Vec<String> {
        self.nodes
            .values()
            .filter(|node| node.parents.iter().any(|parent| parent == id))
            .map(|node| node.id.clone())
            .collect()
    }

    pub fn descendants(&self, id: &str) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        let mut stack = vec![id.to_string()];
        while let Some(current) = stack.pop() {
            let mut children = self.children(&current);
            children.sort();
            for child in children {
                if found.insert(child.clone()) {
                    stack.push(child);
                }
            }
        }
        found
    }

    fn has_failed_ancestor(&self, id: &str) -> bool {
        let mut visited = BTreeSet::new();
        let mut stack = vec![id.to_string()];
        while let Some(current) = stack.pop() {
            let Some(node) = self.nodes.get(&current) else {
                continue;
            };
            for parent in &node.parents {
                if !visited.insert(parent.clone()) {
                    continue;
                }
                if self
                    .nodes
                    .get(parent)
                    .map(|ancestor| ancestor.status == TaskStatus::Failed)
                    .unwrap_or(false)
                {
                    return true;
                }
                stack.push(parent.clone());
            }
        }
        false
    }

    pub fn failed_replan_roots(&self) -> Vec<String> {
        self.nodes
            .values()
            .filter(|node| node.status == TaskStatus::Failed && !self.has_failed_ancestor(&node.id))
            .map(|node| node.id.clone())
            .collect()
    }

    pub fn replan_failed(&mut self) -> Vec<String> {
        let roots = self.failed_replan_roots();
        let mut changed = Vec::new();
        for root in roots {
            let mut branch = self.descendants(&root);
            branch.insert(root);
            for id in branch {
                let Some(node) = self.nodes.get_mut(&id) else {
                    continue;
                };
                if node.status != TaskStatus::Failed {
                    continue;
                }
                node.status = TaskStatus::Pending;
                node.detail = "replan queued after failed branch".to_string();
                changed.push(id);
            }
        }
        changed
    }

    pub fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for status in [
            TaskStatus::Pending,
            TaskStatus::Running,
            TaskStatus::Verified,
            TaskStatus::Failed,
            TaskStatus::Pruned,
        ] {
            counts.insert(status.as_str(), 0);
        }
        for node in self.nodes.values() {
            if let Some(count) = counts.get_mut(node.status.as_str()) {
                *count += 1;
            }
        }
        counts
    }
}

pub fn task_id(key: &str) -> String {
    let digest = crate::attestation::sha256_hex(key.as_bytes());
    format!("task-{}", &digest[..16])
}

pub fn setup_task_id(key: &str) -> String {
    task_id(&format!("{key}:setup"))
}

#[derive(Debug, Clone, Copy)]
pub struct ResponseSummaryInput<'a> {
    pub status: u16,
    pub headers: &'a BTreeMap<String, String>,
    pub body: &'a str,
    pub probe_marker: Option<&'a str>,
}

impl<'a> ResponseSummaryInput<'a> {
    pub fn new(status: u16, headers: &'a BTreeMap<String, String>, body: &'a str) -> Self {
        Self {
            status,
            headers,
            body,
            probe_marker: None,
        }
    }

    pub fn with_marker(mut self, marker: &'a str) -> Self {
        self.probe_marker = Some(marker);
        self
    }
}

pub fn summarize_response(response: &ResponseSummaryInput<'_>) -> String {
    let mut parts = vec![format!("status={}", response.status)];
    let content_type = header_value(response.headers, "content-type")
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or(value)
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            let lower = response.body.trim_start().to_ascii_lowercase();
            if lower.starts_with('{') || lower.starts_with('[') {
                "application/json".to_string()
            } else if lower.contains("<html") || lower.contains("<!doctype html") {
                "text/html".to_string()
            } else {
                "unknown".to_string()
            }
        });
    parts.push(format!("content_type={content_type}"));
    parts.push(format!("bytes={}", response.body.len()));
    parts.push(format!("header_flags={}", header_flags(response.headers)));

    let trimmed = response.body.trim();
    let parsed_json = serde_json::from_str::<Value>(trimmed).ok();
    if let Some(value) = parsed_json.as_ref().filter(|_| {
        content_type.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[')
    }) {
        parts.extend(json_summary(value));
    } else if content_type.contains("html")
        || trimmed.to_ascii_lowercase().contains("<html")
        || trimmed.to_ascii_lowercase().contains("<!doctype html")
    {
        parts.extend(html_summary(trimmed));
    } else if !trimmed.is_empty() {
        parts.push(text_summary(trimmed));
    }

    if let Some(marker) = response.probe_marker {
        if let Some(marker_digest) = marker_summary(response.body, marker) {
            parts.push(marker_digest);
        }
    }

    truncate_chars(&parts.join("; "), 700)
}

fn header_value<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_flags(headers: &BTreeMap<String, String>) -> String {
    let names = [
        "www-authenticate",
        "set-cookie",
        "location",
        "cache-control",
        "content-security-policy",
        "x-powered-by",
        "server",
        "access-control-allow-origin",
        "etag",
    ];
    let mut flags = Vec::new();
    for name in names {
        let Some(value) = header_value(headers, name) else {
            continue;
        };
        if name == "cache-control" {
            let directive = value
                .split(',')
                .next()
                .unwrap_or(value)
                .trim()
                .to_ascii_lowercase();
            if !directive.is_empty() {
                flags.push(format!("cache-control:{directive}"));
            }
        } else {
            flags.push(name.to_string());
        }
    }
    if flags.is_empty() {
        "none".to_string()
    } else {
        flags.join(",")
    }
}

fn json_summary(value: &Value) -> Vec<String> {
    let mut parts = Vec::new();
    match value {
        Value::Object(map) => {
            parts.push("json_kind=object".to_string());
            parts.push(format!(
                "json_keys={}",
                join_keys(map.keys().map(String::as_str), 16)
            ));
        }
        Value::Array(items) => {
            parts.push("json_kind=array".to_string());
            let keys = items
                .iter()
                .find_map(|item| item.as_object().map(|map| map.keys().cloned().collect()))
                .unwrap_or_else(|| {
                    if items.iter().any(|item| item.is_object()) {
                        let mut found = BTreeSet::new();
                        for item in items {
                            if let Some(map) = item.as_object() {
                                found.extend(map.keys().cloned());
                            }
                        }
                        found.into_iter().collect()
                    } else {
                        Vec::new()
                    }
                });
            if !keys.is_empty() {
                parts.push(format!("json_keys={}", join_keys(keys.into_iter(), 16)));
            }
        }
        other => {
            parts.push(format!("json_scalar={}", other_type(other)));
        }
    }

    let mut owner = BTreeSet::new();
    let mut pii = BTreeSet::new();
    collect_sensitive_keys(value, &mut owner, &mut pii);
    if owner.is_empty() && pii.is_empty() {
        parts.push("owner_pii_keys=none".to_string());
    } else {
        if !owner.is_empty() {
            parts.push(format!("owner_keys={}", join_keys(owner.into_iter(), 12)));
        }
        if !pii.is_empty() {
            parts.push(format!("pii_keys={}", join_keys(pii.into_iter(), 12)));
        }
    }
    parts
}

fn other_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn join_keys<S: AsRef<str>>(keys: impl Iterator<Item = S>, limit: usize) -> String {
    let mut sorted: Vec<String> = keys.map(|key| key.as_ref().to_ascii_lowercase()).collect();
    sorted.sort();
    sorted.dedup();
    if sorted.is_empty() {
        return "none".to_string();
    }
    let shown: Vec<String> = sorted.into_iter().take(limit).collect();
    shown.join(",")
}

fn normalized_key(key: &str) -> String {
    key.chars()
        .filter(|ch| *ch != '_' && *ch != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

fn classify_key(key: &str) -> Option<&'static str> {
    let lower = key.to_ascii_lowercase();
    let normalized = normalized_key(key);
    if matches!(
        normalized.as_str(),
        "owner"
            | "ownerid"
            | "user"
            | "userid"
            | "uid"
            | "account"
            | "accountid"
            | "customer"
            | "customerid"
            | "privateid"
    ) || (lower.ends_with("_id")
        && !matches!(
            lower.as_str(),
            "product_id" | "item_id" | "category_id" | "catalog_id" | "sku_id"
        ))
    {
        return Some("owner");
    }
    if matches!(
        normalized.as_str(),
        "email"
            | "emailaddress"
            | "mail"
            | "phone"
            | "phonenumber"
            | "address"
            | "streetaddress"
            | "ssn"
            | "fullname"
            | "creditcard"
            | "password"
            | "passwd"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "secret"
            | "cookie"
            | "authorization"
            | "dob"
            | "birthdate"
            | "nationalid"
    ) {
        return Some("pii");
    }
    None
}

fn collect_sensitive_keys(value: &Value, owner: &mut BTreeSet<String>, pii: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                match classify_key(key) {
                    Some("owner") => {
                        owner.insert(key.clone());
                    }
                    Some("pii") => {
                        pii.insert(key.clone());
                    }
                    _ => {}
                }
                collect_sensitive_keys(child, owner, pii);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_sensitive_keys(item, owner, pii);
            }
        }
        _ => {}
    }
}

fn html_summary(body: &str) -> Vec<String> {
    let lower = body.to_ascii_lowercase();
    let title = lower
        .find("<title>")
        .and_then(|start| {
            let value_start = start + "<title>".len();
            lower[value_start..]
                .find("</title>")
                .map(|end| (value_start, value_start + end))
        })
        .and_then(|(start, end)| body.get(start..end))
        .map(|title| title.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|title| !title.is_empty())
        .map(|title| truncate_chars(&redact_secrets(&title), 60))
        .unwrap_or_else(|| "none".to_string());
    vec![
        format!(
            "html_tags=scripts:{},forms:{},inputs:{},links:{}",
            lower.matches("<script").count(),
            lower.matches("<form").count(),
            lower.matches("<input").count(),
            lower.matches("<a ").count()
        ),
        format!("html_title=\"{}\"", title.replace('"', "\\\"")),
    ]
}

fn text_summary(body: &str) -> String {
    let compact = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let prefix = truncate_chars(&redact_secrets(&compact), 80);
    format!("text_prefix=\"{}\"", prefix.replace('"', "\\\""))
}

fn marker_summary(body: &str, marker: &str) -> Option<String> {
    let marker = marker.trim();
    if marker.is_empty() {
        return None;
    }
    if body.contains(marker) {
        return Some("marker=reflected".to_string());
    }
    let escaped = marker
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;");
    if escaped != marker && body.contains(&escaped) {
        let (removed, added) = char_diff(marker, &escaped);
        return Some(format!(
            "marker=reflected_mutated; marker_diff=escaping; removed=\"{}\"; added=\"{}\"",
            escape_diff(&removed),
            escape_diff(&added)
        ));
    }
    let token = marker_token(marker);
    let Some(token) = token else {
        return Some("marker=stripped".to_string());
    };
    let Some(index) = body.find(&token).or_else(|| {
        let alnum = marker_alnum(marker);
        (alnum.chars().count() >= 4)
            .then(|| body.find(&alnum))
            .flatten()
    }) else {
        return Some("marker=stripped".to_string());
    };
    let marker_chars = marker.chars().count().min(120);
    let start = char_boundary_before(body, index.saturating_sub(marker_chars));
    let end = char_boundary_after(
        body,
        (index + token.len() + marker_chars * 2).min(body.len()),
    );
    let window: String = body[start..end].chars().take(220).collect();
    let (removed, added) = char_diff(marker, &window);
    if removed.is_empty() && added.is_empty() {
        return Some("marker=reflected_mutated".to_string());
    }
    let mut digest = format!(
        "marker=reflected_mutated; marker_diff=stripped; removed=\"{}\"",
        escape_diff(&removed)
    );
    if !added.is_empty() {
        digest.push_str(&format!("; added=\"{}\"", escape_diff(&added)));
    }
    Some(digest)
}

fn marker_token(marker: &str) -> Option<String> {
    let mut runs = Vec::new();
    let mut start = None;
    for (index, ch) in marker.char_indices() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            if start.is_none() {
                start = Some(index);
            }
        } else if let Some(begin) = start.take() {
            runs.push(&marker[begin..index]);
        }
    }
    if let Some(begin) = start {
        runs.push(&marker[begin..]);
    }
    runs.into_iter()
        .filter(|run| run.chars().count() >= 4)
        .max_by_key(|run| run.chars().count())
        .map(str::to_string)
        .or_else(|| {
            let alnum = marker_alnum(marker);
            (alnum.chars().count() >= 4).then_some(alnum)
        })
}

fn marker_alnum(marker: &str) -> String {
    marker
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect()
}

fn char_boundary_before(text: &str, mut index: usize) -> usize {
    if index > text.len() {
        index = text.len();
    }
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn char_boundary_after(text: &str, mut index: usize) -> usize {
    if index > text.len() {
        index = text.len();
    }
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn char_diff(left: &str, right: &str) -> (String, String) {
    let left: Vec<char> = left.chars().take(160).collect();
    let right: Vec<char> = right.chars().take(320).collect();
    let n = left.len();
    let m = right.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if left[i] == right[j] {
                1 + dp[i + 1][j + 1]
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut keep_left = vec![false; n];
    let mut keep_right = vec![false; m];
    let mut i = 0usize;
    let mut j = 0usize;
    while i < n && j < m {
        if left[i] == right[j] {
            keep_left[i] = true;
            keep_right[j] = true;
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    let removed: String = left
        .iter()
        .enumerate()
        .filter(|(index, _)| !keep_left[*index])
        .map(|(_, ch)| *ch)
        .collect();
    let added: String = right
        .iter()
        .enumerate()
        .filter(|(index, _)| !keep_right[*index])
        .map(|(_, ch)| *ch)
        .collect();
    (removed, added)
}

fn escape_diff(value: &str) -> String {
    value
        .chars()
        .take(36)
        .map(|ch| match ch {
            '"' => "\\\"".to_string(),
            '\\' => "\\\\".to_string(),
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            other if other.is_control() => "?".to_string(),
            other => other.to_string(),
        })
        .collect()
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_branch_replans_without_resetting_verified_nodes() {
        let mut graph = TaskGraph::new();
        graph.ensure_node(
            TaskNode::new("verified", "verified", "http://h", "GET", "/ok", "idor")
                .with_status(TaskStatus::Verified),
        );
        graph.ensure_node(
            TaskNode::new("failed", "failed", "http://h", "GET", "/bad", "idor")
                .with_status(TaskStatus::Failed),
        );
        graph.ensure_node(
            TaskNode::new("child", "child", "http://h", "GET", "/bad/2", "idor")
                .with_parents(vec!["failed".to_string()])
                .with_status(TaskStatus::Failed),
        );
        assert_eq!(graph.failed_replan_roots(), vec!["failed".to_string()]);
        let changed = graph.replan_failed();
        assert!(changed.contains(&"failed".to_string()));
        assert!(changed.contains(&"child".to_string()));
        assert_eq!(graph.node("verified").unwrap().status, TaskStatus::Verified);
        assert_eq!(graph.node("failed").unwrap().status, TaskStatus::Pending);
        assert_eq!(graph.node("child").unwrap().status, TaskStatus::Pending);
    }

    #[test]
    fn task_graph_descendants_terminates_on_cycles() {
        let mut graph = TaskGraph::new();
        graph.ensure_node(
            TaskNode::new("a", "a", "http://h", "GET", "/a", "idor")
                .with_parents(vec!["b".to_string()]),
        );
        graph.ensure_node(
            TaskNode::new("b", "b", "http://h", "GET", "/b", "idor")
                .with_parents(vec!["a".to_string()]),
        );
        assert!(graph.descendants("a").contains("b"));
        assert_eq!(graph.failed_replan_roots().len(), 0);
    }
}
