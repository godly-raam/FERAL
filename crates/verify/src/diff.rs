//! Recursive JSON inspection and structural response diffing.
//!
//! Verifiers compare what each named role receives rather than string-splitting
//! a specific application's field names. Only paths and scalar presence are
//! reported, never whole bodies, so evidence stays small and redaction-safe.

use std::collections::BTreeSet;

use serde_json::Value;

/// Structural difference between two JSON documents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsonDiff {
    pub equal: bool,
    /// Paths present only in the second document.
    pub added: Vec<String>,
    /// Paths present only in the first document.
    pub removed: Vec<String>,
    /// Paths present in both with different scalar values.
    pub changed: Vec<String>,
}

impl JsonDiff {
    pub fn summary(&self, max: usize) -> String {
        if self.equal {
            return "identical structure and values".to_string();
        }
        let mut parts = Vec::new();
        if !self.added.is_empty() {
            parts.push(format!("only-in-second: {}", join(&self.added, max)));
        }
        if !self.removed.is_empty() {
            parts.push(format!("only-in-first: {}", join(&self.removed, max)));
        }
        if !self.changed.is_empty() {
            parts.push(format!("changed: {}", join(&self.changed, max)));
        }
        parts.join("; ")
    }
}

fn join(paths: &[String], max: usize) -> String {
    let shown: Vec<&str> = paths.iter().take(max).map(String::as_str).collect();
    if paths.len() > max {
        format!("{}, +{} more", shown.join(", "), paths.len() - max)
    } else {
        shown.join(", ")
    }
}

pub fn diff_json(left: &Value, right: &Value) -> JsonDiff {
    let mut diff = JsonDiff {
        equal: left == right,
        ..JsonDiff::default()
    };
    walk(("$".to_string(), left), ("$".to_string(), right), &mut diff);
    diff.equal = diff.added.is_empty() && diff.removed.is_empty() && diff.changed.is_empty();
    diff
}

fn walk(left: (String, &Value), right: (String, &Value), diff: &mut JsonDiff) {
    match (left.1, right.1) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in a {
                match b.get(key) {
                    Some(other) => walk(
                        (format!("{}.{key}", left.0), value),
                        (format!("{}.{key}", right.0), other),
                        diff,
                    ),
                    None => diff.removed.push(format!("{}.{key}", left.0)),
                }
            }
            for key in b.keys() {
                if !a.contains_key(key) {
                    diff.added.push(format!("{}.{key}", right.0));
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for (index, value) in a.iter().enumerate() {
                match b.get(index) {
                    Some(other) => walk(
                        (format!("{}[{index}]", left.0), value),
                        (format!("{}[{index}]", right.0), other),
                        diff,
                    ),
                    None => diff.removed.push(format!("{}[{index}]", left.0)),
                }
            }
            for index in b.iter().skip(a.len()).enumerate() {
                diff.added
                    .push(format!("{}[{}]", right.0, a.len() + index.0));
            }
        }
        (a, b) if a != b => {
            // Scalars, objects and arrays are all reported by path in evidence.
            diff.changed.push(left.0);
        }
        _ => {}
    }
}

/// Whether any scalar in `body` equals (or, for strings, contains) `needle`.
pub fn body_contains(body: &Value, needle: &str) -> bool {
    if needle.trim().is_empty() {
        return false;
    }
    walk_values(body, &mut |value| match value {
        Value::String(text) => text.contains(needle),
        Value::Number(number) => number.to_string() == needle,
        Value::Bool(flag) => flag.to_string() == needle,
        _ => false,
    })
}

/// Scalar paths whose value matches one of `needles`. An exact scalar match is
/// preferred; strings also match by containment (a nested email field).
pub fn identity_hits(body: &Value, needles: &[String]) -> Vec<String> {
    let mut hits = BTreeSet::new();
    for needle in needles {
        if needle.trim().is_empty() {
            continue;
        }
        walk_scalars(body, &mut |path, value| {
            let matched = match value {
                Value::String(text) => {
                    text == needle || (needle.contains('@') && text.contains(needle.as_str()))
                }
                Value::Number(number) => number.to_string() == *needle,
                Value::Bool(flag) => flag.to_string() == *needle,
                _ => false,
            };
            if matched {
                hits.insert(path.to_string());
            }
        });
    }
    hits.into_iter().collect()
}

/// Paths of object keys whose name suggests ownership (`UserId`, `owner`,
/// `account_id`).
pub fn ownership_paths(body: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    walk_objects(body, &mut |path, key, value| {
        let key_lower = key.to_ascii_lowercase();
        let ownership_key = key_lower.contains("userid")
            || key_lower.contains("user_id")
            || key_lower.contains("owner")
            || key_lower == "uid"
            || key_lower == "account_id";
        if ownership_key && (value.is_number() || value.is_string()) {
            paths.push(format!("{path}.{key}"));
        }
    });
    paths.sort();
    paths.dedup();
    paths
}

/// Key paths only, never values: safe to put in evidence.
pub fn structure_summary(body: &Value, max: usize) -> String {
    let mut paths = Vec::new();
    walk_scalars(body, &mut |path, _| paths.push(path.to_string()));
    paths.truncate(max);
    if paths.is_empty() {
        "empty or non-JSON body".to_string()
    } else {
        paths.join(", ")
    }
}

fn walk_values(body: &Value, f: &mut impl FnMut(&Value) -> bool) -> bool {
    if f(body) {
        return true;
    }
    match body {
        Value::Object(map) => map.values().any(|value| walk_values(value, f)),
        Value::Array(items) => items.iter().any(|value| walk_values(value, f)),
        _ => false,
    }
}

fn walk_scalars(body: &Value, f: &mut impl FnMut(&str, &Value)) {
    fn recurse(path: &str, value: &Value, f: &mut impl FnMut(&str, &Value)) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    recurse(&format!("{path}.{key}"), value, f);
                }
            }
            Value::Array(items) => {
                for (index, value) in items.iter().enumerate() {
                    recurse(&format!("{path}[{index}]"), value, f);
                }
            }
            scalar => f(path, scalar),
        }
    }
    recurse("$", body, f);
}

fn walk_objects(body: &Value, f: &mut impl FnMut(&str, &str, &Value)) {
    fn recurse(path: &str, value: &Value, f: &mut impl FnMut(&str, &str, &Value)) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    f(path, key, value);
                    recurse(&format!("{path}.{key}"), value, f);
                }
            }
            Value::Array(items) => {
                for (index, value) in items.iter().enumerate() {
                    recurse(&format!("{path}[{index}]"), value, f);
                }
            }
            _ => {}
        }
    }
    recurse("$", body, f);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn structural_diff_reports_paths_not_values() {
        let left = json!({ "data": { "UserId": 1, "email": "a@x.test" } });
        let right = json!({ "data": { "UserId": 2, "email": "b@x.test", "role": "admin" } });

        let diff = diff_json(&left, &right);
        assert!(!diff.equal);
        assert!(diff.changed.contains(&"$.data.UserId".to_string()));
        assert!(diff.added.contains(&"$.data.role".to_string()));
        assert!(!diff.summary(5).contains("a@x.test"));
    }

    #[test]
    fn identity_attribution_matches_numbers_and_nested_emails() {
        let body = json!({ "data": [{ "UserId": 7, "email": "b@example.test" }] });
        let hits = identity_hits(&body, &["7".to_string(), "b@example.test".to_string()]);
        assert_eq!(hits.len(), 2);
        assert!(!body_contains(&body, "9"));
    }

    #[test]
    fn ownership_keys_are_found_recursively() {
        let body = json!({ "basket": { "owner_id": 3 }, "meta": [{ "uid": "x" }] });
        let paths = ownership_paths(&body);
        assert!(paths.iter().any(|path| path.contains("owner_id")));
        assert!(paths.iter().any(|path| path.contains("uid")));
    }
}
