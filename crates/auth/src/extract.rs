use regex::Regex;
use serde_json::Value;

use crate::http::Probe;

const MAX_PATTERN: usize = 256;
const MAX_INPUT: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extractor {
    Json(String),
    Regex(String),
    Header(String),
    Location,
}

impl Extractor {
    pub fn parse(spec: &str) -> Option<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            return None;
        }
        if spec.eq_ignore_ascii_case("location") {
            return Some(Self::Location);
        }
        let (kind, rest) = spec.split_once(':')?;
        let rest = rest.trim();
        if rest.is_empty() {
            return None;
        }
        match kind.trim().to_ascii_lowercase().as_str() {
            "json" | "jsonpath" => Some(Self::Json(rest.to_string())),
            "regex" => (rest.len() <= MAX_PATTERN).then(|| Self::Regex(rest.to_string())),
            "header" => Some(Self::Header(rest.to_string())),
            _ => None,
        }
    }

    pub fn extract(&self, probe: &Probe) -> Option<String> {
        match self {
            Self::Json(path) => json_at(&probe.body, path)
                .map(|value| scalar(&value))
                .filter(|value| !value.is_empty()),
            Self::Regex(pattern) => {
                let compiled = Regex::new(pattern).ok()?;
                let text: String = probe.text.chars().take(MAX_INPUT).collect();
                let captures = compiled.captures(&text)?;
                let matched = captures.get(1).or_else(|| captures.get(0))?;
                let value = matched.as_str().to_string();
                (!value.is_empty()).then_some(value)
            }
            Self::Header(name) => probe
                .headers
                .get(&name.to_ascii_lowercase())
                .cloned()
                .filter(|value| !value.is_empty()),
            Self::Location => probe.location.clone().filter(|value| !value.is_empty()),
        }
    }
}

fn json_at(body: &Value, path: &str) -> Option<Value> {
    let path = path.trim();
    if path.starts_with('/') {
        return body.pointer(path).cloned();
    }
    let path = path
        .strip_prefix("$.")
        .or_else(|| path.strip_prefix('$'))
        .unwrap_or(path);
    let mut current = body;
    for segment in path.split('.').filter(|segment| !segment.is_empty()) {
        current = match current {
            Value::Object(map) => map.get(segment)?,
            Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current.clone())
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn probe() -> Probe {
        let mut headers = BTreeMap::new();
        headers.insert("location".to_string(), "/notes/9".to_string());
        Probe {
            status: 201,
            location: Some("/notes/9".to_string()),
            headers,
            body: serde_json::json!({ "data": { "id": 42, "items": [{ "id": "n1" }] } }),
            text: r#"{"data":{"id":42}}"#.to_string(),
            bytes: 17,
        }
    }

    #[test]
    fn parses_the_supported_extractor_specs() {
        assert_eq!(
            Extractor::parse("json:data.id"),
            Some(Extractor::Json("data.id".to_string()))
        );
        assert_eq!(
            Extractor::parse("header:location"),
            Some(Extractor::Header("location".to_string()))
        );
        assert_eq!(Extractor::parse("location"), Some(Extractor::Location));
        assert!(matches!(
            Extractor::parse(r#"regex:"id"\s*:\s*(\d+)"#),
            Some(Extractor::Regex(_))
        ));
        assert!(Extractor::parse("regex:").is_none());
        assert!(Extractor::parse("nonsense").is_none());
    }

    #[test]
    fn extracts_json_dot_paths_pointers_headers_and_locations() {
        let probe = probe();
        assert_eq!(
            Extractor::parse("json:data.id")
                .unwrap()
                .extract(&probe)
                .as_deref(),
            Some("42")
        );
        assert_eq!(
            Extractor::parse("json:/data/items/0/id")
                .unwrap()
                .extract(&probe)
                .as_deref(),
            Some("n1")
        );
        assert_eq!(
            Extractor::parse("header:Location")
                .unwrap()
                .extract(&probe)
                .as_deref(),
            Some("/notes/9")
        );
        assert_eq!(
            Extractor::parse("location")
                .unwrap()
                .extract(&probe)
                .as_deref(),
            Some("/notes/9")
        );
        assert!(Extractor::parse("json:data.missing")
            .unwrap()
            .extract(&probe)
            .is_none());
    }

    #[test]
    fn bounded_regex_returns_the_first_capture_group() {
        let probe = probe();
        let extractor = Extractor::parse(r#"regex:"id"\s*:\s*(\d+)"#).unwrap();
        assert_eq!(extractor.extract(&probe).as_deref(), Some("42"));
        let too_long = format!("regex:{}", "a".repeat(MAX_PATTERN + 1));
        assert!(Extractor::parse(&too_long).is_none());
    }
}
