//! Importers for the formats security engineers already export:
//! OpenAPI (JSON), HAR, Burp XML and SARIF.
//!
//! Importing is pure: it turns a file into endpoints (or findings), and the
//! caller decides what to queue. No network access, no target-specific
//! assumptions.

use std::path::Path;

use serde_json::Value;

use harness_core::tool::VulnClass;

/// One endpoint discovered from an imported document. `route` is normalized to
/// a template with `{id}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedEndpoint {
    pub method: String,
    pub route: String,
    pub parameter: Option<String>,
    pub target: Option<String>,
    pub source: String,
}

impl ImportedEndpoint {
    fn new(
        method: &str,
        route: &str,
        parameter: Option<String>,
        target: Option<String>,
        source: &str,
    ) -> Self {
        let parameter = parameter.filter(|value| !value.trim().is_empty());
        Self {
            method: method.to_ascii_uppercase(),
            route: normalize_route(route, parameter.as_deref()),
            parameter,
            target,
            source: source.to_string(),
        }
    }
}

/// A finding exported by a static analyser (typically semgrep SARIF).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifFinding {
    pub rule_id: String,
    pub message: String,
    pub file: String,
    pub line: u64,
    pub severity: String,
    pub vuln_class: VulnClass,
}

/// Normalize a URL or path into a route template.
pub fn normalize_route(location: &str, _parameter: Option<&str>) -> String {
    let path = if let Ok(url) = url::Url::parse(location) {
        url.path().to_string()
    } else {
        location
            .split(['?', '#'])
            .next()
            .unwrap_or(location)
            .to_string()
    };
    let mut out = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        }
        let numeric = segment.parse::<u64>().is_ok();
        let uuid = segment.len() == 36 && segment.chars().filter(|ch| *ch == '-').count() == 4;
        if numeric || uuid {
            out.push("{id}".to_string());
        } else {
            out.push(segment.to_string());
        }
    }
    format!("/{}", out.join("/"))
}

/// Import any supported file, detected from its content (and extension).
pub fn import_file(path: &Path) -> Result<Vec<ImportedEndpoint>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if extension == "xml" {
        return Ok(parse_burp_xml(&raw));
    }

    let json: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("{} is not JSON: {err}", path.display()))?;
    if json.get("openapi").is_some() || json.get("swagger").is_some() {
        return Ok(parse_openapi(&json));
    }
    if json.pointer("/log/entries").is_some() {
        return Ok(parse_har(&json));
    }
    if json.get("runs").is_some() {
        return Err(format!(
            "{} is SARIF; use `harness verify --sarif {}` to queue its findings",
            path.display(),
            path.display()
        ));
    }
    Err(format!(
        "{} is not OpenAPI, HAR or Burp XML",
        path.display()
    ))
}

// ---------------------------------------------------------------------------
// OpenAPI
// ---------------------------------------------------------------------------

pub fn parse_openapi(document: &Value) -> Vec<ImportedEndpoint> {
    let mut endpoints = Vec::new();
    let servers = document
        .get("servers")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.get("url").and_then(Value::as_str))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let target = servers
        .first()
        .map(|url| url.trim_end_matches('/').to_string());

    let Some(paths) = document.get("paths").and_then(Value::as_object) else {
        return endpoints;
    };

    for (route, item) in paths {
        let Some(operations) = item.as_object() else {
            continue;
        };
        // Path-level parameters apply to every operation.
        let path_params = operation_parameters(item);
        for (method, operation) in operations {
            if !matches!(
                method.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            ) {
                continue;
            }
            let mut params = path_params.clone();
            params.extend(operation_parameters(operation));
            let query_parameter = params
                .iter()
                .find(|(location, _)| location == "query")
                .map(|(_, name)| name.clone());
            let path_parameter = params
                .iter()
                .find(|(location, _)| location == "path")
                .map(|(_, name)| name.clone());

            endpoints.push(ImportedEndpoint::new(
                method,
                route,
                query_parameter.clone().or_else(|| path_parameter.clone()),
                target.clone(),
                "openapi",
            ));

            // One row per query parameter: two parameters on one route are
            // distinct work.
            if path_parameter.is_none() {
                for (location, name) in &params {
                    if location == "query" && Some(name) != query_parameter.as_ref() {
                        endpoints.push(ImportedEndpoint::new(
                            method,
                            route,
                            Some(name.clone()),
                            target.clone(),
                            "openapi",
                        ));
                    }
                }
            }
        }
    }
    endpoints
}

fn operation_parameters(operation: &Value) -> Vec<(String, String)> {
    operation
        .get("parameters")
        .and_then(Value::as_array)
        .map(|parameters| {
            parameters
                .iter()
                .filter_map(|parameter| {
                    let name = parameter.get("name")?.as_str()?.to_string();
                    let location = parameter
                        .get("in")
                        .and_then(Value::as_str)
                        .unwrap_or("query")
                        .to_string();
                    Some((location, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// HAR
// ---------------------------------------------------------------------------

pub fn parse_har(document: &Value) -> Vec<ImportedEndpoint> {
    let mut endpoints = Vec::new();
    let Some(entries) = document.pointer("/log/entries").and_then(Value::as_array) else {
        return endpoints;
    };

    for entry in entries {
        let Some(request) = entry.get("request") else {
            continue;
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET");
        let url = request.get("url").and_then(Value::as_str).unwrap_or("/");
        let target = url::Url::parse(url).ok().and_then(|parsed| {
            let host = parsed.host_str()?;
            let port = parsed
                .port()
                .map(|port| format!(":{port}"))
                .unwrap_or_default();
            Some(format!("{}://{host}{port}", parsed.scheme()))
        });
        let query = request
            .get("queryString")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string);

        endpoints.push(ImportedEndpoint::new(method, url, query, target, "har"));
    }
    endpoints
}

// ---------------------------------------------------------------------------
// Burp XML
// ---------------------------------------------------------------------------

pub fn parse_burp_xml(xml: &str) -> Vec<ImportedEndpoint> {
    let mut endpoints = Vec::new();
    for item in xml.split("<item>").skip(1) {
        let method = tag_text(item, "method")
            .or_else(|| {
                tag_text(item, "request").and_then(|request| {
                    let decoded = decode_base64(&request).unwrap_or(request);
                    decoded
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().next())
                        .map(str::to_string)
                })
            })
            .unwrap_or_else(|| "GET".to_string());
        let url = tag_text(item, "url")
            .or_else(|| {
                tag_text(item, "request").and_then(|request| {
                    let decoded = decode_base64(&request).unwrap_or(request);
                    decoded
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .map(str::to_string)
                })
            })
            .unwrap_or_else(|| "/".to_string());

        let target = url::Url::parse(&url).ok().and_then(|parsed| {
            let host = parsed.host_str()?;
            let port = parsed
                .port()
                .map(|port| format!(":{port}"))
                .unwrap_or_default();
            Some(format!("{}://{host}{port}", parsed.scheme()))
        });
        endpoints.push(ImportedEndpoint::new(
            &method, &url, None, target, "burp-xml",
        ));
    }
    endpoints
}

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    // Skip attributes such as `base64="true"`.
    let content_start = xml[start..].find('>')? + start + 1;
    let close = format!("</{tag}>");
    let end = xml[content_start..].find(&close)? + content_start;
    let mut value = xml[content_start..end].trim().to_string();
    value = value
        .trim_start_matches("<![CDATA[")
        .trim_end_matches("]]>")
        .to_string();
    (!value.is_empty()).then_some(value)
}

fn decode_base64(input: &str) -> Option<String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in cleaned {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    String::from_utf8(out).ok()
}

// ---------------------------------------------------------------------------
// SARIF
// ---------------------------------------------------------------------------

pub fn parse_sarif(document: &Value) -> Vec<SarifFinding> {
    let mut findings = Vec::new();
    let Some(runs) = document.get("runs").and_then(Value::as_array) else {
        return findings;
    };
    for run in runs {
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        // Rule metadata carries the CWE mapping the planner can reason about.
        let rules = run
            .pointer("/tool/driver/rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for result in results {
            let rule_id = result
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let message = result
                .pointer("/message/text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let location = result
                .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let line = result
                .pointer("/locations/0/physicalLocation/region/startLine")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            let severity = result
                .pointer("/properties/severity")
                .and_then(Value::as_str)
                .or_else(|| {
                    rules
                        .iter()
                        .find(|rule| {
                            rule.get("id").and_then(Value::as_str) == Some(rule_id.as_str())
                        })
                        .and_then(|rule| rule.pointer("/properties/security-severity"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("unknown")
                .to_string();
            let cwe = rules
                .iter()
                .find(|rule| rule.get("id").and_then(Value::as_str) == Some(rule_id.as_str()))
                .and_then(|rule| rule.get("properties"))
                .and_then(|properties| properties.get("cwe"))
                .map(|cwe| cwe.to_string())
                .unwrap_or_default();

            let vuln_class = classify_rule(&cwe, message.as_str(), location);
            findings.push(SarifFinding {
                rule_id,
                message,
                file: location.to_string(),
                line,
                severity,
                vuln_class,
            });
        }
    }
    findings
}

fn classify_rule(cwe: &str, message: &str, file: &str) -> VulnClass {
    let haystack = format!("{cwe} {message} {file}").to_ascii_lowercase();
    if haystack.contains("command")
        || haystack.contains("exec")
        || haystack.contains("rce")
        || haystack.contains("shell")
        || haystack.contains("cwe-78")
        || haystack.contains("cwe-77")
    {
        VulnClass::Rce
    } else if haystack.contains("sql") || haystack.contains("deserial") {
        VulnClass::Deserialization
    } else if haystack.contains("xss") || haystack.contains("cross-site scripting") {
        VulnClass::Xss
    } else if haystack.contains("ssrf") || haystack.contains("server-side request") {
        VulnClass::Ssrf
    } else if haystack.contains("hardcoded")
        || haystack.contains("secret")
        || haystack.contains("password")
    {
        VulnClass::InfoDisclosure
    } else {
        VulnClass::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn openapi_yields_one_row_per_method_and_parameter() {
        let document = json!({
            "openapi": "3.0.0",
            "servers": [{ "url": "http://127.0.0.1:3000" }],
            "paths": {
                "/api/Users/{id}": {
                    "get": {
                        "parameters": [
                            { "name": "id", "in": "path" },
                            { "name": "expand", "in": "query" }
                        ]
                    },
                    "delete": {}
                }
            }
        });
        let endpoints = parse_openapi(&document);
        assert!(endpoints
            .iter()
            .any(|endpoint| endpoint.method == "GET" && endpoint.route == "/api/Users/{id}"));
        assert!(endpoints.iter().any(|endpoint| endpoint.method == "DELETE"));
        assert_eq!(
            endpoints
                .iter()
                .find(|endpoint| endpoint.parameter.as_deref() == Some("expand"))
                .map(|endpoint| endpoint.route.as_str()),
            Some("/api/Users/{id}")
        );
    }

    #[test]
    fn har_keeps_method_and_host() {
        let document = json!({
            "log": { "entries": [{
                "request": {
                    "method": "POST",
                    "url": "http://127.0.0.1:3000/rest/basket/7?x=1",
                    "queryString": [{ "name": "x", "value": "1" }]
                }
            }] }
        });
        let endpoints = parse_har(&document);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].method, "POST");
        assert_eq!(endpoints[0].route, "/rest/basket/{id}");
        assert_eq!(endpoints[0].parameter.as_deref(), Some("x"));
        assert_eq!(
            endpoints[0].target.as_deref(),
            Some("http://127.0.0.1:3000")
        );
    }

    #[test]
    fn burp_xml_reads_plain_and_base64_requests() {
        let xml = r#"<items>
            <item><method>GET</method><url><![CDATA[http://127.0.0.1:3000/api/Users/3]]></url></item>
            <item><request base64="true">R0VUIC9yZXN0L2Jhc2tldC83IEhUVFAvMS4xDQpIb3N0OiAxMjcuMC4wLjE6MzAwMA0KDQo=</request></item>
        </items>"#;
        let endpoints = parse_burp_xml(xml);
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0].route, "/api/Users/{id}");
        assert_eq!(endpoints[1].method, "GET");
        assert_eq!(endpoints[1].route, "/rest/basket/{id}");
    }

    #[test]
    fn sarif_gives_file_line_and_class() {
        let document = json!({
            "runs": [{
                "tool": { "driver": { "rules": [{
                    "id": "rules.command-injection",
                    "properties": { "cwe": "CWE-78" }
                }] } },
                "results": [{
                    "ruleId": "rules.command-injection",
                    "message": { "text": "shell=True with user input" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "app.py" },
                            "region": { "startLine": 12 }
                        }
                    }]
                }]
            }]
        });
        let findings = parse_sarif(&document);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "app.py");
        assert_eq!(findings[0].line, 12);
        assert_eq!(findings[0].vuln_class, VulnClass::Rce);
        assert!(findings[0].message.contains("shell=True"));
    }

    #[test]
    fn unsupported_import_is_an_error() {
        let dir = std::env::temp_dir().join(format!("feral-import-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("unknown.txt");
        std::fs::write(&path, "not a spec").unwrap();
        assert!(import_file(&path).is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
