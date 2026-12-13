use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::Value;

use harness_core::tool::VulnClass;

const STATIC_EXTENSIONS: [&str; 11] = [
    "css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "map",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedEndpoint {
    pub method: String,
    pub route: String,
    pub parameter: Option<String>,
    pub target: Option<String>,
    pub source: String,
    pub summary: Option<String>,
}

impl ImportedEndpoint {
    fn new(
        method: &str,
        route: &str,
        parameter: Option<String>,
        target: Option<String>,
        source: &str,
        summary: Option<String>,
    ) -> Self {
        let parameter = parameter.filter(|value| !value.trim().is_empty());
        Self {
            method: method.to_ascii_uppercase(),
            route: harness_core::orchestrator::route_template(route),
            parameter,
            target,
            source: source.to_string(),
            summary,
        }
    }
}

fn server_base(url: &str) -> (Option<String>, String) {
    let Ok(parsed) = url::Url::parse(url) else {
        let prefix = url.trim_end_matches('/');
        return (
            None,
            if prefix.starts_with('/') {
                prefix.to_string()
            } else {
                String::new()
            },
        );
    };
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return (None, String::new());
    }
    let port = parsed
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    (
        Some(format!(
            "{}://{}{port}",
            parsed.scheme(),
            parsed.host_str().unwrap_or_default()
        )),
        parsed.path().trim_end_matches('/').to_string(),
    )
}

fn is_static_asset(url: &str) -> bool {
    let path = url::Url::parse(url)
        .map(|parsed| parsed.path().to_string())
        .unwrap_or_else(|_| url.split(['?', '#']).next().unwrap_or(url).to_string());
    path.rsplit_once('.')
        .map(|(_, extension)| STATIC_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifFinding {
    pub rule_id: String,
    pub message: String,
    pub file: String,
    pub line: u64,
    pub severity: String,
    pub vuln_class: VulnClass,
}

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
    if matches!(extension.as_str(), "graphql" | "gql") {
        return Err(format!(
            "{} is GraphQL SDL; export the __schema introspection JSON instead",
            path.display()
        ));
    }

    let json: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("{} is not JSON: {err}", path.display()))?;
    if json.pointer("/data/__schema").is_some() || json.get("__schema").is_some() {
        return Ok(parse_graphql_introspection(&json));
    }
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

pub fn parse_openapi(document: &Value) -> Vec<ImportedEndpoint> {
    let mut endpoints = Vec::new();
    let (target, prefix) = document
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.get("url"))
        .and_then(Value::as_str)
        .map(server_base)
        .unwrap_or((None, String::new()));

    let Some(paths) = document.get("paths").and_then(Value::as_object) else {
        return endpoints;
    };

    for (route, item) in paths {
        let Some(operations) = item.as_object() else {
            continue;
        };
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
            let summary = operation
                .get("operationId")
                .and_then(Value::as_str)
                .or_else(|| operation.get("summary").and_then(Value::as_str))
                .map(str::to_string);
            let route = format!("{prefix}{route}");

            endpoints.push(ImportedEndpoint::new(
                method,
                &route,
                query_parameter.clone().or_else(|| path_parameter.clone()),
                target.clone(),
                "openapi",
                summary.clone(),
            ));

            if path_parameter.is_none() {
                for (location, name) in &params {
                    if location == "query" && Some(name) != query_parameter.as_ref() {
                        endpoints.push(ImportedEndpoint::new(
                            method,
                            &route,
                            Some(name.clone()),
                            target.clone(),
                            "openapi",
                            summary.clone(),
                        ));
                    }
                }
            }
        }
    }
    endpoints
}

pub fn parse_graphql_introspection(document: &Value) -> Vec<ImportedEndpoint> {
    let Some(schema) = document
        .pointer("/data/__schema")
        .or_else(|| document.get("__schema"))
    else {
        return Vec::new();
    };

    let types = schema.get("types").and_then(Value::as_array);
    let mut endpoints = Vec::new();
    for (root_key, kind) in [("queryType", "query"), ("mutationType", "mutation")] {
        let Some(root) = schema.get(root_key).filter(|value| !value.is_null()) else {
            continue;
        };
        let fields = root.get("fields").and_then(Value::as_array).or_else(|| {
            let name = root.get("name").and_then(Value::as_str)?;
            types?
                .iter()
                .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))?
                .get("fields")?
                .as_array()
        });
        let Some(fields) = fields else {
            continue;
        };
        for field in fields {
            let Some(name) = field.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.starts_with("__") {
                continue;
            }
            let parameter = field
                .get("args")
                .and_then(Value::as_array)
                .and_then(|args| {
                    args.iter()
                        .filter_map(|arg| arg.get("name").and_then(Value::as_str))
                        .find(|name| is_identifier_name(name))
                        .map(str::to_string)
                });
            let route = format!("/graphql#{name}");
            let summary = match &parameter {
                Some(argument) => {
                    format!("graphql {kind} {name} (high-priority identifier argument: {argument})")
                }
                None => format!("graphql {kind} {name}"),
            };
            endpoints.push(ImportedEndpoint {
                method: "POST".to_string(),
                route,
                parameter,
                target: None,
                source: "graphql".to_string(),
                summary: Some(summary),
            });
        }
    }
    endpoints
}

fn is_identifier_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "id" || lower.ends_with("id") || lower.contains("uuid") || lower.ends_with("_id")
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
        if is_static_asset(url) {
            continue;
        }
        let query = request
            .get("queryString")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string);

        endpoints.push(ImportedEndpoint::new(
            method, url, query, target, "har", None,
        ));
    }
    endpoints
}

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
            &method, &url, None, target, "burp-xml", None,
        ));
    }
    endpoints
}

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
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
    let cleaned: String = input.chars().filter(|ch| !ch.is_whitespace()).collect();
    BASE64
        .decode(cleaned)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

pub fn parse_sarif(document: &Value) -> Vec<SarifFinding> {
    let mut findings = Vec::new();
    let Some(runs) = document.get("runs").and_then(Value::as_array) else {
        return findings;
    };
    for run in runs {
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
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
    fn graphql_introspection_lists_root_fields_with_identifier_arguments() {
        let document = json!({
            "data": { "__schema": {
                "queryType": { "name": "Query" },
                "mutationType": { "name": "Mutation" },
                "types": [
                    { "name": "Query", "fields": [
                        { "name": "secretOrder", "args": [{ "name": "orderId" }] },
                        { "name": "me", "args": [] },
                        { "name": "__typename", "args": [] }
                    ] },
                    { "name": "Mutation", "fields": [
                        { "name": "deleteUser", "args": [{ "name": "uuid" }] }
                    ] }
                ]
            } }
        });
        let endpoints = parse_graphql_introspection(&document);
        assert_eq!(endpoints.len(), 3);
        assert!(endpoints
            .iter()
            .all(|endpoint| endpoint.method == "POST" && endpoint.source == "graphql"));
        let order = endpoints
            .iter()
            .find(|endpoint| endpoint.route == "/graphql#secretOrder")
            .expect("query field");
        assert_eq!(order.parameter.as_deref(), Some("orderId"));
        assert!(order
            .summary
            .as_deref()
            .unwrap_or_default()
            .contains("high-priority"));
        assert!(endpoints
            .iter()
            .any(|endpoint| endpoint.route == "/graphql#me" && endpoint.parameter.is_none()));
        assert!(endpoints
            .iter()
            .any(|endpoint| endpoint.route == "/graphql#deleteUser"));
        assert!(endpoints
            .iter()
            .all(|endpoint| !endpoint.route.contains("__typename")));
    }

    #[test]
    fn graphql_export_without_schema_yields_nothing() {
        assert!(
            parse_graphql_introspection(&json!({ "errors": [{ "message": "denied" }] })).is_empty()
        );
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
