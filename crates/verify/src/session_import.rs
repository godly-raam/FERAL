use std::collections::BTreeMap;

use serde_json::Value;

use harness_core::config::RoleConfig;

use crate::error::VerifyError;

pub const TOKEN_KEYS: [&str; 4] = ["token", "access_token", "id_token", "jwt"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportedSession {
    pub headers: BTreeMap<String, String>,
    pub values: BTreeMap<String, String>,
}

impl ImportedSession {
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    fn merge(&mut self, other: ImportedSession) {
        self.headers.extend(other.headers);
        self.values.extend(other.values);
    }

    pub fn header_names(&self) -> Vec<String> {
        self.headers.keys().cloned().collect()
    }
}

fn read_session_file(path: &std::path::Path) -> Result<String, VerifyError> {
    std::fs::read_to_string(path).map_err(|err| {
        VerifyError::Response(format!(
            "cannot read session file {}: {err}",
            path.display()
        ))
    })
}

pub fn parse_playwright_state(
    json: &str,
    token_key: Option<&str>,
) -> Result<ImportedSession, VerifyError> {
    let document: Value = serde_json::from_str(json).map_err(|err| {
        VerifyError::Response(format!("playwright storageState is not JSON: {err}"))
    })?;
    let mut session = ImportedSession::default();

    if let Some(cookies) = document.get("cookies").and_then(Value::as_array) {
        let pairs: Vec<String> = cookies
            .iter()
            .filter_map(|cookie| {
                let name = cookie.get("name")?.as_str()?;
                let value = cookie.get("value")?.as_str()?;
                (!name.is_empty()).then(|| format!("{name}={value}"))
            })
            .collect();
        if !pairs.is_empty() {
            session
                .headers
                .insert("Cookie".to_string(), pairs.join("; "));
        }
    }

    let keys: Vec<&str> = match token_key {
        Some(key) => vec![key],
        None => TOKEN_KEYS.to_vec(),
    };
    if let Some(origins) = document.get("origins").and_then(Value::as_array) {
        'outer: for origin in origins {
            let Some(entries) = origin.get("localStorage").and_then(Value::as_array) else {
                continue;
            };
            for entry in entries {
                let Some(name) = entry.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let Some(value) = entry.get("value").and_then(Value::as_str) else {
                    continue;
                };
                if keys.contains(&name) && !value.is_empty() {
                    session
                        .headers
                        .insert("Authorization".to_string(), format!("Bearer {value}"));
                    session
                        .values
                        .insert("token_key".to_string(), name.to_string());
                    break 'outer;
                }
            }
        }
    }

    if session.is_empty() {
        return Err(VerifyError::Response(
            "playwright storageState contained no cookies or bearer token".to_string(),
        ));
    }
    Ok(session)
}

pub fn parse_netscape_cookies(text: &str) -> Result<ImportedSession, VerifyError> {
    let mut pairs = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let line = line.strip_prefix("#HttpOnly_").unwrap_or(line);
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 7 {
            continue;
        }
        let name = fields[5].trim();
        let value = fields[6].trim();
        if !name.is_empty() {
            pairs.push(format!("{name}={value}"));
        }
    }
    if pairs.is_empty() {
        return Err(VerifyError::Response(
            "cookies.txt contained no cookie rows".to_string(),
        ));
    }
    let mut session = ImportedSession::default();
    session
        .headers
        .insert("Cookie".to_string(), pairs.join("; "));
    Ok(session)
}

pub fn parse_header_block(text: &str) -> Result<ImportedSession, VerifyError> {
    let mut headers = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        if name.is_empty()
            || name.contains(' ')
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            continue;
        }
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        headers.insert(name.to_string(), value.to_string());
    }
    if headers.is_empty() {
        return Err(VerifyError::Response(
            "header block contained no headers".to_string(),
        ));
    }
    Ok(ImportedSession {
        headers,
        values: BTreeMap::new(),
    })
}

pub fn load_role_session(config: &RoleConfig) -> Result<ImportedSession, VerifyError> {
    let mut session = ImportedSession::default();
    if let Some(path) = &config.playwright_state {
        let text = read_session_file(path)?;
        session.merge(parse_playwright_state(&text, config.token_key.as_deref())?);
    }
    if let Some(path) = &config.cookies_file {
        let text = read_session_file(path)?;
        session.merge(parse_netscape_cookies(&text)?);
    }
    if let Some(path) = &config.headers_file {
        let text = read_session_file(path)?;
        session.merge(parse_header_block(&text)?);
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_playwright_state_cookies_and_bearer_token() {
        let state = r#"{
            "cookies": [
                {"name":"sid","value":"s3cr3t","domain":".example.test","path":"/"},
                {"name":"theme","value":"dark","domain":"app.example.test","path":"/"}
            ],
            "origins": [{
                "origin": "https://app.example.test",
                "localStorage": [
                    {"name":"prefs","value":"{}"},
                    {"name":"access_token","value":"eyJhbGciOi.payload.sig"}
                ]
            }]
        }"#;
        let session = parse_playwright_state(state, None).expect("storageState");
        assert_eq!(
            session.headers["Cookie"], "sid=s3cr3t; theme=dark",
            "cookies are joined into one header"
        );
        assert_eq!(
            session.headers["Authorization"],
            "Bearer eyJhbGciOi.payload.sig"
        );
        assert_eq!(session.values["token_key"], "access_token");

        let custom = r#"{"cookies":[],"origins":[{"origin":"https://x","localStorage":
            [{"name":"session_jwt","value":"abc"},{"name":"token","value":"ignored"}]}]}"#;
        let session = parse_playwright_state(custom, Some("session_jwt")).expect("token key");
        assert_eq!(session.headers["Authorization"], "Bearer abc");

        assert!(parse_playwright_state(r#"{"cookies":[],"origins":[]}"#, None).is_err());
        assert!(parse_playwright_state("not json", None).is_err());
    }

    #[test]
    fn parses_netscape_cookie_files() {
        let file = "# Netscape HTTP Cookie File\n\
#HttpOnly_.example.test\tTRUE\t/\tTRUE\t0\tsid\tabc123\n\
.example.test\tTRUE\t/\tFALSE\t0\tlang\ten\n";
        let session = parse_netscape_cookies(file).expect("cookies.txt");
        assert_eq!(session.headers["Cookie"], "sid=abc123; lang=en");
        assert!(parse_netscape_cookies("# only a comment\n").is_err());
    }

    #[test]
    fn parses_raw_devtools_header_blocks() {
        let block = "GET /admin HTTP/1.1\n\
Host: app.example.test\n\
Authorization: Bearer tok_123\n\
Cookie: sid=abc; csrftoken=z\n\
X-Api-Key: key-9\n";
        let session = parse_header_block(block).expect("headers");
        assert_eq!(session.headers["Authorization"], "Bearer tok_123");
        assert_eq!(session.headers["Cookie"], "sid=abc; csrftoken=z");
        assert_eq!(session.headers["X-Api-Key"], "key-9");
        assert!(!session.headers.contains_key("Host"));
        assert!(!session.headers.keys().any(|name| name.contains(' ')));
        assert!(parse_header_block("\n\n").is_err());
    }
}
