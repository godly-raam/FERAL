use serde_json::{json, Value};

use harness_core::config::AuthConfig;

use crate::auth::{AuthContext, RequestTemplate, Role, REQUEST_TIMEOUT};
use crate::error::VerifyError;
use crate::http::{self, Probe};

static NULL: Value = Value::Null;

pub const INTROSPECTION_QUERY: &str = "{__schema{queryType{name}}}";
pub const INTROSPECTION_TECHNIQUE: &str = "GraphQL introspection is reachable without a session";

pub fn is_graphql(template: &RequestTemplate) -> bool {
    template
        .body
        .as_ref()
        .and_then(Value::as_object)
        .is_some_and(|body| body.get("query").is_some_and(Value::is_string))
}

fn has_errors(probe: &Probe) -> bool {
    probe.body.get("errors").is_some_and(|errors| {
        !errors.is_null()
            && errors
                .as_array()
                .map(|items| !items.is_empty())
                .unwrap_or(true)
    })
}

pub fn success(probe: &Probe, graphql: bool) -> bool {
    if graphql {
        return probe.is_success()
            && !has_errors(probe)
            && probe.body.get("data").is_some_and(|data| !data.is_null());
    }
    probe.is_success()
}

pub fn denied(probe: &Probe, graphql: bool) -> bool {
    if graphql {
        return has_errors(probe);
    }
    probe.is_denied()
}

pub fn payload(probe: &Probe, graphql: bool) -> &Value {
    if graphql {
        return probe.body.get("data").unwrap_or(&NULL);
    }
    &probe.body
}

pub fn introspection_exposed(probe: &Probe) -> bool {
    !has_errors(probe) && probe.body.pointer("/data/__schema").is_some()
}

pub fn introspection_template() -> RequestTemplate {
    RequestTemplate {
        method: "POST".to_string(),
        path: "/graphql".to_string(),
        headers: [("Content-Type".to_string(), "application/json".to_string())]
            .into_iter()
            .collect(),
        body: Some(json!({ "query": INTROSPECTION_QUERY })),
    }
}

pub async fn probe_introspection(
    auth: &AuthConfig,
    base: &str,
) -> Result<Option<String>, VerifyError> {
    let client = http::client();
    let auth = AuthContext::from_config(auth)?
        .authenticate(&client, base)
        .await?;
    let probe = auth
        .send(
            &client,
            base,
            &introspection_template(),
            &Role::anon(),
            REQUEST_TIMEOUT,
        )
        .await?;
    Ok(introspection_exposed(&probe).then(|| {
        format!(
            "anonymous POST /graphql returned __schema over HTTP {} ({} byte body)",
            probe.status, probe.bytes
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn probe(body: Value) -> Probe {
        Probe {
            status: 200,
            location: None,
            headers: BTreeMap::new(),
            text: body.to_string(),
            body,
            bytes: 0,
        }
    }

    #[test]
    fn data_without_errors_is_a_success() {
        let probe = probe(json!({ "data": { "secretOrder": { "id": 2 } } }));
        assert!(success(&probe, true));
        assert!(!denied(&probe, true));
        assert_eq!(payload(&probe, true)["secretOrder"]["id"], 2);
    }

    #[test]
    fn errors_are_a_denial_even_when_http_is_200() {
        let probe = probe(json!({ "errors": [{ "message": "forbidden" }] }));
        assert!(!success(&probe, true));
        assert!(denied(&probe, true));
    }

    #[test]
    fn rest_bodies_keep_their_existing_semantics() {
        let probe = probe(json!({ "data": { "id": 2 } }));
        assert!(success(&probe, false));
        assert!(payload(&probe, false).get("data").is_some());
    }

    #[test]
    fn introspection_is_flagged_only_when_the_schema_is_returned() {
        let exposed =
            probe(json!({ "data": { "__schema": { "queryType": { "name": "Query" } } } }));
        assert!(introspection_exposed(&exposed));
        let denied = probe(json!({ "errors": [{ "message": "forbidden" }] }));
        assert!(!introspection_exposed(&denied));
    }

    #[test]
    fn graphql_bodies_are_detected_by_the_query_key() {
        let mut template = RequestTemplate::get("/graphql");
        assert!(!is_graphql(&template));
        template.body = Some(json!({ "query": "{ me { id } }" }));
        assert!(is_graphql(&template));
    }
}
