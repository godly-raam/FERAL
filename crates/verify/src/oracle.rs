use serde_json::Value;

use harness_core::ledger::LedgerEntry;

use crate::diff::{diff_json, identity_hits};
use crate::http::Probe;

pub fn comparable_success(status: u16, body: &Value) -> bool {
    (200..300).contains(&status) && !body.is_null() && body != &Value::String(String::new())
}

pub fn idor_differential_confirms(
    owner_status: u16,
    owner_body: &Value,
    attacker_status: u16,
    attacker_body: &Value,
    owner_identifiers: &[String],
    attacker_identifiers: &[String],
) -> bool {
    if !comparable_success(owner_status, owner_body)
        || !comparable_success(attacker_status, attacker_body)
    {
        return false;
    }
    let leaked = identity_hits(attacker_body, owner_identifiers);
    if leaked.is_empty() {
        return false;
    }
    let leaked_own = identity_hits(attacker_body, attacker_identifiers);
    if !attacker_identifiers.is_empty() && !leaked_own.is_empty() && leaked == leaked_own {
        return false;
    }
    if diff_json(attacker_body, owner_body).equal {
        return false;
    }
    true
}

pub fn auth_bypass_confirms(
    anon_status: u16,
    anon_body: &Value,
    user_status: u16,
    user_body: &Value,
    privileged_identifiers: &[String],
) -> bool {
    if comparable_success(anon_status, anon_body) {
        return false;
    }
    if !(400..500).contains(&anon_status) && !(300..400).contains(&anon_status) {
        return false;
    }
    if !comparable_success(user_status, user_body) {
        return false;
    }
    !identity_hits(user_body, privileged_identifiers).is_empty()
}

pub fn unauthenticated_surface_confirms(
    anon_status: u16,
    anon_body: &Value,
    user_status: u16,
    user_body: &Value,
) -> bool {
    if !comparable_success(anon_status, anon_body) || !comparable_success(user_status, user_body) {
        return false;
    }
    shape(anon_body) == shape(user_body)
}

pub fn probe_shape(body: &Value) -> Vec<String> {
    shape(body)
}

fn shape(value: &Value) -> Vec<String> {
    fn walk(path: &str, value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    let next = format!("{path}.{key}");
                    out.push(next.clone());
                    walk(&next, value, out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(&format!("{path}[]"), item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk("$", value, &mut out);
    out.sort();
    out.dedup();
    out
}

pub fn probe_success(probe: &Probe) -> bool {
    probe.is_success() && !probe.is_empty()
}

pub fn first_confirmed(entries: &[LedgerEntry]) -> Option<&LedgerEntry> {
    entries
        .iter()
        .find(|entry| entry.result == harness_core::ledger::AttemptResult::Confirmed)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    proptest! {
        #[test]
        fn idor_and_auth_oracles_never_confirm_indistinguishable_responses(
            status in 0u16..600,
            attacker_status in 0u16..600,
            body in "[A-Za-z0-9_@.: /-]{0,80}",
        ) {
            let identical = json!({ "data": { "email": body, "value": body } });
            let ids = vec![body.clone()];
            prop_assert!(!idor_differential_confirms(
                200,
                &identical,
                200,
                &identical,
                &ids,
                &ids
            ));
            prop_assert!(!idor_differential_confirms(
                status,
                &identical,
                attacker_status,
                &identical,
                &ids,
                &ids
            ));
            prop_assert!(!auth_bypass_confirms(
                200,
                &identical,
                200,
                &identical,
                &ids
            ));
        }

        #[test]
        fn unauthorized_responses_never_confirm(
            status in 0u16..600,
            other_status in 0u16..600,
            body in "[A-Za-z0-9_@.: /-]{0,80}",
        ) {
            let owner = json!({ "data": { "email": body, "owner_id": 2 } });
            let attacker = json!({ "data": { "message": "denied" } });
            let ids = vec![body.clone(), "2".to_string()];
            prop_assert!(!idor_differential_confirms(
                status,
                &owner,
                other_status,
                &attacker,
                &ids,
                &["1".to_string()]
            ));
            let anonymous = json!({ "data": { "message": "no identifiers" } });
            prop_assert!(!auth_bypass_confirms(
                status,
                &owner,
                other_status,
                &anonymous,
                &ids
            ));
        }
    }
}
