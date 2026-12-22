#[cfg(feature = "browser")]
#[path = "suites/browser_cdp.rs"]
mod browser_cdp;
#[path = "suites/cmd_lab_code_exec.rs"]
mod cmd_lab_code_exec;
#[path = "suites/juice_shop_auth_bypass.rs"]
mod juice_shop_auth_bypass;
#[path = "suites/juice_shop_idor.rs"]
mod juice_shop_idor;
#[path = "suites/mailbox.rs"]
mod mailbox;
#[path = "suites/operational_policy.rs"]
mod operational_policy;
#[path = "suites/semgrep_code_vuln.rs"]
mod semgrep_code_vuln;
#[path = "suites/ssrf_lab_callback.rs"]
mod ssrf_lab_callback;
#[path = "suites/support/mod.rs"]
mod support;
#[path = "suites/variants.rs"]
mod variants;
