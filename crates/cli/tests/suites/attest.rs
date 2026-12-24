use std::path::{Path, PathBuf};
use std::process::Command;

use feral_core::ledger::{AttemptResult, Ledger, LedgerEntry, ProofRecord};
use feral_core::tool::VulnClass;
use serde_json::Value;
use uuid::Uuid;

struct Sandbox {
    root: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn sandbox() -> Sandbox {
    let root = std::env::temp_dir().join(format!("feral-attest-cli-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("temp dir");
    Sandbox { root }
}

fn config(root: &Path) -> PathBuf {
    let raw = r#"
name = "attest-cli"

[scope]
targets = ["http://127.0.0.1:3000"]
expires_at = "2030-01-01T00:00:00Z"
allowed_classes = ["idor"]

[planner]
backend = "mock"

[tools]
enabled = ["mock"]

[ledger]
path = "ledger.sqlite"
"#;
    let path = root.join("engagement.toml");
    std::fs::write(&path, raw).expect("config");
    path
}

fn run_feral(args: &[String]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(args)
        .output()
        .expect("run feral")
}

fn path_string(path: &Path) -> String {
    path.to_str().expect("path").to_string()
}

#[tokio::test]
async fn attest_generates_a_receipt_that_verify_accepts_and_mutations_fail() {
    let sandbox = sandbox();
    let config = config(&sandbox.root);
    let state = sandbox.root.join("state");
    std::fs::create_dir_all(&state).expect("state");

    let ledger = Ledger::open(state.join("ledger.sqlite"))
        .await
        .expect("ledger");
    ledger
        .record(&LedgerEntry::new(
            "http://127.0.0.1:3000/api/users/2",
            VulnClass::Idor,
            "cross-account read",
            "agent-1",
            AttemptResult::Confirmed,
            42,
        ))
        .await
        .expect("record");
    drop(ledger);

    let out = sandbox.root.join("attestation.json");
    let generated = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args([
            "attest",
            "--config",
            config.to_str().expect("config path"),
            "--state",
            state.to_str().expect("state path"),
            "--out",
            out.to_str().expect("out path"),
        ])
        .output()
        .expect("run attest");
    assert!(
        generated.status.success(),
        "attest failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );

    let untouched = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["attest", "--verify", out.to_str().expect("out path")])
        .output()
        .expect("run verify");
    assert!(
        untouched.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&untouched.stderr)
    );

    let receipt: Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("receipt")).expect("json");
    assert_eq!(receipt["schema_version"], "feral.attestation.v1");
    assert_eq!(receipt["verdict_summary"]["confirmed"], 1);

    let mut verdict = receipt.clone();
    verdict["verdict_summary"]["confirmed"] = serde_json::json!(99);
    let verdict_path = sandbox.root.join("mutated-verdict.json");
    std::fs::write(
        &verdict_path,
        serde_json::to_string_pretty(&verdict).expect("json"),
    )
    .expect("write");
    let failed = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["attest", "--verify", verdict_path.to_str().expect("path")])
        .output()
        .expect("run verify");
    assert!(!failed.status.success(), "mutated verdict must not verify");

    let mut scope = receipt;
    scope["engagement_manifest_sha256"] = serde_json::json!("0".repeat(64));
    let scope_path = sandbox.root.join("mutated-scope.json");
    std::fs::write(
        &scope_path,
        serde_json::to_string_pretty(&scope).expect("json"),
    )
    .expect("write");
    let failed = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["attest", "--verify", scope_path.to_str().expect("path")])
        .output()
        .expect("run verify");
    assert!(!failed.status.success(), "mutated scope must not verify");
}

#[tokio::test]
async fn attest_includes_device_action_count_and_verifies() {
    let sandbox = sandbox();
    let config = config(&sandbox.root);
    let state = sandbox.root.join("state");
    std::fs::create_dir_all(&state).expect("state");
    let ledger = Ledger::open(state.join("ledger.sqlite"))
        .await
        .expect("ledger");
    ledger
        .record_device_action(
            "sh",
            &["-c".to_string(), "printf ok".to_string()],
            Some(0),
            "abc",
        )
        .await
        .expect("device action");
    drop(ledger);
    let out = sandbox.root.join("attestation.json");
    let generated = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args([
            "attest",
            "--config",
            config.to_str().expect("config path"),
            "--state",
            state.to_str().expect("state path"),
            "--out",
            out.to_str().expect("out path"),
        ])
        .output()
        .expect("run attest");
    assert!(
        generated.status.success(),
        "attest failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let receipt: Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("receipt")).expect("json");
    assert_eq!(receipt["device_action_count"], 1);
    let verified = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args(["attest", "--verify", out.to_str().expect("out path")])
        .output()
        .expect("run verify");
    assert!(verified.status.success());
}

#[test]
fn keygen_writes_unix_private_key_with_0600_permissions() {
    let sandbox = sandbox();
    let keys = sandbox.root.join("keys");
    let output = run_feral(&[
        "keygen".to_string(),
        "--out".to_string(),
        path_string(&keys),
    ]);
    assert!(
        output.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let private_path = keys.join("feral.key");
    let public_path = keys.join("feral.pub");
    assert!(private_path.is_file(), "missing private key");
    assert!(public_path.is_file(), "missing public key");
    let private_hex = std::fs::read_to_string(&private_path).expect("private key");
    let public_hex = std::fs::read_to_string(&public_path).expect("public key");
    assert_eq!(private_hex.trim().len(), 64);
    assert_eq!(public_hex.trim().len(), 64);
    assert!(!stdout.contains(private_hex.trim()));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(private_hex.trim()));
    assert!(stdout.contains("private_key:"));
    assert!(stdout.contains("public_key:"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&private_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "private key mode was {mode:o}");
    }
}

#[tokio::test]
async fn signed_attestation_roundtrip_tamper_wrong_key_and_key_order() {
    let sandbox = sandbox();
    let config = config(&sandbox.root);
    let state = sandbox.root.join("state");
    std::fs::create_dir_all(&state).expect("state");
    let ledger = Ledger::open(state.join("ledger.sqlite"))
        .await
        .expect("ledger");
    let entry = LedgerEntry::new(
        "http://127.0.0.1:3000/api/users/2",
        VulnClass::Idor,
        "cross-account read",
        "agent-1",
        AttemptResult::Confirmed,
        42,
    );
    ledger.record(&entry).await.expect("record");
    let proof = ProofRecord::new(
        entry.id,
        AttemptResult::Confirmed,
        Some("idor".to_string()),
        "response evidence body",
        vec!["GET /api/users/2 as user 2".to_string()],
    );
    ledger.record_proof(&proof).await.expect("proof");
    drop(ledger);

    let receipt_path = sandbox.root.join("attestation.json");
    let generated = run_feral(&[
        "attest".to_string(),
        "--config".to_string(),
        path_string(&config),
        "--state".to_string(),
        path_string(&state),
        "--out".to_string(),
        path_string(&receipt_path),
    ]);
    assert!(
        generated.status.success(),
        "attest failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );

    let keys = sandbox.root.join("keys");
    let generated_keys = run_feral(&[
        "keygen".to_string(),
        "--out".to_string(),
        path_string(&keys),
    ]);
    assert!(
        generated_keys.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&generated_keys.stderr)
    );
    let private_path = keys.join("feral.key");
    let public_path = keys.join("feral.pub");
    let signed_path = sandbox.root.join("signed.json");
    let signed_output = Command::new(env!("CARGO_BIN_EXE_feral"))
        .args([
            "attest",
            "sign",
            "--in",
            receipt_path.to_str().expect("input path"),
            "--out",
            signed_path.to_str().expect("signed path"),
        ])
        .env("FERAL_SIGNING_KEY_PATH", &private_path)
        .output()
        .expect("run sign");
    assert!(
        signed_output.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&signed_output.stderr)
    );

    let signed: Value =
        serde_json::from_str(&std::fs::read_to_string(&signed_path).expect("signed"))
            .expect("signed json");
    assert_eq!(signed["schema_version"], "feral.attestation.v1");
    assert_eq!(signed["signature"]["alg"], "ed25519");
    assert_eq!(
        signed["signature"]["pubkey_sha256"]
            .as_str()
            .expect("pubkey fingerprint")
            .len(),
        64
    );
    assert_eq!(
        signed["signature"]["canonical_sha256"]
            .as_str()
            .expect("canonical digest")
            .len(),
        64
    );
    assert!(!signed["signature"]["sig_b64"]
        .as_str()
        .expect("signature")
        .is_empty());
    assert!(signed["feral"]["version"].is_string());
    assert!(signed["target_origin"].is_string());
    assert!(signed["timestamp"].is_string());
    assert!(signed["proof_digests"][0]["request_sha256"].is_string());
    assert!(signed["proof_digests"][0]["response_sha256"].is_string());

    let verified = run_feral(&[
        "attest".to_string(),
        "verify".to_string(),
        "--in".to_string(),
        path_string(&signed_path),
        "--pubkey".to_string(),
        path_string(&public_path),
    ]);
    assert!(
        verified.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );

    let signed_text = std::fs::read_to_string(&signed_path).expect("signed text");
    let sig_start =
        signed_text.find("\"sig_b64\": \"").expect("sig field") + "\"sig_b64\": \"".len();
    let mut flipped = signed_text.clone().into_bytes();
    flipped[sig_start] = if flipped[sig_start] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let flipped_path = sandbox.root.join("flipped.json");
    std::fs::write(&flipped_path, &flipped).expect("write flipped");
    let failed = run_feral(&[
        "attest".to_string(),
        "verify".to_string(),
        "--in".to_string(),
        path_string(&flipped_path),
        "--pubkey".to_string(),
        path_string(&public_path),
    ]);
    assert!(
        !failed.status.success(),
        "single-byte signature flip must not verify"
    );

    let mut tampered = signed.clone();
    tampered["proof_digests"][0]["verdict"] = serde_json::json!("rejected");
    let tampered_path = sandbox.root.join("tampered.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).expect("tampered json"),
    )
    .expect("write tampered");
    let failed = run_feral(&[
        "attest".to_string(),
        "verify".to_string(),
        "--in".to_string(),
        path_string(&tampered_path),
        "--pubkey".to_string(),
        path_string(&public_path),
    ]);
    assert!(!failed.status.success(), "tampered verdict must not verify");

    let other_keys = sandbox.root.join("other-keys");
    let generated_other = run_feral(&[
        "keygen".to_string(),
        "--out".to_string(),
        path_string(&other_keys),
    ]);
    assert!(generated_other.status.success());
    let failed = run_feral(&[
        "attest".to_string(),
        "verify".to_string(),
        "--in".to_string(),
        path_string(&signed_path),
        "--pubkey".to_string(),
        path_string(&other_keys.join("feral.pub")),
    ]);
    assert!(!failed.status.success(), "wrong public key must not verify");

    let digest = signed["signature"]["canonical_sha256"]
        .as_str()
        .expect("digest")
        .to_string();
    let bundle_a = sandbox.root.join("order-a.json");
    let bundle_b = sandbox.root.join("order-b.json");
    let signed_a = sandbox.root.join("order-a.signed.json");
    let signed_b = sandbox.root.join("order-b.signed.json");
    let a = r#"{"schema_version":"feral.attestation.v1","feral":{"version":"0.1.0","git_commit":"abc","build_id":"b"},"target_origin":"http://127.0.0.1:3000","engagement_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","proof_digests":[{"proof_id":"p1","class":"idor","target":"http://127.0.0.1:3000/api/users/2","verdict":"confirmed","evidence_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","request_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","response_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}],"verdict_summary":{"confirmed":1},"timestamp":"2026-01-01T00:00:00Z","benign_regression":{"status":"passed","checked":2}}"#;
    let b = r#"{"benign_regression":{"checked":2,"status":"passed"},"timestamp":"2026-01-01T00:00:00Z","verdict_summary":{"confirmed":1},"proof_digests":[{"response_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","request_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","evidence_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","verdict":"confirmed","target":"http://127.0.0.1:3000/api/users/2","class":"idor","proof_id":"p1"}],"engagement_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_origin":"http://127.0.0.1:3000","feral":{"build_id":"b","git_commit":"abc","version":"0.1.0"},"schema_version":"feral.attestation.v1"}"#;
    std::fs::write(&bundle_a, a).expect("write a");
    std::fs::write(&bundle_b, b).expect("write b");
    for (input, signed) in [(&bundle_a, &signed_a), (&bundle_b, &signed_b)] {
        let output = run_feral(&[
            "attest".to_string(),
            "sign".to_string(),
            "--in".to_string(),
            path_string(input),
            "--key".to_string(),
            path_string(&private_path),
            "--out".to_string(),
            path_string(signed),
        ]);
        assert!(
            output.status.success(),
            "sign permuted bundle failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let verified = run_feral(&[
            "attest".to_string(),
            "verify".to_string(),
            "--in".to_string(),
            path_string(signed),
            "--pubkey".to_string(),
            path_string(&public_path),
        ]);
        assert!(
            verified.status.success(),
            "verify permuted bundle failed: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
    }
    let signed_a_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&signed_a).expect("a")).expect("a json");
    let signed_b_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&signed_b).expect("b")).expect("b json");
    let digest_a = signed_a_json["signature"]["canonical_sha256"]
        .as_str()
        .expect("digest a");
    let digest_b = signed_b_json["signature"]["canonical_sha256"]
        .as_str()
        .expect("digest b");
    assert_eq!(
        digest_a, digest_b,
        "key order must not change canonical digest"
    );
    assert_ne!(digest, digest_a);
}
