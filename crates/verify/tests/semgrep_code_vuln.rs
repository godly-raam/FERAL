use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use harness_adapters_semgrep::SemgrepTool;
use harness_core::tool::{SecurityTool, ToolTask, VulnClass};
use harness_verify::{Candidate, CodeVulnVerifier, ProofKind, TargetContext, Verdict, Verifier};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/semgrep_lab")
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create dir");
    for entry in std::fs::read_dir(src).expect("read dir") {
        let entry = entry.expect("entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy file");
        }
    }
}

/// Removes the scratch copy even when an assertion panics.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Semgrep's default .semgrepignore excludes anything under a `tests/`
/// directory, so the live scan runs on a copy outside the repository.
fn scratch_fixture() -> Scratch {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "harness-semgrep-lab-{}-{unique}",
        std::process::id()
    ));
    copy_tree(&fixture(), &dir);
    Scratch(dir)
}

/// semgrep reports paths as given, so compare on the file name only.
fn file_of(location: &str) -> String {
    let file_line = location.split("#semgrep:").next().unwrap_or(location);
    let path = file_line
        .rsplit_once(':')
        .map(|(path, _)| path)
        .unwrap_or(file_line);
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn candidate(root: &std::path::Path, location: &str, class: VulnClass) -> Candidate {
    Candidate {
        target: root.to_string_lossy().to_string(),
        location: location.to_string(),
        class,
        technique: "semgrep static source analysis".to_string(),
        request: None,
    }
}

#[tokio::test]
async fn code_vuln_verifier_confirms_only_what_a_reproduction_proves() {
    let scratch = scratch_fixture();
    let root = scratch.0.clone();
    let tool = SemgrepTool::new().with_config(root.join("rules").to_string_lossy().to_string());
    let output = tool
        .invoke(ToolTask::new(
            root.to_string_lossy().to_string(),
            VulnClass::Other,
            "static source analysis",
        ))
        .await
        .expect("semgrep run");

    let injection: Vec<_> = output
        .findings
        .iter()
        .filter(|finding| finding.location.contains("command-injection-shell-true"))
        .collect();
    assert_eq!(injection.len(), 2, "vuln_app.py and fp_app.py both match");
    assert!(injection
        .iter()
        .any(|finding| file_of(&finding.location) == "vuln_app.py"));
    assert!(injection
        .iter()
        .any(|finding| file_of(&finding.location) == "fp_app.py"));

    let secret = output
        .findings
        .iter()
        .find(|finding| finding.location.contains("hardcoded-api-token"))
        .expect("hardcoded token finding");
    assert_eq!(secret.vuln_class, VulnClass::InfoDisclosure);

    assert!(
        !output
            .findings
            .iter()
            .any(|finding| file_of(&finding.location) == "clean_app.py"),
        "clean_app.py must not match any rule"
    );

    let verifier = CodeVulnVerifier::new("python:3.12-slim", root.clone());

    for finding in &injection {
        if file_of(&finding.location) == "vuln_app.py" {
            match verifier
                .verify(
                    &TargetContext::new("", None),
                    &candidate(&root, &finding.location, finding.vuln_class),
                )
                .await
                .expect("verify")
            {
                Some(Verdict::Confirmed(proof)) => {
                    assert_eq!(proof.kind, ProofKind::CodeVuln);
                    assert!(proof.evidence.contains("MARKER_PRESENT"));
                    assert!(proof.evidence.contains("MARKER_ABSENT"));
                }
                other => panic!("expected confirmation, got {other:?}"),
            }
        } else {
            match verifier
                .verify(
                    &TargetContext::new("", None),
                    &candidate(&root, &finding.location, finding.vuln_class),
                )
                .await
                .expect("verify")
            {
                Some(Verdict::Discarded { reason }) => {
                    assert!(reason.contains("did not trigger"), "reason: {reason}");
                }
                other => panic!("expected discard for the false positive, got {other:?}"),
            }
        }
    }

    match verifier
        .verify(
            &TargetContext::new("", None),
            &candidate(&root, &secret.location, secret.vuln_class),
        )
        .await
        .expect("verify")
    {
        Some(Verdict::Confirmed(proof)) => {
            assert_eq!(proof.kind, ProofKind::CodeVuln);
            assert!(proof.evidence.contains("hardcoded-api-token"));
        }
        other => panic!("expected confirmation for the hardcoded token, got {other:?}"),
    }
}

#[tokio::test]
async fn a_rule_without_a_reproduction_recipe_leaves_the_row_pending() {
    let root = fixture();
    let verifier = CodeVulnVerifier::new("python:3.12-slim", root.clone());
    let result = verifier
        .verify(
            &TargetContext::new("", None),
            &candidate(
                &root,
                "vuln_app.py:9#semgrep:harness.python.unmapped-rule",
                VulnClass::Other,
            ),
        )
        .await
        .expect("verify");
    assert!(result.is_none());
}
