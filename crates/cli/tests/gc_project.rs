use std::path::{Path, PathBuf};
use std::process::Command;

fn root(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).expect("temp root");
    path
}

fn touch_old(path: &Path) {
    let status = Command::new("touch")
        .args(["-d", "10 days ago"])
        .arg(path)
        .status()
        .expect("touch");
    assert!(status.success());
}

#[test]
fn project_add_use_list_and_active_resolution() {
    let root = root("feral-project-cli");
    let home = root.join("home");
    let config = root.join("engagement.toml");
    let state = root.join("state");
    std::fs::write(
        &config,
        "name = \"project-test\"\n\n[scope]\ntargets = [\"http://127.0.0.1:3000\"]\n\n[planner]\nbackend = \"mock\"\n\n[tools]\nenabled = [\"mock\"]\n\n[ledger]\npath = \"ignored.sqlite\"\n",
    )
    .expect("config");

    let added = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", &home)
        .args([
            "project",
            "add",
            "alpha",
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--workflow",
            "matrix",
        ])
        .output()
        .expect("project add");
    assert!(
        added.status.success(),
        "project add failed: {}",
        String::from_utf8_lossy(&added.stderr)
    );

    let used = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", &home)
        .args(["use", "alpha"])
        .output()
        .expect("use");
    assert!(
        used.status.success(),
        "use failed: {}",
        String::from_utf8_lossy(&used.stderr)
    );

    let listed = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", &home)
        .args(["project", "list"])
        .output()
        .expect("project list");
    assert!(listed.status.success());
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(stdout.contains("* alpha"));
    assert!(stdout.contains("workflow=matrix"));
    assert!(stdout.contains(&state.display().to_string()));
    assert!(home.join("projects.toml").exists());

    let report = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", &home)
        .arg("report")
        .output()
        .expect("report via active project");
    assert!(
        report.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(state.join("ledger.sqlite").exists());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn gc_dry_run_and_days_zero_reclaim_stale_temp_and_target() {
    let root = root("feral-gc-cli");
    let tmp = root.join("tmp");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&tmp).expect("tmp");
    let stale_dir = tmp.join("feral-stale-fixture");
    std::fs::create_dir_all(&stale_dir).expect("stale temp");
    std::fs::write(stale_dir.join("data.bin"), vec![0u8; 2048]).expect("data");
    touch_old(&stale_dir);
    let stale_inc = workspace.join("target/debug/incremental/old-inc");
    std::fs::create_dir_all(&stale_inc).expect("incremental");
    std::fs::write(stale_inc.join("blob.bin"), vec![0u8; 4096]).expect("blob");
    touch_old(&stale_inc);
    let stale_rlib = workspace.join("target/debug/deps/old.rlib");
    std::fs::create_dir_all(stale_rlib.parent().unwrap()).expect("deps");
    std::fs::write(&stale_rlib, vec![0u8; 4096]).expect("rlib");
    touch_old(&stale_rlib);

    let dry = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("TMPDIR", &tmp)
        .current_dir(&workspace)
        .args(["gc", "--days", "7", "--dry-run"])
        .output()
        .expect("gc dry-run");
    assert!(
        dry.status.success(),
        "gc dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("dry-run"));
    assert!(dry_out.contains("reclaimable"));
    assert!(stale_dir.exists());
    assert!(stale_inc.exists());
    assert!(stale_rlib.exists());

    let clean = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("TMPDIR", &tmp)
        .current_dir(&workspace)
        .args(["gc", "--days", "0"])
        .output()
        .expect("gc days zero");
    assert!(
        clean.status.success(),
        "gc days zero failed: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let clean_out = String::from_utf8_lossy(&clean.stdout);
    assert!(clean_out.contains("reclaimed"));
    assert!(!stale_dir.exists());
    assert!(!stale_inc.exists());
    assert!(!stale_rlib.exists());

    let _ = std::fs::remove_dir_all(&root);
}
