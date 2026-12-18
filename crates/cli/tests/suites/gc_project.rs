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

fn project_config(ledger_path: &str) -> String {
    format!(
        "name = \"project-test\"\n\n[scope]\ntargets = [\"http://127.0.0.1:3000\"]\n\n[planner]\nbackend = \"mock\"\n\n[tools]\nenabled = [\"mock\"]\n\n[ledger]\npath = \"{ledger_path}\"\n"
    )
}

fn setup_project(root: &Path, home: &Path, config_ledger: &str) -> (PathBuf, PathBuf) {
    let config = root.join("engagement.toml");
    let state = root.join("state");
    std::fs::write(&config, project_config(config_ledger)).expect("config");
    let added = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", home)
        .args([
            "project",
            "add",
            "alpha",
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
        ])
        .output()
        .expect("project add");
    assert!(added.status.success());
    let used = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", home)
        .args(["use", "alpha"])
        .output()
        .expect("use");
    assert!(used.status.success());
    (config, state)
}

fn write_decoy_example(workspace: &Path) {
    let configs = workspace.join("configs");
    std::fs::create_dir_all(&configs).expect("decoy configs");
    std::fs::write(
        configs.join("engagement.example.toml"),
        project_config("decoy.sqlite"),
    )
    .expect("decoy config");
}

fn write_openapi(root: &Path) -> PathBuf {
    let spec = root.join("openapi.json");
    std::fs::write(
        &spec,
        r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/pets":{"get":{}}}}"#,
    )
    .expect("openapi");
    spec
}

fn write_fake_semgrep_bin(root: &Path) -> PathBuf {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let script = bin.join("semgrep");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf '%s' '{\"results\":[{\"check_id\":\"test.rule\",\"path\":\"app.py\",\"start\":{\"line\":1},\"extra\":{\"message\":\"test finding\",\"severity\":\"ERROR\",\"metadata\":{\"category\":\"security\"}}}]}'\n",
    )
    .expect("fake semgrep");
    let status = Command::new("chmod")
        .args(["+x", script.to_str().unwrap()])
        .status()
        .expect("chmod");
    assert!(status.success());
    bin
}

fn run_in(
    workspace: &Path,
    home: &Path,
    bin: Option<&Path>,
    args: &[&str],
) -> std::process::Output {
    let path = match bin {
        Some(bin) => format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        ),
        None => std::env::var("PATH").unwrap_or_default(),
    };
    Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FERAL_HOME", home)
        .env("PATH", path)
        .current_dir(workspace)
        .args(args)
        .output()
        .expect("feral command")
}

#[test]
fn active_project_routes_ingest_code_and_chain_without_example_fallback() {
    let root = root("feral-project-routing");
    let home = root.join("home");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    write_decoy_example(&workspace);
    let (_, state) = setup_project(&root, &home, "ignored.sqlite");
    let spec = write_openapi(&root);
    let source = root.join("src");
    std::fs::create_dir_all(&source).expect("source");
    std::fs::write(source.join("app.py"), "eval(input())\n").expect("source file");
    let bin = write_fake_semgrep_bin(&root);
    let ledger = state.join("ledger.sqlite");
    let decoy = workspace.join("decoy.sqlite");

    let ingest = run_in(
        &workspace,
        &home,
        None,
        &["ingest", "--file", spec.to_str().unwrap()],
    );
    assert!(
        ingest.status.success(),
        "ingest failed: {}",
        String::from_utf8_lossy(&ingest.stderr)
    );
    assert!(String::from_utf8_lossy(&ingest.stdout).contains("endpoints imported: 1"));
    assert!(ledger.exists());
    assert!(!decoy.exists());

    std::fs::remove_file(&ledger).expect("reset ledger");
    let code = run_in(
        &workspace,
        &home,
        Some(&bin),
        &[
            "code",
            "--target",
            source.to_str().unwrap(),
            "--rules",
            "auto",
        ],
    );
    assert!(
        code.status.success(),
        "code failed: {}",
        String::from_utf8_lossy(&code.stderr)
    );
    assert!(String::from_utf8_lossy(&code.stdout).contains("semgrep findings queued: 1"));
    assert!(ledger.exists());
    assert!(!decoy.exists());

    std::fs::remove_file(&ledger).expect("reset ledger");
    let chain = run_in(&workspace, &home, None, &["chain"]);
    assert!(
        chain.status.success(),
        "chain failed: {}",
        String::from_utf8_lossy(&chain.stderr)
    );
    assert!(String::from_utf8_lossy(&chain.stdout).contains("no confirmed findings to chain"));
    assert!(ledger.exists());
    assert!(!decoy.exists());

    let replay = run_in(&workspace, &home, None, &["replay"]);
    assert!(
        replay.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay.stderr)
    );
    assert!(String::from_utf8_lossy(&replay.stdout).contains("decision trace timeline"));
    assert!(!decoy.exists());

    std::fs::remove_file(&ledger).expect("reset ledger");
    let fix = run_in(
        &workspace,
        &home,
        None,
        &[
            "fix",
            "--repo",
            source.to_str().unwrap(),
            "--proof",
            "missing-proof",
            "--rebuild-cmd",
            "true",
        ],
    );
    assert!(!fix.status.success());
    let fix_stderr = String::from_utf8_lossy(&fix.stderr);
    assert!(!fix_stderr.contains("no config selected"), "{fix_stderr}");
    assert!(
        !fix_stderr.contains("engagement.example.toml"),
        "{fix_stderr}"
    );
    assert!(ledger.exists());
    assert!(!decoy.exists());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn explicit_config_and_state_override_active_project() {
    let root = root("feral-project-override");
    let home = root.join("home");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let (_, state) = setup_project(&root, &home, "ignored.sqlite");
    let override_config = root.join("override.toml");
    let override_state = root.join("override-state");
    std::fs::write(&override_config, project_config("ignored.sqlite")).expect("override config");
    let spec = write_openapi(&root);

    let ingest = run_in(
        &workspace,
        &home,
        None,
        &[
            "ingest",
            "--config",
            override_config.to_str().unwrap(),
            "--state",
            override_state.to_str().unwrap(),
            "--file",
            spec.to_str().unwrap(),
        ],
    );
    assert!(
        ingest.status.success(),
        "override ingest failed: {}",
        String::from_utf8_lossy(&ingest.stderr)
    );
    assert!(override_state.join("ledger.sqlite").exists());
    assert!(!state.join("ledger.sqlite").exists());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn stateful_commands_fail_without_config_or_active_project() {
    let root = root("feral-project-missing-config");
    let home = root.join("empty-home");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    write_decoy_example(&workspace);
    let spec = write_openapi(&root);
    let source = root.join("src");
    std::fs::create_dir_all(&source).expect("source");
    std::fs::write(source.join("app.py"), "eval(input())\n").expect("source file");
    let decoy = workspace.join("decoy.sqlite");

    let cases = [
        vec!["ingest", "--file", spec.to_str().unwrap()],
        vec!["code", "--target", source.to_str().unwrap()],
        vec!["chain"],
    ];
    for args in cases {
        let output = run_in(&workspace, &home, None, &args);
        assert!(
            !output.status.success(),
            "{:?} should fail without config or active project",
            args
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("no config selected"),
            "{:?} stderr did not explain the missing config: {stderr}",
            args
        );
        assert!(!decoy.exists());
    }
    let replay = run_in(&workspace, &home, None, &["replay"]);
    assert!(!replay.status.success());
    assert!(
        String::from_utf8_lossy(&replay.stderr).contains("no state selected"),
        "replay stderr: {}",
        String::from_utf8_lossy(&replay.stderr)
    );

    let explicit = run_in(
        &workspace,
        &home,
        None,
        &[
            "ingest",
            "--config",
            "configs/engagement.example.toml",
            "--file",
            spec.to_str().unwrap(),
        ],
    );
    assert!(
        explicit.status.success(),
        "explicit example config should work: {}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    assert!(decoy.exists());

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
