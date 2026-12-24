use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=FERAL_GIT_COMMIT");
    println!("cargo:rerun-if-env-changed=FERAL_BUILD_ID");
    if std::env::var_os("FERAL_GIT_COMMIT").is_none() {
        if let Ok(output) = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
        {
            if output.status.success() {
                let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !commit.is_empty() {
                    println!("cargo:rustc-env=FERAL_GIT_COMMIT={commit}");
                }
            }
        }
    }
    if std::env::var_os("FERAL_BUILD_ID").is_none() {
        println!(
            "cargo:rustc-env=FERAL_BUILD_ID=feral-{}",
            env!("CARGO_PKG_VERSION")
        );
    }
}
