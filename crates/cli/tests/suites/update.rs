use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use uuid::Uuid;

fn python() -> Option<&'static str> {
    ["python3", "python"]
        .into_iter()
        .find(|name| Command::new(name).arg("--version").output().is_ok())
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn tar_available() -> bool {
    Command::new("tar")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn current_target() -> Option<&'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some("x86_64-unknown-linux-gnu")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Some("aarch64-unknown-linux-gnu")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64")
    )))]
    {
        None
    }
}

fn output_text(output: &std::process::Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

struct Fixture {
    root: PathBuf,
    server_dir: PathBuf,
    ca_cert: PathBuf,
    private_key: PathBuf,
    pubkey_hex: String,
    base_url: String,
    child: Child,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new() -> Option<Self> {
        let python = python()?;
        if !openssl_available() || !tar_available() {
            return None;
        }
        let root = std::env::temp_dir().join(format!("feral-update-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).ok()?;
        let server_dir = root.join("server");
        std::fs::create_dir_all(&server_dir).ok()?;
        let ca_cert = root.join("ca.pem");
        let ca_key = root.join("ca.key");
        let ca_status = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
            .arg(&ca_key)
            .arg("-out")
            .arg(&ca_cert)
            .args([
                "-days",
                "1",
                "-subj",
                "/CN=FERAL Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !ca_status.success() {
            let _ = std::fs::remove_dir_all(&root);
            return None;
        }
        let leaf_cert = root.join("server.pem");
        let tls_key = root.join("tls.key");
        let csr = root.join("server.csr");
        let csr_status = Command::new("openssl")
            .args(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout"])
            .arg(&tls_key)
            .arg("-out")
            .arg(&csr)
            .args(["-subj", "/CN=localhost"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !csr_status.success() {
            let _ = std::fs::remove_dir_all(&root);
            return None;
        }
        let ext = root.join("server.ext");
        std::fs::write(
            &ext,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        )
        .ok()?;
        let sign_status = Command::new("openssl")
            .args(["x509", "-req", "-in"])
            .arg(&csr)
            .arg("-CA")
            .arg(&ca_cert)
            .arg("-CAkey")
            .arg(&ca_key)
            .arg("-CAcreateserial")
            .arg("-out")
            .arg(&leaf_cert)
            .args(["-days", "1", "-sha256", "-extfile"])
            .arg(&ext)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !sign_status.success() {
            let _ = std::fs::remove_dir_all(&root);
            return None;
        }
        let keys = root.join("keys");
        let keygen = Command::new(env!("CARGO_BIN_EXE_feral"))
            .args(["keygen", "--out"])
            .arg(&keys)
            .output()
            .ok()?;
        if !keygen.status.success() {
            let _ = std::fs::remove_dir_all(&root);
            return None;
        }
        let private_key = keys.join("feral.key");
        let pubkey_hex = std::fs::read_to_string(keys.join("feral.pub"))
            .ok()?
            .trim()
            .to_string();
        let script = root.join("server.py");
        std::fs::write(
            &script,
            r#"import http.server, ssl, sys
root, cert, key = sys.argv[1], sys.argv[2], sys.argv[3]
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=root, **kwargs)
    def log_message(self, *args):
        pass
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(httpd.server_address[1], flush=True)
httpd.serve_forever()
"#,
        )
        .ok()?;
        let mut child = Command::new(python)
            .arg(&script)
            .arg(&server_dir)
            .arg(&leaf_cert)
            .arg(&tls_key)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdout = child.stdout.take()?;
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = sender.send(line);
        });
        let line = receiver.recv_timeout(Duration::from_secs(10)).ok()?;
        let port: u16 = line.trim().parse().ok()?;
        let base_url = format!("https://127.0.0.1:{port}");
        Some(Self {
            root,
            server_dir,
            ca_cert,
            private_key,
            pubkey_hex,
            base_url,
            child,
        })
    }

    fn manifest_url(&self) -> String {
        format!("{}/feral-release.json", self.base_url)
    }

    fn archive_url(&self, name: &str) -> String {
        format!("{}/{name}", self.base_url)
    }

    fn sign_manifest(&self, manifest: &Value) -> Value {
        let unsigned = self.root.join("unsigned-manifest.json");
        let out = self.server_dir.join("feral-release.json");
        std::fs::write(
            &unsigned,
            serde_json::to_vec_pretty(manifest).expect("manifest json"),
        )
        .expect("unsigned manifest");
        let output = Command::new(env!("CARGO_BIN_EXE_feral"))
            .args(["attest", "sign", "--in"])
            .arg(&unsigned)
            .arg("--key")
            .arg(&self.private_key)
            .arg("--out")
            .arg(&out)
            .output()
            .expect("sign manifest");
        assert!(
            output.status.success(),
            "manifest signing failed: {}",
            output_text(&output)
        );
        serde_json::from_str(&std::fs::read_to_string(&out).expect("signed manifest"))
            .expect("signed manifest json")
    }

    fn publish_raw_manifest(&self, manifest: &Value) {
        let out = self.server_dir.join("feral-release.json");
        std::fs::write(
            &out,
            serde_json::to_vec_pretty(manifest).expect("manifest json"),
        )
        .expect("write manifest");
    }

    fn publish_archive(&self, name: &str, feral_bytes: &[u8]) -> String {
        let content_dir = self.root.join(format!("content-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&content_dir).expect("content dir");
        std::fs::write(content_dir.join("feral"), feral_bytes).expect("write feral");
        let archive = self.server_dir.join(name);
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .arg("-C")
            .arg(&content_dir)
            .arg("feral")
            .status()
            .expect("tar");
        assert!(status.success(), "tar failed");
        let bytes = std::fs::read(&archive).expect("archive bytes");
        feral_core::receipt::sha256_hex(&bytes)
    }

    fn manifest(
        &self,
        version: &str,
        target: &str,
        asset_name: &str,
        sha256: &str,
        asset_url: Option<String>,
    ) -> Value {
        json!({
            "schema_version": "feral.release.v1",
            "version": version,
            "tag": format!("v{version}"),
            "assets": [{
                "target": target,
                "name": asset_name,
                "url": asset_url.unwrap_or_else(|| self.archive_url(asset_name)),
                "sha256": sha256,
            }],
        })
    }

    fn run(&self, binary: &Path, args: &[&str], manifest_url: &str) -> std::process::Output {
        Command::new(binary)
            .args(args)
            .env("FERAL_UPDATE_CA_CERT", &self.ca_cert)
            .env("FERAL_UPDATE_PUBKEY", &self.pubkey_hex)
            .env("FERAL_UPDATE_MANIFEST_URL", manifest_url)
            .env_remove("FERAL_UPDATE_URL")
            .env_remove("FERAL_RELEASE_PUBKEY")
            .output()
            .expect("run feral update")
    }
}

#[test]
fn update_rejects_signature_checksum_downgrade_unsigned_and_http() {
    let Some(fixture) = Fixture::new() else {
        eprintln!("skipping update rejection test: python3, openssl or tar is unavailable");
        return;
    };
    let Some(target) = current_target() else {
        eprintln!("skipping update rejection test: unsupported host target");
        return;
    };
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_feral"));
    let manifest_url = fixture.manifest_url();
    let archive_name = format!("feral-{target}-v9.9.9.tar.gz");
    let archive_sha = fixture.publish_archive(&archive_name, b"new feral binary");

    let valid = fixture.manifest("9.9.9", target, &archive_name, &archive_sha, None);
    let signed = fixture.sign_manifest(&valid);

    let mut wrong_signature = signed.clone();
    let signature = wrong_signature["signature"]["sig_b64"]
        .as_str()
        .expect("sig")
        .to_string();
    let mut chars: Vec<char> = signature.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    wrong_signature["signature"]["sig_b64"] = json!(chars.into_iter().collect::<String>());
    fixture.publish_raw_manifest(&wrong_signature);
    let output = fixture.run(&binary, &["update", "--check"], &manifest_url);
    assert!(
        !output.status.success(),
        "tampered signature must fail: {}",
        output_text(&output)
    );
    assert!(
        output_text(&output)
            .to_ascii_lowercase()
            .contains("signature"),
        "unexpected error: {}",
        output_text(&output)
    );

    let mut unsigned = valid.clone();
    if let Some(object) = unsigned.as_object_mut() {
        object.remove("signature");
    }
    fixture.publish_raw_manifest(&unsigned);
    let output = fixture.run(&binary, &["update", "--check"], &manifest_url);
    assert!(
        !output.status.success(),
        "unsigned manifest must fail: {}",
        output_text(&output)
    );

    let bad_checksum = fixture.manifest("9.9.9", target, &archive_name, &"0".repeat(64), None);
    fixture.sign_manifest(&bad_checksum);
    let output = fixture.run(&binary, &["update", "--check"], &manifest_url);
    assert!(
        !output.status.success(),
        "checksum mismatch must fail: {}",
        output_text(&output)
    );
    assert!(
        output_text(&output).contains("checksum mismatch"),
        "unexpected error: {}",
        output_text(&output)
    );

    let downgrade = fixture.manifest("0.0.1", target, &archive_name, &archive_sha, None);
    fixture.sign_manifest(&downgrade);
    let output = fixture.run(&binary, &["update", "--check"], &manifest_url);
    assert!(
        !output.status.success(),
        "downgrade must fail: {}",
        output_text(&output)
    );
    assert!(
        output_text(&output).contains("downgrade"),
        "unexpected error: {}",
        output_text(&output)
    );

    let insecure_url = format!(
        "http://{}/feral-release.json",
        fixture.base_url.trim_start_matches("https://")
    );
    let output = fixture.run(&binary, &["update", "--check"], &insecure_url);
    assert!(
        !output.status.success(),
        "non-HTTPS manifest URL must fail: {}",
        output_text(&output)
    );
    assert!(
        output_text(&output).contains("HTTPS"),
        "{}",
        output_text(&output)
    );

    let insecure_asset = fixture.manifest(
        "9.9.9",
        target,
        &archive_name,
        &archive_sha,
        Some(format!(
            "http://{}/{}",
            fixture.base_url.trim_start_matches("https://"),
            archive_name
        )),
    );
    fixture.sign_manifest(&insecure_asset);
    let output = fixture.run(&binary, &["update", "--check"], &manifest_url);
    assert!(
        !output.status.success(),
        "non-HTTPS asset URL must fail: {}",
        output_text(&output)
    );
    assert!(
        output_text(&output).contains("HTTPS"),
        "{}",
        output_text(&output)
    );
}

#[test]
fn update_accepts_signed_linux_artifact_and_replaces_binary_atomically() {
    let Some(fixture) = Fixture::new() else {
        eprintln!("skipping update acceptance test: python3, openssl or tar is unavailable");
        return;
    };
    let Some(target) = current_target() else {
        eprintln!("skipping update acceptance test: unsupported host target");
        return;
    };
    let manifest_url = fixture.manifest_url();
    let archive_name = format!("feral-{target}-v9.9.9.tar.gz");
    let replacement = b"#!/bin/sh\necho updated feral\n";
    let archive_sha = fixture.publish_archive(&archive_name, replacement);
    let manifest = fixture.manifest("9.9.9", target, &archive_name, &archive_sha, None);
    fixture.sign_manifest(&manifest);

    let bin_dir = fixture.root.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("bin dir");
    let installed = bin_dir.join("feral");
    let original = PathBuf::from(env!("CARGO_BIN_EXE_feral"));
    std::fs::copy(&original, &installed).expect("copy feral");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755))
            .expect("chmod feral");
    }
    let original_bytes = std::fs::read(&installed).expect("original bytes");

    let check = fixture.run(&installed, &["update", "--check"], &manifest_url);
    assert!(
        check.status.success(),
        "update --check failed: {}",
        output_text(&check)
    );
    let check_text = output_text(&check);
    assert!(
        check_text.contains("update available: feral 9.9.9"),
        "{check_text}"
    );
    assert!(check_text.contains(target), "{check_text}");
    assert_eq!(
        std::fs::read(&installed).expect("unchanged bytes"),
        original_bytes,
        "--check must not modify the binary"
    );

    let update = fixture.run(&installed, &["update"], &manifest_url);
    assert!(
        update.status.success(),
        "update failed: {}",
        output_text(&update)
    );
    assert!(
        output_text(&update).contains("updated: feral"),
        "{}",
        output_text(&update)
    );
    assert_eq!(
        std::fs::read(&installed).expect("updated bytes"),
        replacement,
        "binary was not replaced with the verified release artifact"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&installed)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "replacement mode was {mode:o}");
    }
    let leftovers: Vec<String> = std::fs::read_dir(&bin_dir)
        .expect("read bin dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name != "feral")
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files left behind: {leftovers:?}"
    );
}
