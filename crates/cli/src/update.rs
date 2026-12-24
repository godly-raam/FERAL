use std::io::Write;
use std::path::Path;
use std::time::Duration;

use feral_core::FeralError;
use semver::Version;
use serde_json::Value;

const RELEASE_SCHEMA_VERSION: &str = "feral.release.v1";
const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/godly-raam/FERAL/releases/latest/download/feral-release.json";
const RELEASE_PUBLIC_KEY_HEX: &str =
    "04c1642193c261b225beba4c9c2e00f5567eddbe9de5651e74a2becc93f72257";

struct ReleaseAsset {
    target: String,
    name: String,
    url: String,
    sha256: String,
}

fn env_first(names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    })
}

fn validate_https_url(raw: &str, label: &str) -> Result<url::Url, FeralError> {
    let parsed = url::Url::parse(raw)
        .map_err(|err| FeralError::Config(format!("invalid {label}: {err}")))?;
    if parsed.scheme() != "https" {
        return Err(FeralError::Config(format!("{label} must use HTTPS: {raw}")));
    }
    if parsed.host_str().is_none() {
        return Err(FeralError::Config(format!("{label} has no host: {raw}")));
    }
    Ok(parsed)
}

fn describe_error(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

fn http_client() -> Result<reqwest::Client, FeralError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(60));
    if let Some(path) = env_first(&["FERAL_UPDATE_CA_CERT"]) {
        let pem = std::fs::read(&path).map_err(|err| {
            FeralError::Config(format!("cannot read update CA certificate {path}: {err}"))
        })?;
        let certificate = reqwest::Certificate::from_pem(&pem).map_err(|err| {
            FeralError::Config(format!("invalid update CA certificate {path}: {err}"))
        })?;
        builder = builder.add_root_certificate(certificate);
    }
    builder.build().map_err(|err| {
        FeralError::Config(format!(
            "cannot build update HTTP client: {}",
            describe_error(&err)
        ))
    })
}

async fn fetch_bytes(
    client: &reqwest::Client,
    url: &str,
    label: &str,
) -> Result<Vec<u8>, FeralError> {
    let response = client.get(url).send().await.map_err(|err| {
        FeralError::Config(format!("failed to fetch {label}: {}", describe_error(&err)))
    })?;
    if !response.status().is_success() {
        return Err(FeralError::Config(format!(
            "failed to fetch {label}: HTTP {}",
            response.status()
        )));
    }
    let bytes = response.bytes().await.map_err(|err| {
        FeralError::Config(format!("failed to read {label}: {}", describe_error(&err)))
    })?;
    Ok(bytes.to_vec())
}

fn parse_semver(raw: &str) -> Result<Version, FeralError> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
    Version::parse(stripped).map_err(|err| {
        FeralError::Config(format!(
            "release manifest has invalid SemVer '{raw}': {err}"
        ))
    })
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

fn valid_asset_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

fn release_asset(target: &str, item: &Value) -> Result<ReleaseAsset, FeralError> {
    let name = item
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| FeralError::Config(format!("release asset for {target} has no name")))?;
    let url = item
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| FeralError::Config(format!("release asset for {target} has no url")))?;
    let sha256 = item
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| FeralError::Config(format!("release asset for {target} has no sha256")))?;
    if !valid_asset_name(name) {
        return Err(FeralError::Config(format!(
            "release asset for {target} has an unsafe name"
        )));
    }
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(FeralError::Config(format!(
            "release asset for {target} has an invalid sha256"
        )));
    }
    Ok(ReleaseAsset {
        target: target.to_string(),
        name: name.to_string(),
        url: url.to_string(),
        sha256: sha256.to_string(),
    })
}

fn manifest_assets(manifest: &Value) -> Result<Vec<ReleaseAsset>, FeralError> {
    let value = manifest
        .get("assets")
        .or_else(|| manifest.get("targets"))
        .ok_or_else(|| FeralError::Config("release manifest has no assets".to_string()))?;
    if let Some(items) = value.as_array() {
        return items
            .iter()
            .map(|item| {
                let target = item
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FeralError::Config("release asset has no target".to_string()))?;
                release_asset(target, item)
            })
            .collect();
    }
    if let Some(map) = value.as_object() {
        return map
            .iter()
            .map(|(target, item)| release_asset(target, item))
            .collect();
    }
    Err(FeralError::Config(
        "release manifest assets must be an array or object".to_string(),
    ))
}

fn cannot_write(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(1) | Some(13) | Some(30))
}

fn print_manual(target: &Path, asset: &ReleaseAsset, remote: &Version, current: &Version) {
    println!("update available: feral {remote} (installed {current})");
    println!("install directory is not writable: {}", target.display());
    println!("download: {}", asset.url);
    println!("expected sha256: {}", asset.sha256);
    println!("manual install:");
    println!("  tar -xzf {} feral", asset.name);
    println!("  install -m 0755 feral {}", target.display());
}

fn replace_executable(
    target: &Path,
    bytes: &[u8],
    asset: &ReleaseAsset,
    remote: &Version,
    current: &Version,
) -> Result<(), FeralError> {
    let existing_permissions = std::fs::metadata(target)
        .ok()
        .map(|metadata| metadata.permissions());
    let parent = target.parent().ok_or_else(|| {
        FeralError::Config(format!(
            "cannot determine install directory for {}",
            target.display()
        ))
    })?;
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("feral");
    let temp_path = parent.join(format!(".{file_name}.update-{}", uuid::Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o755);
    }
    let mut file = match options.open(&temp_path) {
        Ok(file) => file,
        Err(err) if cannot_write(&err) => {
            print_manual(target, asset, remote, current);
            return Ok(());
        }
        Err(err) => return Err(FeralError::Io(err)),
    };
    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = std::fs::remove_file(&temp_path);
        if cannot_write(&err) {
            print_manual(target, asset, remote, current);
            return Ok(());
        }
        return Err(FeralError::Io(err));
    }
    drop(file);
    if let Some(permissions) = existing_permissions {
        if let Err(err) = std::fs::set_permissions(&temp_path, permissions) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(FeralError::Io(err));
        }
    }
    if let Err(err) = std::fs::rename(&temp_path, target) {
        let _ = std::fs::remove_file(&temp_path);
        if cannot_write(&err) {
            print_manual(target, asset, remote, current);
            return Ok(());
        }
        return Err(FeralError::Io(err));
    }
    println!("updated: feral {current} -> {remote}");
    println!("installed: {}", target.display());
    Ok(())
}

fn install_archive(
    archive: &[u8],
    asset: &ReleaseAsset,
    remote: &Version,
    current: &Version,
) -> Result<(), FeralError> {
    let target = std::env::current_exe()
        .map_err(|err| FeralError::Config(format!("cannot locate current feral binary: {err}")))?;
    let temp_root = std::env::temp_dir().join(format!("feral-update-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_root)?;
    let result = install_archive_inner(archive, asset, remote, current, &target, &temp_root);
    let _ = std::fs::remove_dir_all(&temp_root);
    result
}

fn install_archive_inner(
    archive: &[u8],
    asset: &ReleaseAsset,
    remote: &Version,
    current: &Version,
    target: &Path,
    temp_root: &Path,
) -> Result<(), FeralError> {
    let archive_path = temp_root.join("archive.tar.gz");
    std::fs::write(&archive_path, archive)?;
    let extract_dir = temp_root.join("extract");
    std::fs::create_dir_all(&extract_dir)?;
    let status = std::process::Command::new("tar")
        .args(["-xzf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(&extract_dir)
        .arg("feral")
        .status()
        .map_err(|err| FeralError::Config(format!("cannot run tar: {err}")))?;
    if !status.success() {
        return Err(FeralError::Config(
            "release archive does not contain a valid feral binary".to_string(),
        ));
    }
    let extracted = extract_dir.join("feral");
    let metadata = std::fs::symlink_metadata(&extracted)
        .map_err(|err| FeralError::Config(format!("release archive has no feral binary: {err}")))?;
    if !metadata.file_type().is_file() {
        return Err(FeralError::Config(
            "release archive feral entry is not a regular file".to_string(),
        ));
    }
    let bytes = std::fs::read(&extracted)?;
    replace_executable(target, &bytes, asset, remote, current)
}

pub async fn run(
    check: bool,
    manifest_url: Option<&str>,
    pubkey: Option<&str>,
) -> Result<(), FeralError> {
    let manifest_url = manifest_url
        .map(str::to_string)
        .or_else(|| env_first(&["FERAL_UPDATE_MANIFEST_URL", "FERAL_UPDATE_URL"]))
        .unwrap_or_else(|| DEFAULT_MANIFEST_URL.to_string());
    let manifest_url = validate_https_url(&manifest_url, "release manifest URL")?;
    let public_key_hex = pubkey
        .map(str::to_string)
        .or_else(|| env_first(&["FERAL_UPDATE_PUBKEY", "FERAL_RELEASE_PUBKEY"]))
        .unwrap_or_else(|| RELEASE_PUBLIC_KEY_HEX.to_string());
    let client = http_client()?;
    let manifest_bytes = fetch_bytes(&client, manifest_url.as_str(), "release manifest").await?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|err| FeralError::Config(format!("invalid release manifest JSON: {err}")))?;
    let envelope =
        feral_core::receipt::verify_bundle_with_public_key_hex(&manifest, &public_key_hex)?;
    let schema = manifest
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| FeralError::Config("release manifest has no schema_version".to_string()))?;
    if schema != RELEASE_SCHEMA_VERSION {
        return Err(FeralError::Config(format!(
            "unsupported release manifest schema_version '{schema}'"
        )));
    }
    let remote_raw = manifest
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| FeralError::Config("release manifest has no version".to_string()))?;
    let remote = parse_semver(remote_raw)?;
    let current = Version::parse(env!("CARGO_PKG_VERSION"))
        .map_err(|err| FeralError::Config(format!("invalid installed version: {err}")))?;
    if remote < current {
        return Err(FeralError::Config(format!(
            "update downgrade rejected: release {remote} is older than installed {current}"
        )));
    }
    let target = current_target().ok_or_else(|| {
        FeralError::Config("feral update supports Linux x86_64 and aarch64 only".to_string())
    })?;
    let assets = manifest_assets(&manifest)?;
    let asset = assets
        .into_iter()
        .find(|item| item.target == target)
        .ok_or_else(|| {
            FeralError::Config(format!(
                "release manifest has no Linux asset for target {target}"
            ))
        })?;
    validate_https_url(&asset.url, "release asset URL")?;
    let archive = fetch_bytes(&client, &asset.url, "release archive").await?;
    let actual_sha256 = feral_core::receipt::sha256_hex(&archive);
    if !actual_sha256.eq_ignore_ascii_case(&asset.sha256) {
        return Err(FeralError::Config(format!(
            "release archive checksum mismatch for {}: expected {}, got {}",
            asset.name, asset.sha256, actual_sha256
        )));
    }
    if remote == current {
        println!("feral {current} is up to date");
        return Ok(());
    }
    if check {
        println!("update available: feral {remote} (installed {current})");
        println!("target: {target}");
        println!("asset: {}", asset.name);
        println!("sha256: {actual_sha256}");
        println!("signature: verified ed25519 ({})", envelope.pubkey_sha256);
        println!("run `feral update` to install");
        return Ok(());
    }
    install_archive(&archive, &asset, &remote, &current)
}
