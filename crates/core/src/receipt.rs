use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::FeralError;

pub const SIGNING_ALG: &str = "ed25519";
const BASE64_STANDARD: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeralBuildMetadata {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelope {
    pub alg: String,
    pub pubkey_sha256: String,
    pub canonical_sha256: String,
    pub sig_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosign_bundle: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BenignRegressionStatus {
    pub status: String,
    pub checked: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_id: Option<String>,
}

impl Default for BenignRegressionStatus {
    fn default() -> Self {
        Self {
            status: "not_run".to_string(),
            checked: 0,
            proof_id: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GeneratedKeyPaths {
    pub private_key: PathBuf,
    pub public_key: PathBuf,
    pub pubkey_sha256: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn canonical_json(value: &Value) -> Result<String, FeralError> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(flag) => Ok(flag.to_string()),
        Value::Number(number) => serde_json::to_string(number)
            .map_err(|err| FeralError::Config(format!("canonical json: {err}"))),
        Value::String(text) => serde_json::to_string(text)
            .map_err(|err| FeralError::Config(format!("canonical json: {err}"))),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item)?);
            }
            out.push(']');
            Ok(out)
        }
        Value::Object(object) => {
            let mut sorted: BTreeMap<&str, &Value> = BTreeMap::new();
            for (key, item) in object {
                sorted.insert(key.as_str(), item);
            }
            let mut out = String::from("{");
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let key = serde_json::to_string(key)
                    .map_err(|err| FeralError::Config(format!("canonical json: {err}")))?;
                out.push_str(&key);
                out.push(':');
                out.push_str(&canonical_json(item)?);
            }
            out.push('}');
            Ok(out)
        }
    }
}

pub fn canonical_sha256(value: &Value) -> Result<String, FeralError> {
    Ok(sha256_hex(canonical_json(value)?.as_bytes()))
}

pub fn build_metadata() -> FeralBuildMetadata {
    FeralBuildMetadata {
        version: env!("CARGO_PKG_VERSION").to_string(),
        git_commit: option_env!("FERAL_GIT_COMMIT")
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        build_id: option_env!("FERAL_BUILD_ID")
            .filter(|value| !value.is_empty())
            .map(str::to_string),
    }
}

fn build_metadata_value() -> Value {
    serde_json::to_value(build_metadata()).unwrap_or(Value::Null)
}

pub fn origin_of(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    match url::Url::parse(trimmed) {
        Ok(url) => {
            let origin = url.origin().ascii_serialization();
            if origin == "null" {
                Some(trimmed.to_string())
            } else {
                Some(origin)
            }
        }
        Err(_) => Some(trimmed.to_string()),
    }
}

pub fn public_key_fingerprint(public_key: &[u8; 32]) -> String {
    sha256_hex(public_key)
}

fn strip_signature(bundle: &Value) -> Result<Value, FeralError> {
    let object = bundle.as_object().ok_or_else(|| {
        FeralError::Config("bundle must be a JSON object with a signature field".to_string())
    })?;
    let mut stripped = object.clone();
    stripped.remove("signature");
    Ok(Value::Object(stripped))
}

fn target_origin_value(body: &Map<String, Value>) -> Value {
    if let Some(value) = body.get("target_origin") {
        return value.clone();
    }
    if let Some(target) = body.get("target").and_then(Value::as_str) {
        if let Some(origin) = origin_of(target) {
            return Value::String(origin);
        }
    }
    if let Some(items) = body.get("proof_digests").and_then(Value::as_array) {
        for item in items {
            if let Some(target) = item.get("target").and_then(Value::as_str) {
                if let Some(origin) = origin_of(target) {
                    return Value::String(origin);
                }
            }
        }
    }
    Value::Null
}

fn request_response_hashes(body: &Map<String, Value>) -> Value {
    if let Some(Value::Array(items)) = body.get("request_response_hashes") {
        return Value::Array(items.clone());
    }
    if let Some(Value::Array(items)) = body.get("proof_digests") {
        let mut rows: Vec<Value> = items
            .iter()
            .map(|item| {
                let proof_id = item.get("proof_id").cloned().unwrap_or(Value::Null);
                let request = item
                    .get("request_sha256")
                    .or_else(|| item.get("request_hash"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let response = item
                    .get("response_sha256")
                    .or_else(|| item.get("response_hash"))
                    .or_else(|| item.get("evidence_sha256"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let verdict = item.get("verdict").cloned().unwrap_or(Value::Null);
                json!({
                    "proof_id": proof_id,
                    "request_sha256": request,
                    "response_sha256": response,
                    "verdict": verdict,
                })
            })
            .collect();
        rows.sort_by(|left, right| {
            let left_key = (
                left["proof_id"].as_str().unwrap_or_default(),
                left["verdict"].as_str().unwrap_or_default(),
            );
            let right_key = (
                right["proof_id"].as_str().unwrap_or_default(),
                right["verdict"].as_str().unwrap_or_default(),
            );
            left_key.cmp(&right_key)
        });
        return Value::Array(rows);
    }
    if let Some(evidence) = body.get("evidence").and_then(Value::as_str) {
        let request = body
            .get("request_sha256")
            .cloned()
            .or_else(|| {
                body.get("curl")
                    .and_then(Value::as_str)
                    .map(|curl| Value::String(sha256_hex(curl.as_bytes())))
            })
            .unwrap_or(Value::Null);
        let response = body
            .get("response_sha256")
            .cloned()
            .unwrap_or_else(|| Value::String(sha256_hex(evidence.as_bytes())));
        let verdict = body
            .get("verdict")
            .or_else(|| body.get("kind"))
            .cloned()
            .unwrap_or(Value::Null);
        return json!([{
            "proof_id": body.get("proof_id").cloned().unwrap_or(Value::Null),
            "request_sha256": request,
            "response_sha256": response,
            "verdict": verdict,
        }]);
    }
    Value::Array(Vec::new())
}

pub fn signing_payload(bundle: &Value, key_fingerprint: &str) -> Result<Value, FeralError> {
    let stripped = strip_signature(bundle)?;
    let body = stripped.as_object().ok_or_else(|| {
        FeralError::Config("bundle must be a JSON object with a signature field".to_string())
    })?;
    let feral = body
        .get("feral")
        .cloned()
        .unwrap_or_else(build_metadata_value);
    let scope_sha256 = body
        .get("engagement_manifest_sha256")
        .or_else(|| body.get("engagement_scope_sha256"))
        .or_else(|| body.get("scope_sha256"))
        .cloned()
        .unwrap_or(Value::Null);
    let proof_verdict = body
        .get("proof_verdict")
        .or_else(|| body.get("verdict"))
        .or_else(|| body.get("verdict_summary"))
        .or_else(|| body.get("kind"))
        .cloned()
        .unwrap_or(Value::Null);
    let timestamp = body
        .get("timestamp")
        .or_else(|| body.get("generated_at"))
        .or_else(|| body.get("created_at"))
        .cloned()
        .unwrap_or(Value::Null);
    let benign_regression = body
        .get("benign_regression")
        .cloned()
        .unwrap_or(Value::Null);
    Ok(json!({
        "feral": feral,
        "target_origin": target_origin_value(body),
        "engagement_scope_sha256": scope_sha256,
        "request_response_hashes": request_response_hashes(body),
        "proof_verdict": proof_verdict,
        "benign_regression": benign_regression,
        "timestamp": timestamp,
        "key_fingerprint": key_fingerprint,
        "bundle": stripped,
    }))
}

pub fn sign_bundle_with_key(bundle: &Value, key: &SigningKey) -> Result<Value, FeralError> {
    let mut stripped = strip_signature(bundle)?;
    if let Some(object) = stripped.as_object_mut() {
        if !object.contains_key("feral") {
            object.insert("feral".to_string(), build_metadata_value());
        }
    }
    let public_bytes = key.verifying_key().to_bytes();
    let fingerprint = public_key_fingerprint(&public_bytes);
    let payload = signing_payload(&stripped, &fingerprint)?;
    let canonical = canonical_json(&payload)?;
    let canonical_sha256 = sha256_hex(canonical.as_bytes());
    let signature = key
        .try_sign(canonical.as_bytes())
        .map_err(|err| FeralError::Config(format!("ed25519 signing failed: {err}")))?;
    let envelope = SignatureEnvelope {
        alg: SIGNING_ALG.to_string(),
        pubkey_sha256: fingerprint,
        canonical_sha256,
        sig_b64: BASE64_STANDARD.encode(signature.to_bytes()),
        cosign_bundle: None,
    };
    let mut signed = stripped;
    let object = signed.as_object_mut().ok_or_else(|| {
        FeralError::Config("bundle must be a JSON object with a signature field".to_string())
    })?;
    object.insert(
        "signature".to_string(),
        serde_json::to_value(envelope)
            .map_err(|err| FeralError::Config(format!("signature envelope json: {err}")))?,
    );
    Ok(signed)
}

fn invalid_signature(reason: impl Into<String>) -> FeralError {
    FeralError::Config(format!("signature verification failed: {}", reason.into()))
}

pub fn verify_bundle_with_key(
    bundle: &Value,
    public_key: &VerifyingKey,
) -> Result<SignatureEnvelope, FeralError> {
    let object = bundle
        .as_object()
        .ok_or_else(|| invalid_signature("bundle is not a JSON object"))?;
    let raw_signature = object
        .get("signature")
        .ok_or_else(|| invalid_signature("bundle has no signature envelope"))?;
    let envelope: SignatureEnvelope = serde_json::from_value(raw_signature.clone())
        .map_err(|err| invalid_signature(format!("invalid signature envelope: {err}")))?;
    if envelope.alg != SIGNING_ALG {
        return Err(invalid_signature(format!(
            "unsupported signature algorithm '{}'",
            envelope.alg
        )));
    }
    let public_bytes = public_key.to_bytes();
    let expected_fingerprint = public_key_fingerprint(&public_bytes);
    if envelope.pubkey_sha256 != expected_fingerprint {
        return Err(invalid_signature(
            "signature key fingerprint does not match the supplied public key",
        ));
    }
    let stripped = strip_signature(bundle)?;
    let payload = signing_payload(&stripped, &expected_fingerprint)?;
    let canonical = canonical_json(&payload)?;
    let expected_digest = sha256_hex(canonical.as_bytes());
    if envelope.canonical_sha256 != expected_digest {
        return Err(invalid_signature(
            "canonical digest does not match the signed payload",
        ));
    }
    let signature_bytes = BASE64_STANDARD
        .decode(envelope.sig_b64.as_bytes())
        .map_err(|err| invalid_signature(format!("signature is not valid base64: {err}")))?;
    if signature_bytes.len() != 64 {
        return Err(invalid_signature(format!(
            "ed25519 signature must be 64 bytes, got {}",
            signature_bytes.len()
        )));
    }
    let signature = Signature::try_from(signature_bytes.as_slice())
        .map_err(|err| invalid_signature(format!("invalid ed25519 signature: {err}")))?;
    public_key
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|_| invalid_signature("ed25519 signature does not match the bundle"))?;
    Ok(envelope)
}

pub fn sign_raw_with_key(bytes: &[u8], key: &SigningKey) -> Result<[u8; 64], FeralError> {
    let signature = key
        .try_sign(bytes)
        .map_err(|err| FeralError::Config(format!("ed25519 signing failed: {err}")))?;
    Ok(signature.to_bytes())
}

pub fn sign_raw(bytes: &[u8], private_key_path: &Path) -> Result<[u8; 64], FeralError> {
    let seed = load_private_key(private_key_path)?;
    let key = SigningKey::from_bytes(&seed);
    sign_raw_with_key(bytes, &key)
}

pub fn verify_raw_with_key(
    bytes: &[u8],
    signature: &[u8],
    public_key: &VerifyingKey,
) -> Result<(), FeralError> {
    if signature.len() != 64 {
        return Err(invalid_signature(format!(
            "ed25519 signature must be 64 bytes, got {}",
            signature.len()
        )));
    }
    let signature = Signature::try_from(signature)
        .map_err(|err| invalid_signature(format!("invalid ed25519 signature: {err}")))?;
    public_key
        .verify_strict(bytes, &signature)
        .map_err(|_| invalid_signature("ed25519 signature does not match the data"))
}

pub fn public_key_from_hex(public_key_hex: &str) -> Result<VerifyingKey, FeralError> {
    let bytes = decode_hex_32_text(public_key_hex.trim(), "public key")?;
    let raw = *bytes;
    VerifyingKey::from_bytes(&raw)
        .map_err(|err| invalid_signature(format!("invalid public key: {err}")))
}

pub fn verify_bundle_with_public_key_hex(
    bundle: &Value,
    public_key_hex: &str,
) -> Result<SignatureEnvelope, FeralError> {
    let public_key = public_key_from_hex(public_key_hex)?;
    verify_bundle_with_key(bundle, &public_key)
}

pub fn verify_raw_with_public_key_hex(
    bytes: &[u8],
    signature: &[u8],
    public_key_hex: &str,
) -> Result<(), FeralError> {
    let public_key = public_key_from_hex(public_key_hex)?;
    verify_raw_with_key(bytes, signature, &public_key)
}

pub fn set_cosign_bundle(signed: &mut Value, cosign_bundle: Value) -> Result<(), FeralError> {
    let signature = signed
        .get_mut("signature")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| FeralError::Config("signed bundle has no signature envelope".to_string()))?;
    signature.insert("cosign_bundle".to_string(), cosign_bundle);
    Ok(())
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_32_text(raw: &str, context: &str) -> Result<Zeroizing<[u8; 32]>, FeralError> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex.len() != 64 {
        return Err(FeralError::Config(format!(
            "invalid {context}: expected 64 hexadecimal characters"
        )));
    }
    let bytes = hex.as_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    for index in 0..32 {
        let high = hex_digit(bytes[index * 2]).ok_or_else(|| {
            FeralError::Config(format!("invalid {context}: non-hexadecimal character"))
        })?;
        let low = hex_digit(bytes[index * 2 + 1]).ok_or_else(|| {
            FeralError::Config(format!("invalid {context}: non-hexadecimal character"))
        })?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn decode_hex_32(path: &Path, label: &str) -> Result<Zeroizing<[u8; 32]>, FeralError> {
    let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|err| {
        FeralError::Config(format!("cannot read {label} key {}: {err}", path.display()))
    })?);
    let context = format!("{label} key {}", path.display());
    decode_hex_32_text(&raw, &context)
}

pub fn load_private_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, FeralError> {
    decode_hex_32(path, "private")
}

pub fn load_public_key(path: &Path) -> Result<[u8; 32], FeralError> {
    let bytes = decode_hex_32(path, "public")?;
    Ok(*bytes)
}

pub fn sign_bundle(bundle: &Value, private_key_path: &Path) -> Result<Value, FeralError> {
    let seed = load_private_key(private_key_path)?;
    let key = SigningKey::from_bytes(&seed);
    sign_bundle_with_key(bundle, &key)
}

pub fn verify_bundle(
    bundle: &Value,
    public_key_path: &Path,
) -> Result<SignatureEnvelope, FeralError> {
    let public_bytes = load_public_key(public_key_path)?;
    let public_key = VerifyingKey::from_bytes(&public_bytes)
        .map_err(|err| invalid_signature(format!("invalid public key: {err}")))?;
    verify_bundle_with_key(bundle, &public_key)
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), FeralError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|err| {
        FeralError::Config(format!(
            "cannot create private key {}: {err}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn write_public_file(path: &Path, bytes: &[u8]) -> Result<(), FeralError> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| {
            FeralError::Config(format!(
                "cannot create public key {}: {err}",
                path.display()
            ))
        })?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    Ok(())
}

pub fn generate_keypair(out_dir: &Path) -> Result<GeneratedKeyPaths, FeralError> {
    std::fs::create_dir_all(out_dir)?;
    let private_key = out_dir.join("feral.key");
    let public_key = out_dir.join("feral.pub");
    if private_key.exists() || public_key.exists() {
        return Err(FeralError::Config(format!(
            "refusing to overwrite existing key files in {}",
            out_dir.display()
        )));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut())
        .map_err(|err| FeralError::Config(format!("keygen entropy failed: {err}")))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let public_bytes = signing_key.verifying_key().to_bytes();
    let pubkey_sha256 = public_key_fingerprint(&public_bytes);
    let mut private_hex = Zeroizing::new(String::with_capacity(65));
    for byte in seed.iter() {
        write!(&mut *private_hex, "{byte:02x}")
            .map_err(|err| FeralError::Config(format!("keygen encoding failed: {err}")))?;
    }
    let mut public_hex = String::with_capacity(65);
    for byte in public_bytes.iter() {
        write!(&mut public_hex, "{byte:02x}")
            .map_err(|err| FeralError::Config(format!("keygen encoding failed: {err}")))?;
    }
    write_secret_file(&private_key, private_hex.as_bytes())?;
    write_public_file(&public_key, public_hex.as_bytes())?;
    Ok(GeneratedKeyPaths {
        private_key,
        public_key,
        pubkey_sha256,
    })
}
