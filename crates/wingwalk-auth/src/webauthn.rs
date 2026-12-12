#![forbid(unsafe_code)]

//! WebAuthn registration & assertion verification, strict COSE P-256 parsing, and atomic `0o600`
//! key-store persistence (`keys.toml`, v1 & v2 lossless compatible).

use crate::attestation::{AttestationInput, AttestationPolicy, verify_attestation};
use crate::error::{AuthError, Result};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use ciborium::Value as CborValue;
use p256::EncodedPoint;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use wingwalk_core::crypto::{ct_eq, random_hex, sha256, to_hex};
use wingwalk_protocol::AuthTier;

/// Current `keys.toml` schema version.
pub const KEYS_SCHEMA_VERSION: u32 = 2;

/// Maximum untrusted WebAuthn CBOR payload size accepted (`64 KiB`).
pub const MAX_WEBAUTHN_CBOR_BYTES: usize = 64 * 1024;

/// Maximum `keys.toml` file size loaded from disk (`1 MiB`).
const MAX_KEYS_FILE_BYTES: u64 = 1024 * 1024;

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn read_regular_file_nofollow(
    path: &Path,
    max_bytes: u64,
    require_mode_0600: bool,
    label: &str,
) -> Result<String> {
    let lmeta = fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(AuthError::PolicyViolation(format!(
            "refusing non-regular or symlinked {label}: {}",
            path.display()
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        {
            if e.raw_os_error() == Some(libc::ELOOP) {
                return AuthError::PolicyViolation(format!(
                    "refusing symlinked {label}: {}",
                    path.display()
                ));
            }
        }
        AuthError::Io(e)
    })?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(AuthError::PolicyViolation(format!(
            "refusing non-regular {label}: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if require_mode_0600 && (fmeta.permissions().mode() & 0o077) != 0 {
            return Err(AuthError::PolicyViolation(format!(
                "refusing overly permissive {label} (expected 0600): {}",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_mode_0600;
    if fmeta.len() > max_bytes {
        return Err(AuthError::PolicyViolation(format!(
            "{label} `{}` exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let mut buf = Vec::with_capacity((fmeta.len() as usize).min(64 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(AuthError::PolicyViolation(format!(
            "{label} `{}` exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| AuthError::Config(format!("invalid UTF-8 in {label}: {e}")))
}

/// Cryptographic action bound into every WebAuthn assertion challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionIntent {
    SessionUnlock,
    Gate1Approve,
    Gate2Deploy,
    Gate1Revert,
    EnrollKey,
}

impl ActionIntent {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionUnlock => "session:unlock",
            Self::Gate1Approve => "gate1:approve",
            Self::Gate2Deploy => "gate2:deploy",
            Self::Gate1Revert => "gate1:revert",
            Self::EnrollKey => "enroll:key",
        }
    }

    /// Parses an intent from JSON / wire name (`"session:unlock"` / `"session_unlock"` / etc.).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "session:unlock" | "session_unlock" => Ok(Self::SessionUnlock),
            "gate1:approve" | "gate1_approve" | "approve_diff" => Ok(Self::Gate1Approve),
            "gate2:deploy" | "gate2_deploy" | "deploy" => Ok(Self::Gate2Deploy),
            "gate1:revert" | "gate1_revert" | "revert" => Ok(Self::Gate1Revert),
            "enroll:key" => Ok(Self::EnrollKey),
            other => Err(AuthError::InvalidInput(format!(
                "unknown webauthn intent: {other}"
            ))),
        }
    }
}

/// Persisted public-key record for an enrolled hardware key or platform passkey.
///
/// Accepts both v1 camelCase and v2 snake_case aliases so migrated `keys.toml` files load
/// losslessly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrolledKey {
    pub id: String,
    pub label: String,
    #[serde(alias = "credential_id_b64url", alias = "credential_id")]
    pub credential_id_b64url: String,
    #[serde(alias = "pubkey_sec1_hex", alias = "public_key_b64")]
    pub pubkey_sec1_hex: String,
    #[serde(alias = "aaguid_hex")]
    pub aaguid_hex: String,
    #[serde(alias = "sign_count")]
    pub sign_count: u32,
    #[serde(default)]
    pub transports: Vec<String>,
    #[serde(alias = "enrolled_at_utc")]
    pub enrolled_at_utc: String,
    #[serde(default, alias = "auth_tier")]
    pub auth_tier: AuthTier,
    #[serde(default, alias = "attestation_verified")]
    pub attestation_verified: bool,
    #[serde(default, alias = "legacy_unattested")]
    pub legacy_unattested: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "attestation_cert_sha256"
    )]
    pub attestation_cert_sha256: Option<String>,
}

const fn default_keys_schema_version() -> u32 {
    KEYS_SCHEMA_VERSION
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct KeyStoreFile {
    #[serde(default = "default_keys_schema_version")]
    schema_version: u32,
    #[serde(default)]
    keys: Vec<EnrolledKey>,
}

/// Decodes a base64url (with or without padding) or standard base64 string.
pub fn decode_b64_any(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| AuthError::InvalidInput(format!("invalid base64 payload: {e}")))
}

/// Encodes bytes as unpadded base64url (WebAuthn standard).
#[must_use]
pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes lowercase/uppercase hex bytes.
pub fn decode_hex(raw: &str) -> Result<Vec<u8>> {
    let s = raw.trim();
    if !s.len().is_multiple_of(2) {
        return Err(AuthError::InvalidInput("odd-length hex string".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AuthError::InvalidInput("invalid hex character".into())),
    }
}

/// Loads enrolled keys from `path` (returns empty vector ONLY when the path truly does not exist).
///
/// Inspects `symlink_metadata` first (rejecting dangling symlinks), then opens with `O_NOFOLLOW`
/// and verifies via `fstat` that the descriptor is a regular file with mode `& 0o077 == 0`.
pub fn load_keys(path: &Path) -> Result<Vec<EnrolledKey>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AuthError::PolicyViolation(format!(
                    "refusing non-regular or symlinked keys file: {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(AuthError::Io(e)),
    }
    let body = read_regular_file_nofollow(path, MAX_KEYS_FILE_BYTES, true, "keys file")?;
    let parsed: KeyStoreFile =
        toml::from_str(&body).map_err(|e| AuthError::Config(e.to_string()))?;
    Ok(parsed.keys)
}

/// Atomically persists enrolled keys to `path` with `0o700` parent dir and `0o600` file permissions
/// (`create_new` temp file + `write_all` + `sync_all` + `rename` + parent dir `sync_all`, with
/// RAII temp-file cleanup on any failure).
pub fn save_keys(path: &Path, keys: &[EnrolledKey]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }

    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(AuthError::PolicyViolation(format!(
            "refusing to overwrite symlink or non-regular keys path: {}",
            path.display()
        )));
    }

    let doc = KeyStoreFile {
        schema_version: KEYS_SCHEMA_VERSION,
        keys: keys.to_vec(),
    };
    let rendered = toml::to_string_pretty(&doc).map_err(|e| AuthError::Config(e.to_string()))?;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("keys.toml");
    let tmp = parent.join(format!(".{file_name}.tmp.{}", random_hex(8)));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let mut tmp_guard = TempFileGuard::new(tmp.clone());
    f.write_all(rendered.as_bytes())?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    drop(f);

    fs::rename(&tmp, path)?;
    tmp_guard.disarm();

    #[cfg(unix)]
    {
        if let Ok(dir_f) = fs::File::open(parent) {
            let _ = dir_f.sync_all();
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
}

fn verify_client_data(
    client_data_json: &[u8],
    expected_type: &str,
    expected_challenge_b64url: &str,
    expected_origin: &str,
) -> Result<[u8; 32]> {
    let cd: CollectedClientData = serde_json::from_slice(client_data_json)
        .map_err(|e| AuthError::Auth(format!("invalid clientDataJSON: {e}")))?;
    if cd.kind != expected_type {
        return Err(AuthError::Auth(format!(
            "clientDataJSON.type mismatch: expected `{expected_type}`, got `{}`",
            cd.kind
        )));
    }
    if !ct_eq(
        cd.challenge.as_bytes(),
        expected_challenge_b64url.as_bytes(),
    ) {
        return Err(AuthError::Auth("clientDataJSON.challenge mismatch".into()));
    }
    if cd.origin != expected_origin {
        return Err(AuthError::Auth(format!(
            "clientDataJSON.origin mismatch: expected `{expected_origin}`, got `{}`",
            cd.origin
        )));
    }
    if cd.cross_origin == Some(true) {
        return Err(AuthError::Auth(
            "clientDataJSON.crossOrigin=true is forbidden".into(),
        ));
    }
    Ok(sha256(client_data_json))
}

/// Strictly decodes a single bounded CBOR value, rejecting oversized payloads and trailing bytes.
fn decode_cbor_exact(bytes: &[u8]) -> Result<CborValue> {
    if bytes.is_empty() || bytes.len() > MAX_WEBAUTHN_CBOR_BYTES {
        return Err(AuthError::Auth(format!(
            "CBOR payload size out of bounds ({} bytes; max {MAX_WEBAUTHN_CBOR_BYTES})",
            bytes.len()
        )));
    }
    let mut cursor = Cursor::new(bytes);
    let val: CborValue = ciborium::de::from_reader(&mut cursor)
        .map_err(|e| AuthError::Auth(format!("malformed CBOR payload: {e}")))?;
    if cursor.position() as usize != bytes.len() {
        return Err(AuthError::Auth(
            "trailing bytes after CBOR object (rejected)".into(),
        ));
    }
    Ok(val)
}

fn validate_extension_cbor_map(bytes: &[u8]) -> Result<()> {
    let val = decode_cbor_exact(bytes)?;
    let CborValue::Map(entries) = val else {
        return Err(AuthError::Auth(
            "authData extension data (ED=1) must be a CBOR map".into(),
        ));
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (k, _) in entries {
        let CborValue::Text(ks) = k else {
            return Err(AuthError::Auth(
                "authData extension map contains non-text key".into(),
            ));
        };
        if !seen.insert(ks) {
            return Err(AuthError::Auth(
                "duplicate key in authData extension CBOR map".into(),
            ));
        }
    }
    Ok(())
}

/// Strictly parses a COSE EC2 P-256 (`kty=2, alg=-7, crv=1`) public key from `cose_bytes`.
///
/// Rejects oversized payloads, duplicate integer keys, non-P-256 parameters, and off-curve points.
pub fn parse_cose_es256_pubkey(cose_bytes: &[u8]) -> Result<(Vec<u8>, usize)> {
    if cose_bytes.is_empty() || cose_bytes.len() > MAX_WEBAUTHN_CBOR_BYTES {
        return Err(AuthError::Auth(format!(
            "COSE public key CBOR size out of bounds ({} bytes)",
            cose_bytes.len()
        )));
    }
    let mut cursor = Cursor::new(cose_bytes);
    let val: CborValue = ciborium::de::from_reader(&mut cursor)
        .map_err(|e| AuthError::Auth(format!("malformed COSE public key CBOR: {e}")))?;
    let consumed = cursor.position() as usize;

    let CborValue::Map(entries) = val else {
        return Err(AuthError::Auth("COSE public key must be a CBOR map".into()));
    };

    let mut seen_keys = BTreeSet::new();
    let mut kty: Option<i128> = None;
    let mut alg: Option<i128> = None;
    let mut crv: Option<i128> = None;
    let mut x_bytes: Option<Vec<u8>> = None;
    let mut y_bytes: Option<Vec<u8>> = None;

    for (k, v) in entries {
        let CborValue::Integer(ki) = k else {
            return Err(AuthError::Auth(
                "COSE public key contains non-integer map key".into(),
            ));
        };
        let key_num = i128::from(ki);
        if !seen_keys.insert(key_num) {
            return Err(AuthError::Auth(format!(
                "duplicate key `{key_num}` in COSE public key map"
            )));
        }
        match key_num {
            1 => {
                if let CborValue::Integer(n) = v {
                    kty = Some(i128::from(n));
                }
            }
            3 => {
                if let CborValue::Integer(n) = v {
                    alg = Some(i128::from(n));
                }
            }
            -1 => {
                if let CborValue::Integer(n) = v {
                    crv = Some(i128::from(n));
                }
            }
            -2 => {
                if let CborValue::Bytes(b) = v {
                    x_bytes = Some(b);
                }
            }
            -3 => {
                if let CborValue::Bytes(b) = v {
                    y_bytes = Some(b);
                }
            }
            _ => {}
        }
    }

    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err(AuthError::Auth(format!(
            "unsupported COSE key parameters (expected kty=2, alg=-7 ES256, crv=1 P-256; got kty={kty:?}, alg={alg:?}, crv={crv:?})"
        )));
    }
    let (Some(x), Some(y)) = (x_bytes, y_bytes) else {
        return Err(AuthError::Auth(
            "COSE P-256 public key missing x/y coordinates".into(),
        ));
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(AuthError::Auth(
            "COSE P-256 coordinates must each be 32 bytes".into(),
        ));
    }

    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);

    let point = EncodedPoint::from_bytes(&sec1)
        .map_err(|e| AuthError::Crypto(format!("invalid P-256 public key point: {e}")))?;
    let _ = VerifyingKey::from_encoded_point(&point)
        .map_err(|e| AuthError::Crypto(format!("P-256 public key point not on curve: {e}")))?;

    Ok((sec1, consumed))
}

/// Inputs for WebAuthn registration (`navigator.credentials.create`) verification.
pub struct RegistrationVerifyInput<'a> {
    pub label: &'a str,
    pub attestation_object_b64url: &'a str,
    pub client_data_json_b64url: &'a str,
    pub transports: &'a [String],
    pub expected_challenge_b64url: &'a str,
    pub expected_rp_id: &'a str,
    pub expected_origin: &'a str,
    pub require_uv: bool,
    pub attestation_policy: &'a AttestationPolicy,
    pub now_unix_secs: i64,
}

/// Verifies a WebAuthn registration ceremony and returns an [`EnrolledKey`] ready for persistence.
pub fn verify_registration(input: &RegistrationVerifyInput<'_>) -> Result<EnrolledKey> {
    let client_data_bytes = decode_b64_any(input.client_data_json_b64url)?;
    let client_data_hash = verify_client_data(
        &client_data_bytes,
        "webauthn.create",
        input.expected_challenge_b64url,
        input.expected_origin,
    )?;

    let att_obj_bytes = decode_b64_any(input.attestation_object_b64url)?;
    let att_val = decode_cbor_exact(&att_obj_bytes)?;
    let CborValue::Map(att_map) = att_val else {
        return Err(AuthError::Auth(
            "attestationObject must be a CBOR map".into(),
        ));
    };

    let mut seen_att_keys: BTreeSet<String> = BTreeSet::new();
    let mut fmt: Option<String> = None;
    let mut auth_data: Option<Vec<u8>> = None;
    let mut att_stmt: Option<Vec<(CborValue, CborValue)>> = None;

    for (k, v) in att_map {
        let CborValue::Text(ks) = k else {
            return Err(AuthError::Auth(
                "attestationObject contains non-text CBOR map key".into(),
            ));
        };
        if !seen_att_keys.insert(ks.clone()) {
            return Err(AuthError::Auth(format!(
                "duplicate key `{ks}` in attestationObject CBOR map"
            )));
        }
        match ks.as_str() {
            "fmt" => {
                if let CborValue::Text(s) = v {
                    fmt = Some(s);
                }
            }
            "authData" => {
                if let CborValue::Bytes(b) = v {
                    auth_data = Some(b);
                }
            }
            "attStmt" => {
                if let CborValue::Map(m) = v {
                    att_stmt = Some(m);
                }
            }
            _ => {}
        }
    }

    let fmt = fmt.ok_or_else(|| AuthError::Auth("attestationObject missing `fmt`".into()))?;
    let auth_data =
        auth_data.ok_or_else(|| AuthError::Auth("attestationObject missing `authData`".into()))?;
    let att_stmt =
        att_stmt.ok_or_else(|| AuthError::Auth("attestationObject missing `attStmt`".into()))?;

    // AuthenticatorData header: 32 (rpIdHash) + 1 (flags) + 4 (signCount) = 37 bytes minimum,
    // plus 16 (aaguid) + 2 (credIdLen) = 55 bytes minimum when AT is set.
    if auth_data.len() < 55 {
        return Err(AuthError::Auth(
            "registration authData too short for attestedCredentialData".into(),
        ));
    }

    let expected_rp_hash = sha256(input.expected_rp_id.as_bytes());
    if !ct_eq(&auth_data[0..32], &expected_rp_hash) {
        return Err(AuthError::Auth("registration rpIdHash mismatch".into()));
    }

    let flags = auth_data[32];
    let up = (flags & 0x01) != 0;
    let uv = (flags & 0x04) != 0;
    let at = (flags & 0x40) != 0;
    let ed = (flags & 0x80) != 0;

    if !up {
        return Err(AuthError::Auth(
            "registration missing User Present (UP) flag".into(),
        ));
    }
    if !at {
        return Err(AuthError::Auth(
            "registration missing Attested Credential Data (AT) flag".into(),
        ));
    }
    if input.require_uv && !uv {
        return Err(AuthError::Auth(
            "registration missing required User Verified (UV) flag".into(),
        ));
    }

    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let mut aaguid_bytes = [0_u8; 16];
    aaguid_bytes.copy_from_slice(&auth_data[37..53]);

    let cred_id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    let cred_end = 55_usize
        .checked_add(cred_id_len)
        .ok_or_else(|| AuthError::Auth("credentialIdLength overflow".into()))?;
    if cred_id_len == 0 || cred_id_len > 1023 || cred_end >= auth_data.len() {
        return Err(AuthError::Auth(
            "invalid credentialIdLength in registration authData".into(),
        ));
    }
    let credential_id = &auth_data[55..cred_end];
    let (pubkey_sec1, cose_consumed) = parse_cose_es256_pubkey(&auth_data[cred_end..])?;
    let remainder = &auth_data[cred_end + cose_consumed..];
    if ed {
        validate_extension_cbor_map(remainder)?;
    } else if !remainder.is_empty() {
        return Err(AuthError::Auth(
            "unexpected trailing bytes in authData when ED flag is unset".into(),
        ));
    }

    let outcome = verify_attestation(
        &AttestationInput {
            fmt: &fmt,
            att_stmt: &att_stmt,
            auth_data: &auth_data,
            client_data_hash: &client_data_hash,
            rp_id_hash: &expected_rp_hash,
            credential_id,
            pubkey_sec1: &pubkey_sec1,
            aaguid_bytes: &aaguid_bytes,
            now_unix_secs: input.now_unix_secs,
        },
        input.attestation_policy,
    )?;

    let clean_label = input.label.trim();
    let label = if clean_label.is_empty() {
        "Security Key".to_owned()
    } else {
        clean_label.chars().take(64).collect()
    };

    Ok(EnrolledKey {
        id: format!("key-{}", random_hex(6)),
        label,
        credential_id_b64url: encode_b64url(credential_id),
        pubkey_sec1_hex: to_hex(&pubkey_sec1),
        aaguid_hex: outcome.aaguid_hex,
        sign_count,
        transports: input.transports.to_vec(),
        enrolled_at_utc: chrono::DateTime::from_timestamp(input.now_unix_secs, 0)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339(),
        auth_tier: input.attestation_policy.auth_tier,
        attestation_verified: outcome.attestation_verified,
        legacy_unattested: false,
        attestation_cert_sha256: outcome.cert_fingerprint_sha256,
    })
}

/// Inputs for WebAuthn assertion (`navigator.credentials.get`) verification.
pub struct AssertionVerifyInput<'a> {
    pub credential_id_b64url: &'a str,
    pub authenticator_data_b64url: &'a str,
    pub client_data_json_b64url: &'a str,
    pub signature_b64url: &'a str,
    pub expected_challenge_b64url: &'a str,
    pub expected_rp_id: &'a str,
    pub expected_origin: &'a str,
    pub require_uv: bool,
    pub policy_tier: AuthTier,
}

/// Verified assertion details returned by [`verify_assertion`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub key_id: String,
    pub new_sign_count: u32,
    pub uv_verified: bool,
    pub key_auth_tier: AuthTier,
}

/// Verifies a WebAuthn assertion against an [`EnrolledKey`].
///
/// Counter monotonicity (`INV-06`):
/// - In [`AuthTier::HardwareKeyStrict`], `new_sign_count > key.sign_count` is **strictly required**
///   (even when `key.sign_count == 0`, `new_sign_count == 0` is REJECTED to block uncounted/cloned
///   hardware keys!).
/// - In [`AuthTier::PlatformPasskey`], `0 -> 0` is permitted (synced passkeys do not increment
///   counters), while any rollback (`new <= stored` whenever either is non-zero) is rejected.
pub fn verify_assertion(
    key: &EnrolledKey,
    input: &AssertionVerifyInput<'_>,
) -> Result<VerifiedAssertion> {
    if !ct_eq(
        key.credential_id_b64url.as_bytes(),
        input.credential_id_b64url.trim().as_bytes(),
    ) {
        return Err(AuthError::Auth("assertion credentialId mismatch".into()));
    }

    if input.policy_tier == AuthTier::HardwareKeyStrict
        && (key.auth_tier != AuthTier::HardwareKeyStrict
            || !key.attestation_verified
            || key.legacy_unattested)
    {
        return Err(AuthError::PolicyViolation(
            "unattested, legacy, or platform-passkey credential cannot satisfy HardwareKeyStrict policy"
                .into(),
        ));
    }

    let client_data_bytes = decode_b64_any(input.client_data_json_b64url)?;
    let client_data_hash = verify_client_data(
        &client_data_bytes,
        "webauthn.get",
        input.expected_challenge_b64url,
        input.expected_origin,
    )?;

    let auth_data = decode_b64_any(input.authenticator_data_b64url)?;
    if auth_data.len() < 37 {
        return Err(AuthError::Auth(
            "assertion authenticatorData too short".into(),
        ));
    }

    let expected_rp_hash = sha256(input.expected_rp_id.as_bytes());
    if !ct_eq(&auth_data[0..32], &expected_rp_hash) {
        return Err(AuthError::Auth("assertion rpIdHash mismatch".into()));
    }

    let flags = auth_data[32];
    let up = (flags & 0x01) != 0;
    let uv = (flags & 0x04) != 0;
    let at = (flags & 0x40) != 0;
    let ed = (flags & 0x80) != 0;
    if !up {
        return Err(AuthError::Auth(
            "assertion missing User Present (UP) flag".into(),
        ));
    }
    if at {
        return Err(AuthError::Auth(
            "assertion authenticatorData must not set Attested Credential Data (AT) flag".into(),
        ));
    }
    if input.require_uv && !uv {
        return Err(AuthError::Auth(
            "assertion missing required User Verified (UV) flag".into(),
        ));
    }
    let remainder = &auth_data[37..];
    if ed {
        validate_extension_cbor_map(remainder)?;
    } else if !remainder.is_empty() {
        return Err(AuthError::Auth(
            "unexpected trailing bytes in assertion authenticatorData when ED flag is unset".into(),
        ));
    }

    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    match input.policy_tier {
        AuthTier::HardwareKeyStrict => {
            if new_sign_count <= key.sign_count {
                return Err(AuthError::Auth(format!(
                    "hardware key signCount did not strictly advance (stored={}, received={new_sign_count}); possible cloned or uncounted key",
                    key.sign_count
                )));
            }
        }
        AuthTier::PlatformPasskey => {
            if (key.sign_count > 0 || new_sign_count > 0) && new_sign_count <= key.sign_count {
                return Err(AuthError::Auth(format!(
                    "passkey signCount rollback detected (stored={}, received={new_sign_count})",
                    key.sign_count
                )));
            }
        }
    }

    let pubkey_sec1 = decode_hex(&key.pubkey_sec1_hex)?;
    let point = EncodedPoint::from_bytes(&pubkey_sec1)
        .map_err(|e| AuthError::Crypto(format!("invalid stored P-256 public key: {e}")))?;
    let vk = VerifyingKey::from_encoded_point(&point)
        .map_err(|e| AuthError::Crypto(format!("invalid stored P-256 verifying key: {e}")))?;

    let sig_bytes = decode_b64_any(input.signature_b64url)?;
    let der_sig = DerSignature::from_bytes(&sig_bytes)
        .map_err(|e| AuthError::Auth(format!("invalid assertion DER ECDSA signature: {e}")))?;

    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(&client_data_hash);

    vk.verify(&signed_msg, &der_sig)
        .map_err(|_| AuthError::Auth("WebAuthn assertion P-256 ECDSA signature invalid".into()))?;

    Ok(VerifiedAssertion {
        key_id: key.id.clone(),
        new_sign_count,
        uv_verified: uv,
        key_auth_tier: key.auth_tier,
    })
}
