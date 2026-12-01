#![forbid(unsafe_code)]

use crate::config::{UserVerificationPolicy, WebAuthnMode};
use crate::crypto::{ct_eq, random_hex, sha256, sha256_hex, to_hex};
use crate::sandbox::{set_private_file_permissions, write_private_file};
use crate::{Error, Result};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use ciborium::Value as CborValue;
use p256::EncodedPoint;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

const MAX_PENDING_CHALLENGES: usize = 32;
const MAX_ACTIVE_SESSIONS: usize = 4;
const CHALLENGE_TTL: Duration = Duration::from_secs(60);
const ENROLL_TTL: Duration = Duration::from_secs(120);
const GATE_APPROVAL_TTL: Duration = Duration::from_secs(30);
const RESULT_TTL: Duration = Duration::from_secs(60);
const SLIDING_IDLE_SECS: u64 = 900;

/// Built-in well-known Yubico hardware security key AAGUIDs (lowercase hex, no dashes).
pub const KNOWN_YUBICO_AAGUIDS: &[(&str, &str)] = &[
    ("2fc0579f811347eab116bb5a8db9202a", "YubiKey 5 Series NFC"),
    ("cb69481e8ff7403993ec0a2729a154a8", "YubiKey 5 Series"),
    ("c5ef55ffad9a4b9fb580adebafe026d0", "YubiKey 5 FIPS"),
    ("8520342148f943559bc88a53846e5083", "YubiKey 5 NFC FIPS"),
    ("ee882879721c491397753dfcce97072a", "YubiKey 5Ci"),
    (
        "a4e9fc6d4cbe4758b8ba37598bb5bbaa",
        "Security Key NFC by Yubico",
    ),
    (
        "f8a011f38c0a4d15800617111f9edc7d",
        "Security Key NFC / Blue",
    ),
    ("0bb43545fd2c418587ddfeb0b2916ace", "Security Key by Yubico"),
];

/// Runtime WebAuthn policy constructed from `[webauthn]` configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnPolicy {
    pub mode: WebAuthnMode,
    pub user_verification: UserVerificationPolicy,
    pub require_yubikey_aaguid: bool,
    pub allowed_aaguids: Vec<String>,
    pub keys_path: PathBuf,
    pub session_ttl_secs: u64,
}

impl Default for WebAuthnPolicy {
    fn default() -> Self {
        Self {
            mode: WebAuthnMode::Off,
            user_verification: UserVerificationPolicy::Required,
            require_yubikey_aaguid: false,
            allowed_aaguids: Vec::new(),
            keys_path: default_keys_path(),
            session_ttl_secs: 3600,
        }
    }
}

/// Default `keys.toml` path (`~/.config/wingwalk/keys.toml`).
#[must_use]
pub fn default_keys_path() -> PathBuf {
    crate::sandbox::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config/wingwalk/keys.toml")
}

/// Cryptographic action bound into every WebAuthn assertion challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionIntent {
    SessionUnlock,
    Gate1Approve,
    Gate2Deploy,
    Gate1Revert,
}

impl ActionIntent {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionUnlock => "session:unlock",
            Self::Gate1Approve => "gate1:approve",
            Self::Gate2Deploy => "gate2:deploy",
            Self::Gate1Revert => "gate1:revert",
        }
    }

    /// Parses an intent from JSON / wire name (`"session:unlock"` / `"session_unlock"` / etc.).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "session:unlock" | "session_unlock" => Ok(Self::SessionUnlock),
            "gate1:approve" | "gate1_approve" | "approve_diff" => Ok(Self::Gate1Approve),
            "gate2:deploy" | "gate2_deploy" | "deploy" => Ok(Self::Gate2Deploy),
            "gate1:revert" | "gate1_revert" | "revert" => Ok(Self::Gate1Revert),
            other => Err(Error::Bridge(format!("unknown webauthn intent: {other}"))),
        }
    }
}

/// Persisted public-key record for one enrolled roaming hardware key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrolledKey {
    pub id: String,
    pub label: String,
    pub credential_id_b64url: String,
    pub pubkey_sec1_hex: String,
    pub aaguid_hex: String,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub enrolled_at_utc: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct KeyStoreFile {
    #[serde(default)]
    keys: Vec<EnrolledKey>,
}

/// Loads enrolled hardware keys from `path` (returns empty vector if file does not exist yet).
pub fn load_keys(path: &Path) -> Result<Vec<EnrolledKey>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Error::PolicyViolation(format!(
            "refusing non-regular or symlinked keys file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(Error::PolicyViolation(format!(
                "refusing overly permissive keys file (expected 0600): {}",
                path.display()
            )));
        }
    }
    let body = fs::read_to_string(path)?;
    let parsed: KeyStoreFile = toml::from_str(&body).map_err(|e| Error::Config(e.to_string()))?;
    Ok(parsed.keys)
}

/// Atomically persists enrolled hardware keys to `path` with `0o600` permissions.
pub fn save_keys(path: &Path, keys: &[EnrolledKey]) -> Result<()> {
    let body = toml::to_string_pretty(&KeyStoreFile {
        keys: keys.to_vec(),
    })
    .map_err(|e| Error::Config(e.to_string()))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".keys-tmp-{}.toml", random_hex(8)));
    write_private_file(&tmp, body.as_bytes())?;
    set_private_file_permissions(&tmp)?;
    fs::rename(&tmp, path)?;
    set_private_file_permissions(path)?;
    Ok(())
}

/// Computes the deterministic 32-byte WebAuthn challenge bound to a exact action and artifact digest.
#[must_use]
pub fn compute_action_challenge(
    intent: ActionIntent,
    site: &str,
    canonical_id: &str,
    artifact_digest: &str,
    nonce: &[u8],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(128 + nonce.len());
    preimage.extend_from_slice(b"wingwalk-webauthn-v1\0");
    preimage.extend_from_slice(intent.as_str().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(site.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(canonical_id.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(artifact_digest.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(nonce);
    sha256(&preimage)
}

/// Encodes bytes as unpadded base64url.
#[must_use]
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded or padded base64url / standard base64 strings.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| Error::Bridge(format!("invalid base64url payload: {e}")))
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
    raw_bytes: &[u8],
    expected_type: &str,
    expected_challenge_b64url: &str,
    expected_origin: &str,
) -> Result<()> {
    let cd: CollectedClientData = serde_json::from_slice(raw_bytes)
        .map_err(|e| Error::Bridge(format!("invalid clientDataJSON: {e}")))?;
    if cd.kind != expected_type {
        return Err(Error::PolicyViolation(format!(
            "unexpected WebAuthn ceremony type `{}` (expected `{expected_type}`)",
            cd.kind
        )));
    }
    if !ct_eq(
        cd.challenge.as_bytes(),
        expected_challenge_b64url.as_bytes(),
    ) {
        return Err(Error::PolicyViolation(
            "WebAuthn challenge mismatch".to_owned(),
        ));
    }
    if !cd.origin.eq_ignore_ascii_case(expected_origin) {
        return Err(Error::PolicyViolation(format!(
            "WebAuthn origin mismatch: `{}` != `{expected_origin}`",
            cd.origin
        )));
    }
    if cd.cross_origin == Some(true) {
        return Err(Error::PolicyViolation(
            "cross-origin WebAuthn ceremonies are forbidden".to_owned(),
        ));
    }
    Ok(())
}

fn is_allowed_yubikey_aaguid(aaguid_hex: &str, extra_aaguids: &[String]) -> bool {
    let norm = aaguid_hex.trim().replace('-', "").to_ascii_lowercase();
    KNOWN_YUBICO_AAGUIDS.iter().any(|(known, _)| *known == norm)
        || extra_aaguids
            .iter()
            .any(|cfg| cfg.trim().replace('-', "").to_ascii_lowercase() == norm)
}

fn cbor_map_get(map: &[(CborValue, CborValue)], key_i: i128) -> Option<&CborValue> {
    for (k, v) in map {
        if let CborValue::Integer(int) = k
            && i128::from(*int) == key_i
        {
            return Some(v);
        }
    }
    None
}

fn parse_cose_p256_key(cose_bytes: &[u8]) -> Result<Vec<u8>> {
    let val: CborValue = ciborium::de::from_reader(Cursor::new(cose_bytes))
        .map_err(|e| Error::Bridge(format!("invalid COSE public key CBOR: {e}")))?;
    let CborValue::Map(map) = val else {
        return Err(Error::PolicyViolation("COSE key is not a CBOR map".into()));
    };
    let kty = cbor_map_get(&map, 1)
        .and_then(|v| match v {
            CborValue::Integer(i) => Some(i128::from(*i)),
            _ => None,
        })
        .ok_or_else(|| Error::PolicyViolation("COSE key missing kty".into()))?;
    let alg = cbor_map_get(&map, 3)
        .and_then(|v| match v {
            CborValue::Integer(i) => Some(i128::from(*i)),
            _ => None,
        })
        .ok_or_else(|| Error::PolicyViolation("COSE key missing alg".into()))?;
    let crv = cbor_map_get(&map, -1)
        .and_then(|v| match v {
            CborValue::Integer(i) => Some(i128::from(*i)),
            _ => None,
        })
        .ok_or_else(|| Error::PolicyViolation("COSE key missing crv".into()))?;
    if kty != 2 || alg != -7 || crv != 1 {
        return Err(Error::PolicyViolation(format!(
            "unsupported COSE key parameters (kty={kty}, alg={alg}, crv={crv}); expected EC2 ES256 P-256"
        )));
    }
    let Some(CborValue::Bytes(x_vec)) = cbor_map_get(&map, -2) else {
        return Err(Error::PolicyViolation(
            "COSE key missing x coordinate".into(),
        ));
    };
    let Some(CborValue::Bytes(y_vec)) = cbor_map_get(&map, -3) else {
        return Err(Error::PolicyViolation(
            "COSE key missing y coordinate".into(),
        ));
    };
    if x_vec.len() != 32 || y_vec.len() != 32 {
        return Err(Error::PolicyViolation(
            "COSE P-256 coordinates must be 32 bytes each".into(),
        ));
    }
    let mut x = [0_u8; 32];
    let mut y = [0_u8; 32];
    x.copy_from_slice(x_vec);
    y.copy_from_slice(y_vec);

    let point = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
    VerifyingKey::from_encoded_point(&point)
        .map_err(|_| Error::PolicyViolation("COSE P-256 point is not on curve".into()))?;
    Ok(point.as_bytes().to_vec())
}

/// Verifies a WebAuthn registration (`navigator.credentials.create`) payload in pure Rust and
/// returns the normalized [`EnrolledKey`] ready for `keys.toml` persistence.
#[allow(clippy::too_many_arguments)]
pub fn verify_registration(
    expected_challenge_b64url: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    require_uv: bool,
    require_yubikey_aaguid: bool,
    extra_aaguids: &[String],
    client_data_json: &[u8],
    attestation_object: &[u8],
    label: &str,
) -> Result<EnrolledKey> {
    verify_client_data(
        client_data_json,
        "webauthn.create",
        expected_challenge_b64url,
        expected_origin,
    )?;

    let att_val: CborValue = ciborium::de::from_reader(Cursor::new(attestation_object))
        .map_err(|e| Error::Bridge(format!("invalid attestationObject CBOR: {e}")))?;
    let CborValue::Map(att_map) = att_val else {
        return Err(Error::PolicyViolation(
            "attestationObject is not a CBOR map".into(),
        ));
    };
    let auth_data = att_map
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(s), CborValue::Bytes(b)) if s == "authData" => Some(b.as_slice()),
            _ => None,
        })
        .ok_or_else(|| Error::PolicyViolation("attestationObject missing authData".into()))?;

    if auth_data.len() < 55 {
        return Err(Error::PolicyViolation(
            "attested authData shorter than minimum 55 bytes".into(),
        ));
    }
    let rp_hash = sha256(expected_rp_id.as_bytes());
    if !ct_eq(&auth_data[0..32], &rp_hash) {
        return Err(Error::PolicyViolation(format!(
            "rpIdHash mismatch (expected sha256({expected_rp_id}))"
        )));
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err(Error::PolicyViolation(
            "missing User Presence (UP) flag".into(),
        ));
    }
    if require_uv && (flags & 0x04) == 0 {
        return Err(Error::PolicyViolation(
            "missing User Verification (UV) flag — PIN/biometric verification required".into(),
        ));
    }
    if (flags & 0x40) == 0 {
        return Err(Error::PolicyViolation(
            "missing Attested Credential Data (AT) flag".into(),
        ));
    }

    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let aaguid_hex = to_hex(&auth_data[37..53]);
    if require_yubikey_aaguid && !is_allowed_yubikey_aaguid(&aaguid_hex, extra_aaguids) {
        return Err(Error::PolicyViolation(format!(
            "unrecognized security key AAGUID `{aaguid_hex}` (not in Yubico/allowed AAGUID list)"
        )));
    }

    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55 + cred_len;
    if cred_len == 0 || auth_data.len() <= cred_end {
        return Err(Error::PolicyViolation(
            "invalid credentialId length inside authData".into(),
        ));
    }
    let cred_id = &auth_data[55..cred_end];
    let cose_bytes = &auth_data[cred_end..];
    let sec1 = parse_cose_p256_key(cose_bytes)?;

    Ok(EnrolledKey {
        id: format!("yk-{}", random_hex(4)),
        label: if label.trim().is_empty() {
            "Hardware Security Key".to_owned()
        } else {
            label.trim().to_owned()
        },
        credential_id_b64url: b64url_encode(cred_id),
        pubkey_sec1_hex: to_hex(&sec1),
        aaguid_hex,
        sign_count,
        transports: vec!["usb".into(), "nfc".into()],
        enrolled_at_utc: chrono::Utc::now().to_rfc3339(),
    })
}

fn hex_decode(hex_str: &str) -> Result<Vec<u8>> {
    let clean = hex_str.trim();
    if clean.len() % 2 != 0 {
        return Err(Error::Bridge("odd hex length".into()));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| Error::Bridge("non-utf8 hex".into()))?;
        let val = u8::from_str_radix(s, 16).map_err(|_| Error::Bridge("bad hex digit".into()))?;
        out.push(val);
    }
    Ok(out)
}

/// Verifies a WebAuthn assertion (`navigator.credentials.get`) payload in pure Rust and returns
/// the updated `sign_count`.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    key: &EnrolledKey,
    expected_challenge_b64url: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    require_uv: bool,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature_der: &[u8],
) -> Result<u32> {
    verify_client_data(
        client_data_json,
        "webauthn.get",
        expected_challenge_b64url,
        expected_origin,
    )?;

    if authenticator_data.len() < 37 {
        return Err(Error::PolicyViolation(
            "authenticatorData shorter than 37 bytes".into(),
        ));
    }
    let rp_hash = sha256(expected_rp_id.as_bytes());
    if !ct_eq(&authenticator_data[0..32], &rp_hash) {
        return Err(Error::PolicyViolation(format!(
            "rpIdHash mismatch (expected sha256({expected_rp_id}))"
        )));
    }
    let flags = authenticator_data[32];
    if (flags & 0x01) == 0 {
        return Err(Error::PolicyViolation(
            "missing User Presence (UP) flag".into(),
        ));
    }
    if require_uv && (flags & 0x04) == 0 {
        return Err(Error::PolicyViolation(
            "missing User Verification (UV) flag — YubiKey PIN/touch required".into(),
        ));
    }

    let new_count = u32::from_be_bytes([
        authenticator_data[33],
        authenticator_data[34],
        authenticator_data[35],
        authenticator_data[36],
    ]);
    if (key.sign_count > 0 || new_count > 0) && new_count <= key.sign_count {
        return Err(Error::PolicyViolation(format!(
            "WebAuthn signCount regression detected (stored={}, got={new_count}); possible cloned authenticator",
            key.sign_count
        )));
    }

    let sec1_bytes = hex_decode(&key.pubkey_sec1_hex)?;
    let vk = VerifyingKey::from_sec1_bytes(&sec1_bytes)
        .map_err(|_| Error::PolicyViolation("corrupt stored P-256 public key".into()))?;
    let sig = DerSignature::from_bytes(signature_der)
        .map_err(|_| Error::PolicyViolation("invalid ECDSA DER signature encoding".into()))?;

    let client_hash = sha256(client_data_json);
    let mut signed = Vec::with_capacity(authenticator_data.len() + 32);
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&client_hash);

    Verifier::verify(&vk, &signed, &sig).map_err(|_| {
        Error::PolicyViolation("WebAuthn hardware ECDSA signature verification failed".into())
    })?;

    Ok(new_count)
}

#[derive(Clone, Debug)]
struct PendingEnroll {
    enroll_nonce: String,
    challenge_b64url: String,
    label: String,
    origin: String,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
pub struct ChallengeSummary {
    pub challenge_id: String,
    pub intent: ActionIntent,
    pub site: String,
    pub canonical_id: String,
    pub artifact_digest: String,
    pub challenge_b64url: String,
    pub allow_credential_ids: Vec<(String, Vec<String>)>,
    pub user_verification: String,
}

#[derive(Clone, Debug)]
struct PendingChallenge {
    challenge_id: String,
    intent: ActionIntent,
    site: String,
    canonical_id: String,
    artifact_digest: String,
    challenge_b64url: String,
    requester_origin: String,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
struct EphemeralSession {
    token: String,
    created_at: Instant,
    last_used: Instant,
    ttl_secs: u64,
}

#[derive(Clone, Debug)]
struct GateApproval {
    token: String,
    intent: ActionIntent,
    site: String,
    canonical_id: String,
    artifact_digest: String,
    expires_at: Instant,
}

/// Completion outcome polled once by the extension after `/auth` finishes.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthPollResult {
    pub intent: ActionIntent,
    pub token: String,
    pub canonical_id: String,
    pub artifact_digest: String,
    pub key_label: String,
    #[serde(skip)]
    requester_origin: String,
    #[serde(skip)]
    expires_at: Instant,
}

/// Thread-safe WebAuthn ceremony & ephemeral capability manager for [`crate::bridge`].
pub struct WebAuthnManager {
    policy: WebAuthnPolicy,
    inner: Mutex<ManagerState>,
}

struct ManagerState {
    keys: Vec<EnrolledKey>,
    keys_mtime: Option<SystemTime>,
    enroll_nonce: Option<(String, String, Instant)>,
    pending_enroll: Option<PendingEnroll>,
    pending_challenges: BTreeMap<String, PendingChallenge>,
    sessions: BTreeMap<String, EphemeralSession>,
    gate_approvals: BTreeMap<String, GateApproval>,
    completed_results: BTreeMap<String, AuthPollResult>,
}

impl WebAuthnManager {
    /// Creates a manager from `policy`, loading any existing `keys.toml`.
    pub fn new(policy: WebAuthnPolicy) -> Result<Self> {
        let (keys, keys_mtime) = if policy.keys_path.exists() {
            let mtime = fs::symlink_metadata(&policy.keys_path)
                .ok()
                .and_then(|m| m.modified().ok());
            (load_keys(&policy.keys_path)?, mtime)
        } else {
            (Vec::new(), None)
        };
        Ok(Self {
            policy,
            inner: Mutex::new(ManagerState {
                keys,
                keys_mtime,
                enroll_nonce: None,
                pending_enroll: None,
                pending_challenges: BTreeMap::new(),
                sessions: BTreeMap::new(),
                gate_approvals: BTreeMap::new(),
                completed_results: BTreeMap::new(),
            }),
        })
    }

    fn reload_keys_if_changed(&self, guard: &mut ManagerState) {
        if !self.policy.keys_path.exists() {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&self.policy.keys_path) else {
            return;
        };
        let Ok(mtime) = meta.modified() else {
            return;
        };
        if guard.keys_mtime == Some(mtime) {
            return;
        }
        if let Ok(reloaded) = load_keys(&self.policy.keys_path) {
            guard.keys = reloaded;
            guard.keys_mtime = Some(mtime);
        }
    }

    #[must_use]
    pub const fn policy(&self) -> &WebAuthnPolicy {
        &self.policy
    }

    #[must_use]
    pub const fn mode(&self) -> WebAuthnMode {
        self.policy.mode
    }

    #[must_use]
    pub fn enrolled_keys(&self) -> Vec<EnrolledKey> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        guard.keys.clone()
    }

    /// Activates a temporary CLI-initiated enrollment window returning the single-use `enroll` nonce.
    pub fn arm_cli_enrollment(&self, label: &str) -> String {
        let nonce = random_hex(32);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.enroll_nonce = Some((
            nonce.clone(),
            label.trim().to_owned(),
            Instant::now() + ENROLL_TTL,
        ));
        nonce
    }

    /// Issues WebAuthn registration options if the caller presents the active CLI enrollment nonce.
    pub fn begin_enrollment(
        &self,
        enroll_nonce: &str,
        ceremony_origin: &str,
        label_override: Option<&str>,
    ) -> Result<serde_json::Value> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        let now = Instant::now();
        let Some((ref active_nonce, ref default_label, exp)) = guard.enroll_nonce else {
            return Err(Error::PolicyViolation(
                "enrollment is disabled; run `wingwalk key add` from your local terminal".into(),
            ));
        };
        if now > exp {
            guard.enroll_nonce = None;
            return Err(Error::PolicyViolation("enrollment window expired".into()));
        }
        if !ct_eq(active_nonce.as_bytes(), enroll_nonce.trim().as_bytes()) {
            return Err(Error::PolicyViolation("invalid enrollment nonce".into()));
        }

        let challenge_raw =
            sha256(format!("enroll:{}:{}", random_hex(32), active_nonce).as_bytes());
        let challenge_b64url = b64url_encode(&challenge_raw);
        let label = label_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_label.as_str())
            .to_owned();

        let exclude: Vec<serde_json::Value> = guard
            .keys
            .iter()
            .map(|k| {
                serde_json::json!({
                    "type": "public-key",
                    "id": k.credential_id_b64url,
                    "transports": k.transports,
                })
            })
            .collect();

        guard.pending_enroll = Some(PendingEnroll {
            enroll_nonce: active_nonce.clone(),
            challenge_b64url: challenge_b64url.clone(),
            label,
            origin: ceremony_origin.to_owned(),
            expires_at: now + CHALLENGE_TTL,
        });

        Ok(serde_json::json!({
            "rp": { "id": "localhost", "name": "Wingwalk Local Bridge" },
            "user": {
                "id": b64url_encode(b"wingwalk-local-owner"),
                "name": "owner@localhost",
                "displayName": "Wingwalk Local Owner"
            },
            "challenge": challenge_b64url,
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "timeout": 60000,
            "attestation": "direct",
            "excludeCredentials": exclude,
            "authenticatorSelection": {
                "authenticatorAttachment": "cross-platform",
                "residentKey": "discouraged",
                "requireResidentKey": false,
                "userVerification": self.policy.user_verification.as_webauthn_str(),
            }
        }))
    }

    /// Completes registration and persists the new key to `keys.toml` (`0600`).
    pub fn finish_enrollment(
        &self,
        enroll_nonce: &str,
        ceremony_origin: &str,
        client_data_b64url: &str,
        attestation_b64url: &str,
    ) -> Result<EnrolledKey> {
        let client_bytes = b64url_decode(client_data_b64url)?;
        let att_bytes = b64url_decode(attestation_b64url)?;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pending) = guard.pending_enroll.take() else {
            return Err(Error::PolicyViolation(
                "no active pending enrollment".into(),
            ));
        };
        if Instant::now() > pending.expires_at {
            guard.enroll_nonce = None;
            return Err(Error::PolicyViolation(
                "enrollment challenge expired".into(),
            ));
        }
        if !ct_eq(
            pending.enroll_nonce.as_bytes(),
            enroll_nonce.trim().as_bytes(),
        ) {
            return Err(Error::PolicyViolation("enrollment nonce mismatch".into()));
        }
        if !pending.origin.eq_ignore_ascii_case(ceremony_origin) {
            return Err(Error::PolicyViolation("enrollment origin mismatch".into()));
        }

        let key = verify_registration(
            &pending.challenge_b64url,
            &pending.origin,
            "localhost",
            self.policy.user_verification.requires_uv_flag(),
            self.policy.require_yubikey_aaguid,
            &self.policy.allowed_aaguids,
            &client_bytes,
            &att_bytes,
            &pending.label,
        )?;

        if guard
            .keys
            .iter()
            .any(|k| k.credential_id_b64url == key.credential_id_b64url)
        {
            return Err(Error::PolicyViolation(
                "this YubiKey credential is already enrolled".into(),
            ));
        }
        guard.keys.push(key.clone());
        save_keys(&self.policy.keys_path, &guard.keys)?;
        guard.keys_mtime = fs::symlink_metadata(&self.policy.keys_path)
            .ok()
            .and_then(|m| m.modified().ok());
        guard.enroll_nonce = None;
        Ok(key)
    }

    /// Creates a bounded, single-use challenge for unlocking or approving Gate 1 / Gate 2.
    pub fn issue_challenge(
        &self,
        intent: ActionIntent,
        site: &str,
        canonical_id: &str,
        artifact_digest: &str,
        requester_origin: &str,
    ) -> Result<ChallengeSummary> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        let now = Instant::now();
        guard.pending_challenges.retain(|_, c| now <= c.expires_at);
        if guard.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
            return Err(Error::Bridge(
                "too many pending WebAuthn challenges; finish or wait 60s".into(),
            ));
        }
        if guard.keys.is_empty() {
            return Err(Error::PolicyViolation(
                "no YubiKey enrolled yet; run `wingwalk key add` from terminal first".into(),
            ));
        }

        let mut nonce_bytes = [0_u8; 32];
        let hex_nonce = random_hex(32);
        nonce_bytes.copy_from_slice(&sha256(hex_nonce.as_bytes()));
        let challenge_raw =
            compute_action_challenge(intent, site, canonical_id, artifact_digest, &nonce_bytes);
        let challenge_b64url = b64url_encode(&challenge_raw);
        let challenge_id = random_hex(16);

        guard.pending_challenges.insert(
            challenge_id.clone(),
            PendingChallenge {
                challenge_id: challenge_id.clone(),
                intent,
                site: site.to_owned(),
                canonical_id: canonical_id.to_owned(),
                artifact_digest: artifact_digest.to_owned(),
                challenge_b64url: challenge_b64url.clone(),
                requester_origin: requester_origin.to_owned(),
                expires_at: now + CHALLENGE_TTL,
            },
        );

        let allow_credential_ids = guard
            .keys
            .iter()
            .map(|k| (k.credential_id_b64url.clone(), k.transports.clone()))
            .collect();

        Ok(ChallengeSummary {
            challenge_id,
            intent,
            site: site.to_owned(),
            canonical_id: canonical_id.to_owned(),
            artifact_digest: artifact_digest.to_owned(),
            challenge_b64url,
            allow_credential_ids,
            user_verification: self.policy.user_verification.as_webauthn_str().to_owned(),
        })
    }

    /// Reads an active challenge summary (non-destructive) for rendering `/auth?cid=...`.
    pub fn describe_challenge(&self, challenge_id: &str) -> Result<ChallengeSummary> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        let now = Instant::now();
        guard.pending_challenges.retain(|_, c| now <= c.expires_at);
        let ch = guard
            .pending_challenges
            .get(challenge_id)
            .ok_or_else(|| Error::PolicyViolation("unknown or expired challenge".into()))?
            .clone();
        let allow_credential_ids = guard
            .keys
            .iter()
            .map(|k| (k.credential_id_b64url.clone(), k.transports.clone()))
            .collect();
        Ok(ChallengeSummary {
            challenge_id: ch.challenge_id,
            intent: ch.intent,
            site: ch.site,
            canonical_id: ch.canonical_id,
            artifact_digest: ch.artifact_digest,
            challenge_b64url: ch.challenge_b64url,
            allow_credential_ids,
            user_verification: self.policy.user_verification.as_webauthn_str().to_owned(),
        })
    }

    /// Verifies a signed assertion, burns the challenge atomically, updates `signCount`, and
    /// issues either a RAM-only session token or a single-use 30s Gate approval token.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_challenge(
        &self,
        challenge_id: &str,
        ceremony_origin: &str,
        credential_id_b64url: &str,
        client_data_b64url: &str,
        authenticator_data_b64url: &str,
        signature_b64url: &str,
    ) -> Result<AuthPollResult> {
        let client_bytes = b64url_decode(client_data_b64url)?;
        let auth_bytes = b64url_decode(authenticator_data_b64url)?;
        let sig_bytes = b64url_decode(signature_b64url)?;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        let now = Instant::now();
        // Burn challenge atomically on first attempt so failed attempts cannot retry the same nonce.
        let ch = guard
            .pending_challenges
            .remove(challenge_id)
            .ok_or_else(|| Error::PolicyViolation("unknown or already used challenge".into()))?;
        if now > ch.expires_at {
            return Err(Error::PolicyViolation("WebAuthn challenge expired".into()));
        }

        let req_cred_raw = b64url_decode(credential_id_b64url)?;
        let key_idx = guard
            .keys
            .iter()
            .position(|k| {
                b64url_decode(&k.credential_id_b64url)
                    .is_ok_and(|stored| ct_eq(&stored, &req_cred_raw))
            })
            .ok_or_else(|| Error::PolicyViolation("unrecognized YubiKey credential ID".into()))?;

        let new_count = verify_assertion(
            &guard.keys[key_idx],
            &ch.challenge_b64url,
            ceremony_origin,
            "localhost",
            self.policy.user_verification.requires_uv_flag(),
            &client_bytes,
            &auth_bytes,
            &sig_bytes,
        )?;

        guard.keys[key_idx].sign_count = new_count;
        let key_label = guard.keys[key_idx].label.clone();
        if self.policy.keys_path.exists() {
            save_keys(&self.policy.keys_path, &guard.keys)?;
        }

        let issued_token = match ch.intent {
            ActionIntent::SessionUnlock => {
                let ttl = self.policy.session_ttl_secs.max(60);
                guard.sessions.retain(|_, s| {
                    now.saturating_duration_since(s.created_at).as_secs() < s.ttl_secs
                        && now.saturating_duration_since(s.last_used).as_secs() < SLIDING_IDLE_SECS
                });
                if guard.sessions.len() >= MAX_ACTIVE_SESSIONS {
                    if let Some(oldest_k) = guard
                        .sessions
                        .iter()
                        .min_by_key(|(_, v)| v.last_used)
                        .map(|(k, _)| k.clone())
                    {
                        guard.sessions.remove(&oldest_k);
                    }
                }
                let tok = random_hex(32);
                guard.sessions.insert(
                    sha256_hex(tok.as_bytes()),
                    EphemeralSession {
                        token: tok.clone(),
                        created_at: now,
                        last_used: now,
                        ttl_secs: ttl,
                    },
                );
                tok
            }
            ActionIntent::Gate1Approve | ActionIntent::Gate2Deploy | ActionIntent::Gate1Revert => {
                guard.gate_approvals.retain(|_, a| now <= a.expires_at);
                let tok = random_hex(32);
                guard.gate_approvals.insert(
                    sha256_hex(tok.as_bytes()),
                    GateApproval {
                        token: tok.clone(),
                        intent: ch.intent,
                        site: ch.site.clone(),
                        canonical_id: ch.canonical_id.clone(),
                        artifact_digest: ch.artifact_digest.clone(),
                        expires_at: now + GATE_APPROVAL_TTL,
                    },
                );
                tok
            }
        };

        let result = AuthPollResult {
            intent: ch.intent,
            token: issued_token,
            canonical_id: ch.canonical_id,
            artifact_digest: ch.artifact_digest,
            key_label,
            requester_origin: ch.requester_origin,
            expires_at: now + RESULT_TTL,
        };
        guard.completed_results.retain(|_, r| now <= r.expires_at);
        guard
            .completed_results
            .insert(challenge_id.to_owned(), result.clone());
        Ok(result)
    }

    /// Consumes a completed ceremony result once for the matching requester origin or exact localhost ceremony origin.
    pub fn take_result(
        &self,
        challenge_id: &str,
        origin: &str,
        ceremony_origin: &str,
    ) -> Option<AuthPollResult> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        let now = Instant::now();
        guard.completed_results.retain(|_, r| now <= r.expires_at);
        let peek = guard.completed_results.get(challenge_id)?;
        let req_matches = peek.requester_origin.eq_ignore_ascii_case(origin)
            || origin.eq_ignore_ascii_case(ceremony_origin);
        if !req_matches {
            return None;
        }
        guard.completed_results.remove(challenge_id)
    }

    /// Validates a RAM-only session bearer token and refreshes its sliding idle deadline.
    pub fn validate_session(&self, bearer_token: &str) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        let now = Instant::now();
        guard.sessions.retain(|_, s| {
            now.saturating_duration_since(s.created_at).as_secs() < s.ttl_secs
                && now.saturating_duration_since(s.last_used).as_secs() < SLIDING_IDLE_SECS
        });
        let digest = sha256_hex(bearer_token.trim().as_bytes());
        if let Some(sess) = guard.sessions.get_mut(&digest)
            && ct_eq(sess.token.as_bytes(), bearer_token.trim().as_bytes())
        {
            sess.last_used = now;
            return true;
        }
        false
    }

    /// Revokes a live RAM-only session token (used by `POST /api/auth/logout` or Lock button).
    pub fn revoke_session(&self, bearer_token: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let digest = sha256_hex(bearer_token.trim().as_bytes());
        guard.sessions.remove(&digest);
    }

    /// Consumes a single-use Gate approval token, verifying intent, site, job ID, and live artifact digest.
    pub fn consume_gate_approval(
        &self,
        approval_token: &str,
        expected_intent: ActionIntent,
        expected_site: &str,
        expected_canonical_id: &str,
        expected_artifact_digest: &str,
    ) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keys_if_changed(&mut guard);
        let now = Instant::now();
        let digest = sha256_hex(approval_token.trim().as_bytes());
        let Some(rec) = guard.gate_approvals.remove(&digest) else {
            return Err(Error::PolicyViolation(
                "missing or already-used YubiKey gate approval token".into(),
            ));
        };
        if now > rec.expires_at {
            return Err(Error::PolicyViolation(
                "YubiKey gate approval token expired".into(),
            ));
        }
        if !ct_eq(rec.token.as_bytes(), approval_token.trim().as_bytes()) {
            return Err(Error::PolicyViolation("invalid gate approval token".into()));
        }
        if rec.intent != expected_intent {
            return Err(Error::PolicyViolation(format!(
                "gate token intent mismatch: signed for `{}`, attempted `{}`",
                rec.intent.as_str(),
                expected_intent.as_str()
            )));
        }
        if rec.site != expected_site || rec.canonical_id != expected_canonical_id {
            return Err(Error::PolicyViolation(
                "gate token site or job ID mismatch".into(),
            ));
        }
        if !ct_eq(
            rec.artifact_digest.as_bytes(),
            expected_artifact_digest.as_bytes(),
        ) {
            return Err(Error::PolicyViolation(
                "TOCTOU protection: staged diff changed since YubiKey approval was signed".into(),
            ));
        }
        Ok(())
    }

    /// Revokes an enrolled key by ID or label and persists `keys.toml`.
    pub fn revoke_key(&self, id_or_label: &str) -> Result<bool> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.keys.len();
        guard
            .keys
            .retain(|k| k.id != id_or_label && !k.label.eq_ignore_ascii_case(id_or_label));
        let removed = guard.keys.len() < before;
        if removed {
            save_keys(&self.policy.keys_path, &guard.keys)?;
        }
        Ok(removed)
    }

    /// Registers a key in memory (for unit tests without filesystem).
    pub fn insert_test_key(&self, key: EnrolledKey) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.keys.push(key);
    }
}
