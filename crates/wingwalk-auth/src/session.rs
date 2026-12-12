#![forbid(unsafe_code)]

//! Stateful WebAuthn ceremony manager, origin/site-scoped ephemeral sessions, PKCE result binding,
//! and single-use risk-tiered gate approval tokens.
//!
//! Zero process-global mutable statics: all state lives inside [`WebAuthnManager`] with an
//! injected [`Clock`] (`SystemClock` in production, `MockClock` in tests).

use crate::attestation::AttestationPolicy;
use crate::error::{AuthError, Result};
use crate::webauthn::{
    ActionIntent, AssertionVerifyInput, EnrolledKey, RegistrationVerifyInput, encode_b64url,
    load_keys, read_regular_file_nofollow, save_keys, verify_assertion, verify_registration,
};
use crate::x509::{ParsedCert, parse_pem_certs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use wingwalk_core::clock::{Clock, SystemClock};
use wingwalk_core::config::{UserVerificationPolicy, WebAuthnConfig, WebAuthnMode};
use wingwalk_core::crypto::{SecretBytes, ct_eq, random_bytes, random_hex, sha256_hex};
use wingwalk_protocol::{AuthTier, RiskTier};

/// Maximum concurrent pending WebAuthn challenges globally.
pub const MAX_PENDING_CHALLENGES: usize = 32;
/// Maximum concurrent pending WebAuthn challenges per requesting origin (prevents DoS eviction).
pub const MAX_PENDING_PER_ORIGIN: usize = 4;
/// Maximum concurrent active sessions.
pub const MAX_ACTIVE_SESSIONS: usize = 16;
/// Maximum staged completed ceremony results awaiting PKCE pickup.
pub const MAX_PENDING_RESULTS: usize = 64;
/// Maximum active unconsumed single-use gate approval tokens.
pub const MAX_GATE_APPROVALS: usize = 64;
/// Maximum size of a configured `trust_anchors_pem_path` bundle (`1 MiB`).
const MAX_TRUST_ANCHORS_PEM_BYTES: u64 = 1024 * 1024;
/// Assertion challenge lifetime (60s).
pub const CHALLENGE_TTL_MS: u64 = 60_000;
/// Enrollment challenge lifetime (120s).
pub const ENROLL_TTL_MS: u64 = 120_000;
/// Single-use gate approval token lifetime (30s).
pub const GATE_APPROVAL_TTL_MS: u64 = 30_000;
/// Completed ceremony pickup window (60s).
pub const RESULT_TTL_MS: u64 = 60_000;
/// Sliding idle inactivity timeout cap (1 hour).
pub const SLIDING_IDLE_SECS: u64 = 3_600;
/// Hard workday absolute session cap (8 hours; overrides higher config values).
pub const WORKDAY_SESSION_CAP_SECS: u64 = 28_800;

/// Runtime WebAuthn policy built from [`WebAuthnConfig`] plus attestation trust roots.
#[derive(Clone, Debug)]
pub struct WebAuthnPolicy {
    pub mode: WebAuthnMode,
    pub auth_tier: AuthTier,
    pub user_verification: UserVerificationPolicy,
    pub require_yubikey_aaguid: bool,
    pub allowed_aaguids: Vec<String>,
    pub trust_anchors: Vec<ParsedCert>,
    pub pinned_leaf_fingerprints_sha256: Vec<String>,
    pub allow_self_attestation_in_passkey: bool,
    pub keys_path: PathBuf,
    pub session_ttl_secs: u64,
}

impl Default for WebAuthnPolicy {
    fn default() -> Self {
        Self {
            mode: WebAuthnMode::Off,
            auth_tier: AuthTier::HardwareKeyStrict,
            user_verification: UserVerificationPolicy::Required,
            require_yubikey_aaguid: false,
            allowed_aaguids: Vec::new(),
            trust_anchors: Vec::new(),
            pinned_leaf_fingerprints_sha256: Vec::new(),
            allow_self_attestation_in_passkey: false,
            keys_path: PathBuf::from(".config/wingwalk/keys.toml"),
            session_ttl_secs: WORKDAY_SESSION_CAP_SECS,
        }
    }
}

impl WebAuthnPolicy {
    /// Constructs a runtime policy from declarative [`WebAuthnConfig`] without performing disk I/O.
    ///
    /// Callers configuring `trust_anchors_pem_path` should prefer [`Self::try_from_config`] so
    /// pinned PEM CA trust anchors are loaded and validated fail-closed.
    #[must_use]
    pub fn from_config(cfg: &WebAuthnConfig) -> Self {
        Self {
            mode: cfg.mode,
            auth_tier: cfg.auth_tier,
            user_verification: cfg.user_verification,
            require_yubikey_aaguid: cfg.require_yubikey_aaguid,
            allowed_aaguids: cfg.allowed_aaguids.clone(),
            trust_anchors: Vec::new(),
            pinned_leaf_fingerprints_sha256: cfg.pinned_leaf_fingerprints_sha256.clone(),
            allow_self_attestation_in_passkey: false,
            keys_path: cfg
                .keys_path
                .clone()
                .unwrap_or_else(|| PathBuf::from(".config/wingwalk/keys.toml")),
            session_ttl_secs: cfg.session_ttl_secs,
        }
    }

    /// Constructs a runtime policy from declarative [`WebAuthnConfig`], loading
    /// `trust_anchors_pem_path` (if set) via `O_NOFOLLOW` regular-file inspection and failing
    /// closed on symlinks, unreadable files, malformed PEM, or empty bundles.
    pub fn try_from_config(cfg: &WebAuthnConfig) -> Result<Self> {
        let mut policy = Self::from_config(cfg);
        for pin in &policy.pinned_leaf_fingerprints_sha256 {
            if pin.trim().len() != 64 || !pin.trim().bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AuthError::Config(
                    "attestation leaf fingerprints must be 64 hexadecimal characters".into(),
                ));
            }
        }
        if let Some(ref pem_path_raw) = cfg.trust_anchors_pem_path {
            let trimmed = pem_path_raw.trim();
            if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
                return Err(AuthError::Config(
                    "trust_anchors_pem_path must be a non-empty path without control characters"
                        .into(),
                ));
            }
            let pem_text = read_regular_file_nofollow(
                Path::new(trimmed),
                MAX_TRUST_ANCHORS_PEM_BYTES,
                false,
                "trust anchors PEM file",
            )?;
            let anchors = parse_pem_certs(&pem_text)?;
            if anchors.is_empty() {
                return Err(AuthError::Config(format!(
                    "trust_anchors_pem_path `{trimmed}` contains no PEM CERTIFICATE blocks"
                )));
            }
            policy.trust_anchors = anchors;
        }
        Ok(policy)
    }

    /// Builds an [`AttestationPolicy`] view for registration verification.
    #[must_use]
    pub fn attestation_policy(&self) -> AttestationPolicy {
        AttestationPolicy {
            auth_tier: self.auth_tier,
            require_yubikey_aaguid: self.require_yubikey_aaguid,
            allowed_aaguids: self.allowed_aaguids.clone(),
            trust_anchors: self.trust_anchors.clone(),
            pinned_leaf_fingerprints_sha256: self.pinned_leaf_fingerprints_sha256.clone(),
            allow_self_attestation_in_passkey: self.allow_self_attestation_in_passkey,
        }
    }

    /// Effective absolute session TTL clamped to `[60s, WORKDAY_SESSION_CAP_SECS]`.
    #[must_use]
    pub fn effective_abs_ttl_secs(&self) -> u64 {
        self.session_ttl_secs.clamp(60, WORKDAY_SESSION_CAP_SECS)
    }

    /// Effective sliding idle timeout clamped to `[60s, SLIDING_IDLE_SECS]` and `<= abs_ttl`.
    #[must_use]
    pub fn effective_idle_ttl_secs(&self) -> u64 {
        self.effective_abs_ttl_secs().min(SLIDING_IDLE_SECS)
    }
}

/// Request parameters to begin a WebAuthn assertion ceremony.
#[derive(Clone, Debug)]
pub struct ChallengeIssueRequest {
    pub intent: ActionIntent,
    pub site: Option<String>,
    pub canonical_id: Option<String>,
    pub artifact_digest: Option<String>,
    pub risk_tier: RiskTier,
    pub summary: String,
    pub rp_id: String,
    pub ceremony_origin: String,
    /// Calling surface origin (e.g. `http://localhost:3000` or `chrome-extension://...`) bound to
    /// the resulting session and PKCE pickup.
    pub caller_origin: String,
    /// Optional PKCE S256 commitment (`sha256_hex(result_verifier)`) required on `take_result`.
    pub result_challenge_sha256_hex: Option<String>,
}

/// Public WebAuthn challenge issued to the `/auth` ceremony page.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedChallenge {
    pub request_id: String,
    pub challenge_b64url: String,
    pub rp_id: String,
    pub intent: ActionIntent,
    pub risk_tier: RiskTier,
    pub user_verification: String,
    pub allow_credential_ids: Vec<String>,
    pub summary: String,
    pub expires_in_secs: u64,
}

/// Public enrollment challenge issued to `/auth` for registering a new key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedEnrollChallenge {
    pub request_id: String,
    pub challenge_b64url: String,
    pub rp_id: String,
    pub user_id_b64url: String,
    pub user_verification: String,
    pub authenticator_attachment: String,
    pub attestation: String,
    pub exclude_credential_ids: Vec<String>,
    pub expires_in_secs: u64,
}

/// Completed WebAuthn ceremony result picked up by the originating widget/extension via PKCE.
///
/// Custom `Debug` redacts bearer tokens so they can never leak into logs or panic messages.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletedAuthResult {
    pub site: Option<String>,
    pub intent: ActionIntent,
    pub key_id: String,
    pub auth_tier: AuthTier,
    pub risk_tier: RiskTier,
    pub uv_verified: bool,
    pub session_token: Option<String>,
    pub gate_approval_token: Option<String>,
    pub expires_in_secs: u64,
}

impl fmt::Debug for CompletedAuthResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletedAuthResult")
            .field("intent", &self.intent)
            .field("key_id", &self.key_id)
            .field("auth_tier", &self.auth_tier)
            .field("risk_tier", &self.risk_tier)
            .field("uv_verified", &self.uv_verified)
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "gate_approval_token",
                &self.gate_approval_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Read-only metadata snapshot for a validated session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub origin: String,
    pub site: Option<String>,
    pub key_id: String,
    pub auth_tier: AuthTier,
    pub remaining_abs_secs: u64,
    pub remaining_idle_secs: u64,
}

/// Verified receipt returned when a single-use gate approval token is consumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateApprovalReceipt {
    pub action_binding: Option<String>,
    pub site: Option<String>,
    pub canonical_id: Option<String>,
    pub artifact_digest: Option<String>,
    pub caller_origin: String,
    pub intent: ActionIntent,
    pub key_id: String,
    pub auth_tier: AuthTier,
    pub risk_tier: RiskTier,
    pub uv_verified: bool,
}

struct PendingChallenge {
    action_binding: Option<String>,
    request_id: String,
    challenge_b64url: String,
    intent: ActionIntent,
    site: Option<String>,
    canonical_id: Option<String>,
    artifact_digest: Option<String>,
    risk_tier: RiskTier,
    rp_id: String,
    ceremony_origin: String,
    caller_origin: String,
    result_challenge_sha256_hex: Option<String>,
    expires_at_mono_ms: u64,
}

struct PendingEnroll {
    challenge_b64url: String,
    rp_id: String,
    ceremony_origin: String,
    caller_origin: String,
    expires_at_mono_ms: u64,
}

struct EphemeralSession {
    token: SecretBytes,
    origin: String,
    site: Option<String>,
    key_id: String,
    auth_tier: AuthTier,
    created_at_mono_ms: u64,
    last_used_mono_ms: u64,
    abs_limit_ms: u64,
    idle_limit_ms: u64,
}

impl EphemeralSession {
    fn is_expired(&self, now_mono_ms: u64) -> bool {
        now_mono_ms.saturating_sub(self.created_at_mono_ms) >= self.abs_limit_ms
            || now_mono_ms.saturating_sub(self.last_used_mono_ms) >= self.idle_limit_ms
    }

    fn matches_scope(&self, origin: &str, site: Option<&str>) -> bool {
        if self.origin != origin {
            return false;
        }
        match (&self.site, site) {
            (Some(bound), Some(req)) => bound == req,
            (Some(_), None) => false,
            (None, _) => true,
        }
    }
}

struct PendingResult {
    caller_origin: String,
    result_challenge_sha256_hex: Option<String>,
    result: CompletedAuthResult,
    expires_at_mono_ms: u64,
}

struct GateApproval {
    action_binding: Option<String>,
    token: SecretBytes,
    caller_origin: String,
    intent: ActionIntent,
    site: Option<String>,
    canonical_id: Option<String>,
    artifact_digest: Option<String>,
    risk_tier: RiskTier,
    key_id: String,
    auth_tier: AuthTier,
    uv_verified: bool,
    expires_at_mono_ms: u64,
}

struct ManagerState {
    keys: Vec<EnrolledKey>,
    pending_challenges: BTreeMap<String, PendingChallenge>,
    pending_enrolls: BTreeMap<String, PendingEnroll>,
    sessions: Vec<EphemeralSession>,
    pending_results: BTreeMap<String, PendingResult>,
    gate_approvals: Vec<GateApproval>,
}

fn eligible_hardware_key(key: &EnrolledKey) -> bool {
    key.auth_tier == AuthTier::HardwareKeyStrict
        && key.attestation_verified
        && !key.legacy_unattested
}

/// Thread-safe WebAuthn manager owning enrolled keys, challenges, sessions, and gate approvals.
pub struct WebAuthnManager {
    policy: WebAuthnPolicy,
    clock: Arc<dyn Clock>,
    state: Mutex<ManagerState>,
}

impl WebAuthnManager {
    /// Creates a [`WebAuthnManager`] using [`SystemClock`] and loads enrolled keys from `policy.keys_path`.
    pub fn new(policy: WebAuthnPolicy) -> Result<Self> {
        Self::with_clock(policy, Arc::new(SystemClock))
    }

    /// Creates a [`WebAuthnManager`] with an injected [`Clock`] (e.g., [`wingwalk_core::MockClock`]).
    pub fn with_clock(policy: WebAuthnPolicy, clock: Arc<dyn Clock>) -> Result<Self> {
        let keys = load_keys(&policy.keys_path)?;
        if policy.mode != WebAuthnMode::Off
            && policy.auth_tier == AuthTier::HardwareKeyStrict
            && keys.iter().any(|key| !key.legacy_unattested)
            && !keys.iter().any(eligible_hardware_key)
        {
            return Err(AuthError::PolicyViolation(
                "no eligible hardware credential in the existing store. Preserve the store, configure a separate unused [webauthn].keys_path filename and trusted attestation settings, then restart to enroll a hardware key".into()
            ));
        }
        Ok(Self {
            policy,
            clock,
            state: Mutex::new(ManagerState {
                keys,
                pending_challenges: BTreeMap::new(),
                pending_enrolls: BTreeMap::new(),
                sessions: Vec::new(),
                pending_results: BTreeMap::new(),
                gate_approvals: Vec::new(),
            }),
        })
    }

    /// Returns a reference to the active [`WebAuthnPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &WebAuthnPolicy {
        &self.policy
    }

    /// Returns a snapshot of enrolled keys.
    pub fn enrolled_keys(&self) -> Vec<EnrolledKey> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.keys.clone()
    }

    /// Returns `true` if `challenge_id` currently references a live (non-expired) pending
    /// assertion or enrollment challenge. Runs expiry GC first so callers accurately return
    /// HTTP `410 Gone` for expired challenges.
    #[must_use]
    pub fn is_challenge_pending(&self, challenge_id: &str) -> bool {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);
        guard.pending_challenges.contains_key(challenge_id)
            || guard.pending_enrolls.contains_key(challenge_id)
    }

    fn gc_locked(state: &mut ManagerState, now_mono_ms: u64) {
        state
            .pending_challenges
            .retain(|_, c| now_mono_ms < c.expires_at_mono_ms);
        state
            .pending_enrolls
            .retain(|_, c| now_mono_ms < c.expires_at_mono_ms);
        state.sessions.retain(|s| !s.is_expired(now_mono_ms));
        state
            .pending_results
            .retain(|_, r| now_mono_ms < r.expires_at_mono_ms);
        state
            .gate_approvals
            .retain(|g| now_mono_ms < g.expires_at_mono_ms);
    }

    /// Issues an enrollment challenge for registering a new authenticator.
    pub fn issue_enroll_challenge(
        &self,
        rp_id: &str,
        ceremony_origin: &str,
        caller_origin: &str,
    ) -> Result<IssuedEnrollChallenge> {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);

        let origin_count = guard
            .pending_enrolls
            .values()
            .filter(|c| c.caller_origin == caller_origin)
            .count();
        if origin_count >= MAX_PENDING_PER_ORIGIN
            || guard.pending_enrolls.len() >= MAX_PENDING_CHALLENGES
        {
            return Err(AuthError::PolicyViolation(
                "too many pending WebAuthn enrollment challenges".into(),
            ));
        }

        let request_id = format!("enr-{}", random_hex(12));
        let challenge_b64url = encode_b64url(random_bytes(32).expose_secret());
        let user_id_b64url = encode_b64url(random_bytes(16).expose_secret());
        let exclude_credential_ids: Vec<String> = guard
            .keys
            .iter()
            .map(|k| k.credential_id_b64url.clone())
            .collect();

        guard.pending_enrolls.insert(
            request_id.clone(),
            PendingEnroll {
                challenge_b64url: challenge_b64url.clone(),
                rp_id: rp_id.to_owned(),
                ceremony_origin: ceremony_origin.to_owned(),
                caller_origin: caller_origin.to_owned(),
                expires_at_mono_ms: now_mono.saturating_add(ENROLL_TTL_MS),
            },
        );

        let (attachment, attestation) = match self.policy.auth_tier {
            AuthTier::HardwareKeyStrict => ("cross-platform", "direct"),
            AuthTier::PlatformPasskey => ("platform", "none"),
        };

        Ok(IssuedEnrollChallenge {
            request_id,
            challenge_b64url,
            rp_id: rp_id.to_owned(),
            user_id_b64url,
            user_verification: self.policy.user_verification.as_webauthn_str().to_owned(),
            authenticator_attachment: attachment.to_owned(),
            attestation: attestation.to_owned(),
            exclude_credential_ids,
            expires_in_secs: ENROLL_TTL_MS / 1000,
        })
    }

    /// Reload after taking the cross-process lock. Never replace a newer
    /// counter or erase a key that was enrolled by a different launcher.
    fn locked_keys(&self, known: &[EnrolledKey]) -> Result<(std::fs::File, Vec<EnrolledKey>)> {
        let parent = self
            .policy
            .keys_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let lock = wingwalk_core::migrate::lock_key_store(parent)?;
        let current = load_keys(&self.policy.keys_path)?;
        // An external removal or replacement needs a fresh authorization context.
        if known.iter().any(|old| {
            !current.iter().any(|k| {
                k.id == old.id
                    && k.credential_id_b64url == old.credential_id_b64url
                    && k.pubkey_sec1_hex == old.pubkey_sec1_hex
                    && k.sign_count >= old.sign_count
                    && k.auth_tier == old.auth_tier
                    && k.attestation_verified == old.attestation_verified
                    && k.legacy_unattested == old.legacy_unattested
            })
        }) {
            return Err(AuthError::PolicyViolation(
                "credential store changed, restart Wingwalk".into(),
            ));
        }
        Ok((lock, current))
    }

    /// Completes a registration ceremony, verifies attestation, and atomically persists `keys.toml`.
    pub fn complete_registration(
        &self,
        request_id: &str,
        label: &str,
        attestation_object_b64url: &str,
        client_data_json_b64url: &str,
        transports: &[String],
    ) -> Result<EnrolledKey> {
        let now_mono = self.clock.monotonic_ms();
        let now_unix_secs = (self.clock.now_ms() / 1000) as i64;

        let pending = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            Self::gc_locked(&mut guard, now_mono);
            guard.pending_enrolls.remove(request_id).ok_or_else(|| {
                AuthError::Expired("enrollment challenge not found or expired".into())
            })?
        };

        let att_policy = self.policy.attestation_policy();
        let require_uv = self.policy.user_verification.requires_uv_flag();
        let enrolled = verify_registration(&RegistrationVerifyInput {
            label,
            attestation_object_b64url,
            client_data_json_b64url,
            transports,
            expected_challenge_b64url: &pending.challenge_b64url,
            expected_rp_id: &pending.rp_id,
            expected_origin: &pending.ceremony_origin,
            require_uv,
            attestation_policy: &att_policy,
            now_unix_secs,
        })?;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (_store_lock, mut next_keys) = self.locked_keys(&guard.keys)?;
        if guard.keys.len() != next_keys.len() {
            return Err(AuthError::PolicyViolation(
                "another enrollment completed, restart Wingwalk and authorize again".into(),
            ));
        }
        if next_keys
            .iter()
            .any(|k| k.credential_id_b64url == enrolled.credential_id_b64url)
        {
            return Err(AuthError::PolicyViolation(
                "authenticator credential is already enrolled".into(),
            ));
        }
        next_keys.push(enrolled.clone());
        save_keys(&self.policy.keys_path, &next_keys)?;
        guard.keys = next_keys;
        Ok(enrolled)
    }

    /// Initial enrollment may also recover a legacy-only store after migration.
    /// Never allow bootstrap to bypass an existing usable signing key.
    pub fn needs_enrollment(&self) -> bool {
        self.enrolled_keys()
            .iter()
            .all(|k| self.policy.auth_tier == AuthTier::HardwareKeyStrict && k.legacy_unattested)
    }

    #[must_use]
    pub fn enrollment_ready(&self) -> bool {
        self.policy.auth_tier == AuthTier::PlatformPasskey
            || !self.policy.trust_anchors.is_empty()
            || !self.policy.pinned_leaf_fingerprints_sha256.is_empty()
    }

    /// Issues an assertion challenge bound to `(intent, site, canonical_id, artifact_digest, risk_tier, caller_origin, pkce)`.
    pub fn issue_challenge(&self, req: ChallengeIssueRequest) -> Result<IssuedChallenge> {
        self.issue_bound_challenge(req, None)
    }

    /// Binds a server-owned snapshot of the complete action to the signature and receipt.
    pub fn issue_bound_challenge(
        &self,
        req: ChallengeIssueRequest,
        action_binding: Option<String>,
    ) -> Result<IssuedChallenge> {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);

        if guard.keys.is_empty() {
            return Err(AuthError::PolicyViolation(
                "no WebAuthn keys enrolled; register a security key first".into(),
            ));
        }

        let origin_count = guard
            .pending_challenges
            .values()
            .filter(|c| c.caller_origin == req.caller_origin)
            .count();
        if origin_count >= MAX_PENDING_PER_ORIGIN
            || guard.pending_challenges.len() >= MAX_PENDING_CHALLENGES
        {
            return Err(AuthError::PolicyViolation(
                "too many pending WebAuthn assertion challenges".into(),
            ));
        }

        if let Some(ref pkce) = req.result_challenge_sha256_hex
            && (pkce.len() != 64 || !pkce.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(AuthError::InvalidInput(
                "result_challenge_sha256_hex must be a 64-char SHA-256 hex digest".into(),
            ));
        }

        let request_id = format!("req-{}", random_hex(12));
        let nonce_hex = random_hex(16);
        // Unambiguous length-prefixed canonical framing prevents delimiter collisions and binds
        // `caller_origin` directly into the signed WebAuthn challenge digest.
        let mut challenge_preimage = Vec::with_capacity(256);
        let push_lp = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        push_lp(&mut challenge_preimage, "wingwalk-v2");
        push_lp(&mut challenge_preimage, req.intent.as_str());
        push_lp(&mut challenge_preimage, req.site.as_deref().unwrap_or("*"));
        push_lp(
            &mut challenge_preimage,
            req.canonical_id.as_deref().unwrap_or("-"),
        );
        push_lp(
            &mut challenge_preimage,
            req.artifact_digest.as_deref().unwrap_or("-"),
        );
        push_lp(&mut challenge_preimage, req.risk_tier.label());
        push_lp(&mut challenge_preimage, &req.caller_origin);
        push_lp(
            &mut challenge_preimage,
            action_binding.as_deref().unwrap_or(""),
        );
        push_lp(
            &mut challenge_preimage,
            req.result_challenge_sha256_hex.as_deref().unwrap_or(""),
        );
        push_lp(&mut challenge_preimage, &nonce_hex);
        let challenge_b64url = encode_b64url(&wingwalk_core::crypto::sha256(&challenge_preimage));

        let allow_credential_ids: Vec<String> = guard
            .keys
            .iter()
            .filter(|k| match self.policy.auth_tier {
                AuthTier::PlatformPasskey => true,
                AuthTier::HardwareKeyStrict => eligible_hardware_key(k),
            })
            .map(|k| k.credential_id_b64url.clone())
            .collect();
        if allow_credential_ids.is_empty() {
            return Err(AuthError::PolicyViolation(
                "no enrolled keys satisfy the configured AuthTier (unattested/legacy keys rejected in HardwareKeyStrict)".into(),
            ));
        }

        let uv_required = self.policy.user_verification.requires_uv_flag()
            || req.risk_tier.requires_hardware_key();
        let uv_str = if uv_required {
            "required"
        } else {
            self.policy.user_verification.as_webauthn_str()
        };

        guard.pending_challenges.insert(
            request_id.clone(),
            PendingChallenge {
                action_binding,
                request_id: request_id.clone(),
                challenge_b64url: challenge_b64url.clone(),
                intent: req.intent,
                site: req.site,
                canonical_id: req.canonical_id,
                artifact_digest: req.artifact_digest,
                risk_tier: req.risk_tier,
                rp_id: req.rp_id.clone(),
                ceremony_origin: req.ceremony_origin,
                caller_origin: req.caller_origin,
                result_challenge_sha256_hex: req
                    .result_challenge_sha256_hex
                    .map(|s| s.to_ascii_lowercase()),
                expires_at_mono_ms: now_mono.saturating_add(CHALLENGE_TTL_MS),
            },
        );

        Ok(IssuedChallenge {
            request_id,
            challenge_b64url,
            rp_id: req.rp_id,
            intent: req.intent,
            risk_tier: req.risk_tier,
            user_verification: uv_str.to_owned(),
            allow_credential_ids,
            summary: req.summary,
            expires_in_secs: CHALLENGE_TTL_MS / 1000,
        })
    }

    /// Completes an assertion ceremony, updates persisted `signCount`, and stages either an
    /// origin/site-scoped session token or a single-use gate approval token for PKCE pickup.
    pub fn complete_assertion(
        &self,
        request_id: &str,
        credential_id_b64url: &str,
        authenticator_data_b64url: &str,
        client_data_json_b64url: &str,
        signature_b64url: &str,
    ) -> Result<CompletedAuthResult> {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);

        let pending = guard
            .pending_challenges
            .remove(request_id)
            .ok_or_else(|| AuthError::Expired("assertion challenge not found or expired".into()))?;

        let (_store_lock, current) = self.locked_keys(&guard.keys)?;
        guard.keys = current;
        let key_idx = guard
            .keys
            .iter()
            .position(|k| {
                ct_eq(
                    k.credential_id_b64url.as_bytes(),
                    credential_id_b64url.trim().as_bytes(),
                )
            })
            .ok_or_else(|| AuthError::Auth("unknown credentialId".into()))?;

        let require_uv = self.policy.user_verification.requires_uv_flag()
            || pending.risk_tier.requires_hardware_key();
        let verified = verify_assertion(
            &guard.keys[key_idx],
            &AssertionVerifyInput {
                credential_id_b64url,
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
                expected_challenge_b64url: &pending.challenge_b64url,
                expected_rp_id: &pending.rp_id,
                expected_origin: &pending.ceremony_origin,
                require_uv,
                policy_tier: self.policy.auth_tier,
            },
        )?;

        // Persist updated sign_count atomically BEFORE minting session/gate tokens.
        let mut updated_keys = guard.keys.clone();
        updated_keys[key_idx].sign_count = verified.new_sign_count;
        save_keys(&self.policy.keys_path, &updated_keys)?;
        guard.keys = updated_keys;

        let result = match pending.intent {
            ActionIntent::SessionUnlock => {
                let raw_tok = format!("wws-{}", random_hex(32));
                let abs_secs = self.policy.effective_abs_ttl_secs();
                let idle_secs = self.policy.effective_idle_ttl_secs();

                if guard.sessions.len() >= MAX_ACTIVE_SESSIONS {
                    guard.sessions.remove(0);
                }
                guard.sessions.push(EphemeralSession {
                    token: SecretBytes::new(raw_tok.as_bytes().to_vec()),
                    origin: pending.caller_origin.clone(),
                    site: pending.site.clone(),
                    key_id: verified.key_id.clone(),
                    auth_tier: verified.key_auth_tier,
                    created_at_mono_ms: now_mono,
                    last_used_mono_ms: now_mono,
                    abs_limit_ms: abs_secs.saturating_mul(1000),
                    idle_limit_ms: idle_secs.saturating_mul(1000),
                });

                CompletedAuthResult {
                    site: pending.site.clone(),
                    intent: pending.intent,
                    key_id: verified.key_id,
                    auth_tier: verified.key_auth_tier,
                    risk_tier: pending.risk_tier,
                    uv_verified: verified.uv_verified,
                    session_token: Some(raw_tok),
                    gate_approval_token: None,
                    expires_in_secs: abs_secs,
                }
            }
            ActionIntent::Gate1Approve
            | ActionIntent::Gate2Deploy
            | ActionIntent::Gate1Revert
            | ActionIntent::EnrollKey => {
                if guard.gate_approvals.len() >= MAX_GATE_APPROVALS {
                    return Err(AuthError::PolicyViolation(
                        "too many unconsumed gate approval tokens".into(),
                    ));
                }
                let raw_tok = format!("wwg-{}", random_hex(32));
                guard.gate_approvals.push(GateApproval {
                    action_binding: pending.action_binding,
                    token: SecretBytes::new(raw_tok.as_bytes().to_vec()),
                    caller_origin: pending.caller_origin.clone(),
                    intent: pending.intent,
                    site: pending.site.clone(),
                    canonical_id: pending.canonical_id.clone(),
                    artifact_digest: pending.artifact_digest.clone(),
                    risk_tier: pending.risk_tier,
                    key_id: verified.key_id.clone(),
                    auth_tier: verified.key_auth_tier,
                    uv_verified: verified.uv_verified,
                    expires_at_mono_ms: now_mono.saturating_add(GATE_APPROVAL_TTL_MS),
                });

                CompletedAuthResult {
                    site: pending.site.clone(),
                    intent: pending.intent,
                    key_id: verified.key_id,
                    auth_tier: verified.key_auth_tier,
                    risk_tier: pending.risk_tier,
                    uv_verified: verified.uv_verified,
                    session_token: None,
                    gate_approval_token: Some(raw_tok),
                    expires_in_secs: GATE_APPROVAL_TTL_MS / 1000,
                }
            }
        };

        if guard.pending_results.len() >= MAX_PENDING_RESULTS
            && let Some(oldest_key) = guard
                .pending_results
                .iter()
                .min_by_key(|(_, r)| r.expires_at_mono_ms)
                .map(|(k, _)| k.clone())
        {
            guard.pending_results.remove(&oldest_key);
        }
        guard.pending_results.insert(
            pending.request_id,
            PendingResult {
                caller_origin: pending.caller_origin,
                result_challenge_sha256_hex: pending.result_challenge_sha256_hex,
                result: result.clone(),
                expires_at_mono_ms: now_mono.saturating_add(RESULT_TTL_MS),
            },
        );

        Ok(result)
    }

    /// Retrieves and consumes a completed ceremony result, enforcing caller origin binding AND
    /// PKCE `result_verifier` verification when a `result_challenge_sha256_hex` was bound.
    ///
    /// On origin or PKCE mismatch, the staged result is NOT consumed so a cross-origin attacker
    /// cannot burn or steal the legitimate caller's result.
    pub fn take_result(
        &self,
        request_id: &str,
        caller_origin: &str,
        result_verifier: Option<&str>,
    ) -> Result<CompletedAuthResult> {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);

        {
            let entry = guard
                .pending_results
                .get(request_id)
                .ok_or_else(|| AuthError::Expired("auth result not found or expired".into()))?;
            if entry.caller_origin != caller_origin {
                return Err(AuthError::Auth(
                    "caller origin mismatch on auth result pickup".into(),
                ));
            }
            if let Some(ref expected_sha256) = entry.result_challenge_sha256_hex {
                let verifier = result_verifier.ok_or_else(|| {
                    AuthError::Auth("missing required PKCE resultVerifier".into())
                })?;
                let computed = sha256_hex(verifier.as_bytes());
                if !ct_eq(computed.as_bytes(), expected_sha256.as_bytes()) {
                    return Err(AuthError::Auth(
                        "PKCE resultVerifier does not match resultChallenge".into(),
                    ));
                }
            }
        }

        let entry = guard
            .pending_results
            .remove(request_id)
            .expect("entry validated above");
        Ok(entry.result)
    }

    /// Prove possession of a live, scoped session without sending its bearer
    /// credential to an unverified loopback server or extending its lifetime.
    pub fn handshake_proof(
        &self,
        hint: &str,
        origin: &str,
        site: &str,
        nonce: &str,
    ) -> Result<(String, String)> {
        use wingwalk_core::crypto::{hkdf_sha256, hmac_sha256_hex, to_hex};
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut state, self.clock.monotonic_ms());
        let session = state
            .sessions
            .iter()
            .find(|sess| {
                sess.matches_scope(origin, Some(site))
                    && ct_eq(
                        sha256_hex(sess.token.expose_secret()).as_bytes(),
                        hint.as_bytes(),
                    )
            })
            .ok_or_else(|| AuthError::Auth("no matching active session".into()))?;
        let key = session.token.expose_secret();
        let proof = hmac_sha256_hex(
            key,
            format!("wingwalk-server-proof:{nonce}:{origin}").as_bytes(),
        );
        let derived = hkdf_sha256(
            key,
            Some(nonce.as_bytes()),
            format!("wingwalk-v2-session:{origin}:{site}").as_bytes(),
            32,
        )
        .map_err(|e| AuthError::Auth(e.to_string()))?;
        Ok((proof, to_hex(derived.expose_secret())))
    }

    /// Validates an ephemeral session token for `(origin, site)` and refreshes its sliding idle
    /// timestamp. Returns `None` if invalid, expired, revoked, or scoped to a different origin/site.
    #[must_use]
    pub fn validate_session(
        &self,
        token: &str,
        origin: &str,
        site: Option<&str>,
    ) -> Option<SessionSnapshot> {
        self.inspect_session(token, origin, site, true)
    }

    /// Return the owner for background reads without renewing the idle lease.
    pub fn session_snapshot(
        &self,
        token: &str,
        origin: &str,
        site: Option<&str>,
    ) -> Option<SessionSnapshot> {
        self.inspect_session(token, origin, site, false)
    }

    fn inspect_session(
        &self,
        token: &str,
        origin: &str,
        site: Option<&str>,
        refresh: bool,
    ) -> Option<SessionSnapshot> {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);

        for sess in &mut guard.sessions {
            if ct_eq(sess.token.expose_secret(), token.as_bytes())
                && sess.matches_scope(origin, site)
            {
                if refresh {
                    sess.last_used_mono_ms = now_mono;
                }
                let rem_abs_ms = sess
                    .abs_limit_ms
                    .saturating_sub(now_mono.saturating_sub(sess.created_at_mono_ms));
                let rem_idle_ms = sess
                    .idle_limit_ms
                    .saturating_sub(now_mono.saturating_sub(sess.last_used_mono_ms));
                return Some(SessionSnapshot {
                    origin: sess.origin.clone(),
                    site: sess.site.clone(),
                    key_id: sess.key_id.clone(),
                    auth_tier: sess.auth_tier,
                    remaining_abs_secs: rem_abs_ms / 1000,
                    remaining_idle_secs: rem_idle_ms / 1000,
                });
            }
        }
        None
    }

    /// Non-refreshing session liveness check (safe for background SSE/status polling without
    /// extending the sliding idle timeout!).
    #[must_use]
    pub fn is_session_active(&self, token: &str, origin: &str, site: Option<&str>) -> bool {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);
        guard.sessions.iter().any(|sess| {
            ct_eq(sess.token.expose_secret(), token.as_bytes()) && sess.matches_scope(origin, site)
        })
    }

    /// Immediately revokes a single session token (logout). Returns `true` if a session was removed.
    pub fn revoke_session(&self, token: &str) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.sessions.len();
        guard
            .sessions
            .retain(|sess| !ct_eq(sess.token.expose_secret(), token.as_bytes()));
        guard.sessions.len() < before
    }

    /// Immediately revokes ALL active sessions. Returns the count of revoked sessions.
    pub fn revoke_all_sessions(&self) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let n = guard.sessions.len();
        guard.sessions.clear();
        guard.pending_challenges.clear();
        guard.pending_results.clear();
        guard.pending_enrolls.clear();
        guard.gate_approvals.clear();
        n
    }

    /// Consumes a single-use gate approval token, strictly checking the exact bound tuple
    /// `(intent, site, canonical_id, artifact_digest)` and `required_risk_tier`.
    pub fn consume_gate_approval(
        &self,
        token: &str,
        expected_intent: ActionIntent,
        expected_site: Option<&str>,
        expected_canonical_id: Option<&str>,
        expected_artifact_digest: Option<&str>,
        required_risk_tier: RiskTier,
    ) -> Result<GateApprovalReceipt> {
        self.consume_gate_approval_inner(
            token,
            None,
            expected_intent,
            expected_site,
            expected_canonical_id,
            expected_artifact_digest,
            required_risk_tier,
        )
    }

    /// Consumes a single-use gate approval token, additionally verifying that the consuming caller
    /// matches the originating `caller_origin` bound at challenge issuance.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_gate_approval_for_origin(
        &self,
        token: &str,
        expected_caller_origin: &str,
        expected_intent: ActionIntent,
        expected_site: Option<&str>,
        expected_canonical_id: Option<&str>,
        expected_artifact_digest: Option<&str>,
        required_risk_tier: RiskTier,
    ) -> Result<GateApprovalReceipt> {
        self.consume_gate_approval_inner(
            token,
            Some(expected_caller_origin),
            expected_intent,
            expected_site,
            expected_canonical_id,
            expected_artifact_digest,
            required_risk_tier,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn consume_gate_approval_inner(
        &self,
        token: &str,
        expected_caller_origin: Option<&str>,
        expected_intent: ActionIntent,
        expected_site: Option<&str>,
        expected_canonical_id: Option<&str>,
        expected_artifact_digest: Option<&str>,
        required_risk_tier: RiskTier,
    ) -> Result<GateApprovalReceipt> {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);

        let idx = guard
            .gate_approvals
            .iter()
            .position(|g| ct_eq(g.token.expose_secret(), token.as_bytes()))
            .ok_or_else(|| {
                AuthError::Auth("invalid, expired, or already used gate approval token".into())
            })?;

        let approval = &guard.gate_approvals[idx];
        if let Some(expected_origin) = expected_caller_origin
            && approval.caller_origin != expected_origin
        {
            return Err(AuthError::Auth(
                "gate approval token caller_origin mismatch".into(),
            ));
        }
        if approval.intent != expected_intent
            || approval.site.as_deref() != expected_site
            || approval.canonical_id.as_deref() != expected_canonical_id
            || approval.artifact_digest.as_deref() != expected_artifact_digest
        {
            return Err(AuthError::Auth(
                "gate approval token does not match requested (intent, site, canonical_id, artifact_digest)"
                    .into(),
            ));
        }
        if approval.risk_tier < required_risk_tier {
            return Err(AuthError::PolicyViolation(format!(
                "gate approval risk tier {:?} is lower than required {:?}",
                approval.risk_tier, required_risk_tier
            )));
        }
        if required_risk_tier == RiskTier::T3CriticalBlastRadius {
            if !approval.uv_verified {
                return Err(AuthError::PolicyViolation(
                    "T3 critical blast-radius gate requires User Verification (UV)".into(),
                ));
            }
            if self.policy.auth_tier == AuthTier::HardwareKeyStrict
                && approval.auth_tier != AuthTier::HardwareKeyStrict
            {
                return Err(AuthError::PolicyViolation(
                    "T3 critical blast-radius gate requires HardwareKeyStrict authenticator".into(),
                ));
            }
        }

        let consumed = guard.gate_approvals.remove(idx);
        Ok(GateApprovalReceipt {
            action_binding: consumed.action_binding,
            caller_origin: consumed.caller_origin,
            canonical_id: consumed.canonical_id,
            artifact_digest: consumed.artifact_digest,
            site: consumed.site,
            intent: consumed.intent,
            key_id: consumed.key_id,
            auth_tier: consumed.auth_tier,
            risk_tier: consumed.risk_tier,
            uv_verified: consumed.uv_verified,
        })
    }
}
