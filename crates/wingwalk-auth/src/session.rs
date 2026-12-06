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
    load_keys, save_keys, verify_assertion, verify_registration,
};
use crate::x509::ParsedCert;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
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
    /// Constructs a runtime policy from declarative [`WebAuthnConfig`].
    #[must_use]
    pub fn from_config(cfg: &WebAuthnConfig, keys_path: PathBuf, auth_tier: AuthTier) -> Self {
        Self {
            mode: cfg.mode,
            auth_tier,
            user_verification: cfg.user_verification,
            require_yubikey_aaguid: cfg.require_yubikey_aaguid,
            allowed_aaguids: cfg.allowed_aaguids.clone(),
            trust_anchors: Vec::new(),
            pinned_leaf_fingerprints_sha256: Vec::new(),
            allow_self_attestation_in_passkey: false,
            keys_path: cfg.keys_path.clone().unwrap_or(keys_path),
            session_ttl_secs: cfg.session_ttl_secs,
        }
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
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletedAuthResult {
    pub intent: ActionIntent,
    pub key_id: String,
    pub auth_tier: AuthTier,
    pub risk_tier: RiskTier,
    pub uv_verified: bool,
    pub session_token: Option<String>,
    pub gate_approval_token: Option<String>,
    pub expires_in_secs: u64,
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
    pub intent: ActionIntent,
    pub key_id: String,
    pub auth_tier: AuthTier,
    pub risk_tier: RiskTier,
    pub uv_verified: bool,
}

struct PendingChallenge {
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
    token: SecretBytes,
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
        if guard
            .keys
            .iter()
            .any(|k| k.credential_id_b64url == enrolled.credential_id_b64url)
        {
            return Err(AuthError::PolicyViolation(
                "authenticator credential is already enrolled".into(),
            ));
        }
        let mut next_keys = guard.keys.clone();
        next_keys.push(enrolled.clone());
        save_keys(&self.policy.keys_path, &next_keys)?;
        guard.keys = next_keys;
        Ok(enrolled)
    }

    /// Issues an assertion challenge bound to `(intent, site, canonical_id, artifact_digest, risk_tier, caller_origin, pkce)`.
    pub fn issue_challenge(&self, req: ChallengeIssueRequest) -> Result<IssuedChallenge> {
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
        let challenge_binding = format!(
            "wingwalk-v2|{}|{}|{}|{}|{}|{nonce_hex}",
            req.intent.as_str(),
            req.site.as_deref().unwrap_or("*"),
            req.canonical_id.as_deref().unwrap_or("-"),
            req.artifact_digest.as_deref().unwrap_or("-"),
            req.risk_tier.label(),
        );
        let challenge_b64url =
            encode_b64url(&wingwalk_core::crypto::sha256(challenge_binding.as_bytes()));

        let allow_credential_ids: Vec<String> = guard
            .keys
            .iter()
            .filter(|k| {
                self.policy.auth_tier == AuthTier::PlatformPasskey
                    || k.auth_tier == AuthTier::HardwareKeyStrict
            })
            .map(|k| k.credential_id_b64url.clone())
            .collect();
        if allow_credential_ids.is_empty() {
            return Err(AuthError::PolicyViolation(
                "no enrolled keys satisfy the configured AuthTier".into(),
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
            ActionIntent::Gate1Approve | ActionIntent::Gate2Deploy | ActionIntent::Gate1Revert => {
                let raw_tok = format!("wwg-{}", random_hex(32));
                guard.gate_approvals.push(GateApproval {
                    token: SecretBytes::new(raw_tok.as_bytes().to_vec()),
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

    /// Validates an ephemeral session token for `(origin, site)` and refreshes its sliding idle
    /// timestamp. Returns `None` if invalid, expired, revoked, or scoped to a different origin/site.
    pub fn validate_session(
        &self,
        token: &str,
        origin: &str,
        site: Option<&str>,
    ) -> Option<SessionSnapshot> {
        let now_mono = self.clock.monotonic_ms();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut guard, now_mono);

        for sess in &mut guard.sessions {
            if ct_eq(sess.token.expose_secret(), token.as_bytes())
                && sess.matches_scope(origin, site)
            {
                sess.last_used_mono_ms = now_mono;
                let rem_abs_ms = sess
                    .abs_limit_ms
                    .saturating_sub(now_mono.saturating_sub(sess.created_at_mono_ms));
                let rem_idle_ms = sess.idle_limit_ms;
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
            intent: consumed.intent,
            key_id: consumed.key_id,
            auth_tier: consumed.auth_tier,
            risk_tier: consumed.risk_tier,
            uv_verified: consumed.uv_verified,
        })
    }
}
