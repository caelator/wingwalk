#![forbid(unsafe_code)]

//! WebAuthn / FIDO2 attestation statement verification (`packed`, `fido-u2f`, `none`).
//!
//! Enforces `INV-06`:
//! - In [`AuthTier::HardwareKeyStrict`], `fmt == "none"` and self-attestation (packed without `x5c`)
//!   are **unconditionally rejected**. Only `packed` (with verified `x5c` chain) and `fido-u2f`
//!   (with verified `x5c` chain) are accepted, and if the attestation certificate carries the
//!   `id-fido-gen-ce-aaguid` OID (`1.3.6.1.4.1.45724.1.1.4`), it MUST match the AAGUID bytes in
//!   `authData` byte-for-byte.
//! - In [`AuthTier::PlatformPasskey`], `fmt == "none"` is accepted explicitly with
//!   `attestation_verified = false` (never masquerading as a hardware-attested roaming key).

use crate::error::{AuthError, Result};
use crate::x509::{ParsedCert, parse_x509_der, verify_cert_chain};
use ciborium::Value as CborValue;
use p256::EncodedPoint;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use std::collections::BTreeSet;
use wingwalk_core::crypto::{ct_eq, to_hex};
use wingwalk_protocol::AuthTier;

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

/// Normalizes an AAGUID string (strips `-` and whitespace, lowercases).
#[must_use]
pub fn normalize_aaguid(raw: &str) -> String {
    raw.chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Returns the human-readable Yubico model name if `aaguid_hex` is a known Yubico AAGUID.
#[must_use]
pub fn known_yubico_model(aaguid_hex: &str) -> Option<&'static str> {
    let norm = normalize_aaguid(aaguid_hex);
    KNOWN_YUBICO_AAGUIDS
        .iter()
        .find(|(id, _)| *id == norm)
        .map(|(_, label)| *label)
}

/// Policy governing WebAuthn registration attestation checks.
#[derive(Clone, Debug)]
pub struct AttestationPolicy {
    pub auth_tier: AuthTier,
    pub require_yubikey_aaguid: bool,
    pub allowed_aaguids: Vec<String>,
    /// Pinned X.509 CA trust anchors (P-256 ECDSA-SHA256) used to verify `x5c` chains.
    pub trust_anchors: Vec<ParsedCert>,
    /// Optional SHA-256 fingerprints (lowercase hex) of explicitly pinned batch/leaf attestation
    /// certificates (useful when a vendor root uses P-384/RSA while the leaf attestation signature
    /// itself is P-256 ES256).
    pub pinned_leaf_fingerprints_sha256: Vec<String>,
    /// Whether `packed` self-attestation (no `x5c`) is permitted in [`AuthTier::PlatformPasskey`].
    /// Always ignored (rejected) in [`AuthTier::HardwareKeyStrict`].
    pub allow_self_attestation_in_passkey: bool,
}

impl Default for AttestationPolicy {
    fn default() -> Self {
        Self {
            auth_tier: AuthTier::HardwareKeyStrict,
            require_yubikey_aaguid: false,
            allowed_aaguids: Vec::new(),
            trust_anchors: Vec::new(),
            pinned_leaf_fingerprints_sha256: Vec::new(),
            allow_self_attestation_in_passkey: false,
        }
    }
}

/// Verified attestation result returned by [`verify_attestation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationOutcome {
    pub format: String,
    pub attestation_verified: bool,
    pub aaguid_hex: String,
    pub cert_fingerprint_sha256: Option<String>,
}

/// Input bundle passed into [`verify_attestation`].
pub struct AttestationInput<'a> {
    pub fmt: &'a str,
    pub att_stmt: &'a [(CborValue, CborValue)],
    pub auth_data: &'a [u8],
    pub client_data_hash: &'a [u8; 32],
    pub rp_id_hash: &'a [u8; 32],
    pub credential_id: &'a [u8],
    pub pubkey_sec1: &'a [u8],
    pub aaguid_bytes: &'a [u8; 16],
    pub now_unix_secs: i64,
}

fn validate_unique_att_stmt_keys(map: &[(CborValue, CborValue)]) -> Result<()> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for (k, _) in map {
        let CborValue::Text(s) = k else {
            return Err(AuthError::AttestationFailed(
                "attStmt contains non-text CBOR map key".into(),
            ));
        };
        if !seen.insert(s.as_str()) {
            return Err(AuthError::AttestationFailed(format!(
                "duplicate key `{s}` in attStmt CBOR map"
            )));
        }
    }
    Ok(())
}

fn cbor_map_get<'a>(map: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    map.iter().find_map(|(k, v)| match k {
        CborValue::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn extract_x5c(att_stmt: &[(CborValue, CborValue)]) -> Result<Option<Vec<Vec<u8>>>> {
    let Some(val) = cbor_map_get(att_stmt, "x5c") else {
        return Ok(None);
    };
    let CborValue::Array(items) = val else {
        return Err(AuthError::AttestationFailed(
            "attStmt.x5c must be a CBOR array".into(),
        ));
    };
    if items.is_empty() {
        return Err(AuthError::AttestationFailed(
            "attStmt.x5c must not be empty".into(),
        ));
    }
    let mut certs = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Bytes(der) = item else {
            return Err(AuthError::AttestationFailed(
                "attStmt.x5c element must be a byte string".into(),
            ));
        };
        certs.push(der.clone());
    }
    Ok(Some(certs))
}

fn verify_x5c_against_policy(
    x5c: &[Vec<u8>],
    policy: &AttestationPolicy,
    now_unix_secs: i64,
) -> Result<ParsedCert> {
    // 1. Prefer full cryptographic chain verification to a pinned CA trust anchor.
    if !policy.trust_anchors.is_empty() {
        match verify_cert_chain(x5c, &policy.trust_anchors, now_unix_secs) {
            Ok(leaf) => return Ok(leaf),
            Err(chain_err) if policy.pinned_leaf_fingerprints_sha256.is_empty() => {
                return Err(chain_err);
            }
            Err(_) => {
                // Fall through to explicit leaf fingerprint pin check below.
            }
        }
    }

    // 2. Explicit pinned batch/leaf certificate SHA-256 fingerprint (for vendor P-384/RSA roots).
    if !policy.pinned_leaf_fingerprints_sha256.is_empty() {
        let leaf = parse_x509_der(&x5c[0])?;
        if leaf.is_ca {
            return Err(AuthError::AttestationFailed(
                "pinned attestation leaf certificate must not have cA=true".into(),
            ));
        }
        if !leaf.is_valid_at(now_unix_secs) {
            return Err(AuthError::AttestationFailed(
                "pinned attestation leaf certificate is expired or not yet valid".into(),
            ));
        }
        let fp_match = policy.pinned_leaf_fingerprints_sha256.iter().any(|pin| {
            let norm = pin.trim().to_ascii_lowercase();
            ct_eq(norm.as_bytes(), leaf.fingerprint_sha256_hex.as_bytes())
        });
        if fp_match {
            return Ok(leaf);
        }
    }

    Err(AuthError::AttestationFailed(
        "x5c attestation certificate does not match any trusted CA anchor or pinned leaf fingerprint"
            .into(),
    ))
}

fn enforce_aaguid_policy(aaguid_hex: &str, policy: &AttestationPolicy) -> Result<()> {
    let norm = normalize_aaguid(aaguid_hex);
    if policy.require_yubikey_aaguid && known_yubico_model(&norm).is_none() {
        return Err(AuthError::AttestationFailed(format!(
            "authenticator AAGUID `{norm}` is not in KNOWN_YUBICO_AAGUIDS"
        )));
    }
    if !policy.allowed_aaguids.is_empty() {
        let allowed = policy
            .allowed_aaguids
            .iter()
            .any(|a| normalize_aaguid(a) == norm);
        if !allowed {
            return Err(AuthError::AttestationFailed(format!(
                "authenticator AAGUID `{norm}` is not in allowed_aaguids"
            )));
        }
    }
    Ok(())
}

/// Verifies a WebAuthn registration attestation statement under `policy`.
pub fn verify_attestation(
    input: &AttestationInput<'_>,
    policy: &AttestationPolicy,
) -> Result<AttestationOutcome> {
    validate_unique_att_stmt_keys(input.att_stmt)?;
    let aaguid_hex = to_hex(input.aaguid_bytes);

    match input.fmt {
        "none" => {
            if policy.auth_tier == AuthTier::HardwareKeyStrict {
                return Err(AuthError::AttestationFailed(
                    "attestation format `none` is rejected in HardwareKeyStrict tier (forged or unattested key)"
                        .into(),
                ));
            }
            if !input.att_stmt.is_empty() {
                return Err(AuthError::AttestationFailed(
                    "attestation format `none` must have an empty attStmt map".into(),
                ));
            }
            enforce_aaguid_policy(&aaguid_hex, policy)?;
            Ok(AttestationOutcome {
                format: "none".to_owned(),
                attestation_verified: false,
                aaguid_hex,
                cert_fingerprint_sha256: None,
            })
        }
        "packed" => {
            // Require alg == -7 (ES256).
            let alg = match cbor_map_get(input.att_stmt, "alg") {
                Some(CborValue::Integer(i)) => i128::from(*i),
                _ => {
                    return Err(AuthError::AttestationFailed(
                        "packed attStmt missing integer `alg`".into(),
                    ));
                }
            };
            if alg != -7 {
                return Err(AuthError::AttestationFailed(format!(
                    "unsupported packed attestation alg {alg} (expected -7 ES256)"
                )));
            }
            let sig_bytes = match cbor_map_get(input.att_stmt, "sig") {
                Some(CborValue::Bytes(b)) if !b.is_empty() => b.as_slice(),
                _ => {
                    return Err(AuthError::AttestationFailed(
                        "packed attStmt missing `sig` byte string".into(),
                    ));
                }
            };
            let der_sig = DerSignature::from_bytes(sig_bytes).map_err(|e| {
                AuthError::AttestationFailed(format!("invalid packed DER signature: {e}"))
            })?;

            let mut signed_msg =
                Vec::with_capacity(input.auth_data.len() + input.client_data_hash.len());
            signed_msg.extend_from_slice(input.auth_data);
            signed_msg.extend_from_slice(input.client_data_hash);

            if let Some(x5c) = extract_x5c(input.att_stmt)? {
                let leaf = verify_x5c_against_policy(&x5c, policy, input.now_unix_secs)?;
                let vk = leaf.p256_verifying_key()?;
                vk.verify(&signed_msg, &der_sig).map_err(|_| {
                    AuthError::AttestationFailed(
                        "packed attestation signature verification failed against leaf cert".into(),
                    )
                })?;

                // FIDO2 §8.2.1: if cert embeds id-fido-gen-ce-aaguid, it MUST match authData AAGUID.
                if let Some(cert_aaguid) = leaf.fido_aaguid
                    && !ct_eq(&cert_aaguid, input.aaguid_bytes)
                {
                    return Err(AuthError::AttestationFailed(format!(
                        "packed attestation certificate AAGUID `{}` does not match authData AAGUID `{aaguid_hex}`",
                        to_hex(&cert_aaguid)
                    )));
                }

                enforce_aaguid_policy(&aaguid_hex, policy)?;
                Ok(AttestationOutcome {
                    format: "packed".to_owned(),
                    attestation_verified: true,
                    aaguid_hex,
                    cert_fingerprint_sha256: Some(leaf.fingerprint_sha256_hex),
                })
            } else {
                // Self-attestation (no x5c).
                if policy.auth_tier == AuthTier::HardwareKeyStrict
                    || !policy.allow_self_attestation_in_passkey
                {
                    return Err(AuthError::AttestationFailed(
                        "packed self-attestation (missing x5c) is rejected by policy".into(),
                    ));
                }
                let point = EncodedPoint::from_bytes(input.pubkey_sec1).map_err(|e| {
                    AuthError::AttestationFailed(format!("invalid credential P-256 key: {e}"))
                })?;
                let vk = VerifyingKey::from_encoded_point(&point).map_err(|e| {
                    AuthError::AttestationFailed(format!("invalid credential verifying key: {e}"))
                })?;
                vk.verify(&signed_msg, &der_sig).map_err(|_| {
                    AuthError::AttestationFailed("packed self-attestation signature invalid".into())
                })?;
                enforce_aaguid_policy(&aaguid_hex, policy)?;
                Ok(AttestationOutcome {
                    format: "packed-self".to_owned(),
                    attestation_verified: false,
                    aaguid_hex,
                    cert_fingerprint_sha256: None,
                })
            }
        }
        "fido-u2f" => {
            // WebAuthn §8.6: fido-u2f authData AAGUID MUST be all-zero (0x00 * 16).
            if *input.aaguid_bytes != [0_u8; 16] {
                return Err(AuthError::AttestationFailed(
                    "fido-u2f authData AAGUID must be 16 zero bytes per WebAuthn §8.6".into(),
                ));
            }
            let x5c = extract_x5c(input.att_stmt)?.ok_or_else(|| {
                AuthError::AttestationFailed("fido-u2f attStmt missing required x5c".into())
            })?;
            if x5c.len() != 1 {
                return Err(AuthError::AttestationFailed(format!(
                    "fido-u2f attStmt.x5c must contain exactly 1 certificate, got {}",
                    x5c.len()
                )));
            }
            let sig_bytes = match cbor_map_get(input.att_stmt, "sig") {
                Some(CborValue::Bytes(b)) if !b.is_empty() => b.as_slice(),
                _ => {
                    return Err(AuthError::AttestationFailed(
                        "fido-u2f attStmt missing `sig`".into(),
                    ));
                }
            };
            if input.pubkey_sec1.len() != 65 || input.pubkey_sec1[0] != 0x04 {
                return Err(AuthError::AttestationFailed(
                    "fido-u2f requires a 65-byte uncompressed P-256 public key".into(),
                ));
            }

            let leaf = verify_x5c_against_policy(&x5c, policy, input.now_unix_secs)?;
            let vk = leaf.p256_verifying_key()?;
            let der_sig = DerSignature::from_bytes(sig_bytes).map_err(|e| {
                AuthError::AttestationFailed(format!("invalid fido-u2f DER signature: {e}"))
            })?;

            // WebAuthn §8.6: verificationData = 0x00 || rpIdHash || clientDataHash || credId || 0x04 || x || y
            let mut verification_data =
                Vec::with_capacity(1 + 32 + 32 + input.credential_id.len() + 65);
            verification_data.push(0x00);
            verification_data.extend_from_slice(input.rp_id_hash);
            verification_data.extend_from_slice(input.client_data_hash);
            verification_data.extend_from_slice(input.credential_id);
            verification_data.extend_from_slice(input.pubkey_sec1);

            vk.verify(&verification_data, &der_sig).map_err(|_| {
                AuthError::AttestationFailed(
                    "fido-u2f attestation signature verification failed".into(),
                )
            })?;

            // NEVER satisfy AAGUID allowlists from unsigned `authData` in `fido-u2f`
            // (verificationData does not sign authData.aaguid!). Only a certificate-embedded
            // `id-fido-gen-ce-aaguid` OID is cryptographically attested.
            let effective_aaguid = match leaf.fido_aaguid {
                Some(cert_aaguid) => {
                    let hex = to_hex(&cert_aaguid);
                    enforce_aaguid_policy(&hex, policy)?;
                    hex
                }
                None => {
                    if policy.require_yubikey_aaguid || !policy.allowed_aaguids.is_empty() {
                        return Err(AuthError::AttestationFailed(
                            "fido-u2f attestation certificate lacks id-fido-gen-ce-aaguid required by AAGUID policy"
                                .into(),
                        ));
                    }
                    to_hex(&[0_u8; 16])
                }
            };

            Ok(AttestationOutcome {
                format: "fido-u2f".to_owned(),
                attestation_verified: true,
                aaguid_hex: effective_aaguid,
                cert_fingerprint_sha256: Some(leaf.fingerprint_sha256_hex),
            })
        }
        other => Err(AuthError::AttestationFailed(format!(
            "unsupported WebAuthn attestation format `{other}`"
        ))),
    }
}
