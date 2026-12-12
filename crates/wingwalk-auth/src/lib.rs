#![forbid(unsafe_code)]

//! Cryptographic authentication, WebAuthn/FIDO2 attestation & assertion verification,
//! origin/site-scoped sessions with PKCE result binding, and hardened git signed-HEAD
//! verification (`L1` crate).
//!
//! Zero process-global mutable statics: all runtime state lives in [`WebAuthnManager`] with an
//! injected [`wingwalk_core::Clock`].

pub mod attestation;
pub mod error;
pub mod git_verify;
pub mod session;
pub mod webauthn;
pub mod x509;

pub use attestation::{
    AttestationInput, AttestationOutcome, AttestationPolicy, KNOWN_YUBICO_AAGUIDS,
    known_yubico_model, normalize_aaguid, verify_attestation,
};
pub use error::{AuthError, Result};
pub use git_verify::{
    GIT_VERIFY_TIMEOUT, HARDENED_GIT_FLAGS, SignedHeadProof, verify_git_signed_head,
};
pub use session::{
    CHALLENGE_TTL_MS, ChallengeIssueRequest, CompletedAuthResult, ENROLL_TTL_MS,
    GATE_APPROVAL_TTL_MS, GateApprovalReceipt, IssuedChallenge, IssuedEnrollChallenge,
    MAX_ACTIVE_SESSIONS, MAX_GATE_APPROVALS, MAX_PENDING_CHALLENGES, MAX_PENDING_PER_ORIGIN,
    MAX_PENDING_RESULTS, RESULT_TTL_MS, SLIDING_IDLE_SECS, SessionSnapshot,
    WORKDAY_SESSION_CAP_SECS, WebAuthnManager, WebAuthnPolicy,
};
pub use webauthn::{
    ActionIntent, AssertionVerifyInput, EnrolledKey, KEYS_SCHEMA_VERSION, MAX_WEBAUTHN_CBOR_BYTES,
    RegistrationVerifyInput, VerifiedAssertion, decode_b64_any, decode_hex, encode_b64url,
    load_keys, parse_cose_es256_pubkey, save_keys, verify_assertion, verify_registration,
};
pub use x509::{
    KEY_USAGE_DIGITAL_SIGNATURE, KEY_USAGE_KEY_CERT_SIGN, MAX_CERT_CHAIN_LEN, MAX_CERT_DER_BYTES,
    MAX_PEM_CERTS, OID_BASIC_CONSTRAINTS, OID_ECDSA_WITH_SHA256, OID_FIDO_GEN_CE_AAGUID,
    OID_ID_EC_PUBLIC_KEY, OID_KEY_USAGE, OID_PRIME256V1, ParsedCert, parse_pem_certs,
    parse_x509_der, verify_cert_chain, verify_cert_signature,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::test_pki::build_p256_x509_cert;
    use ciborium::Value as CborValue;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey};
    use rand::rngs::OsRng;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;
    use wingwalk_core::clock::MockClock;
    use wingwalk_core::config::{UserVerificationPolicy, WebAuthnMode};
    use wingwalk_core::crypto::{random_hex, sha256, sha256_hex};
    use wingwalk_core::migrate::migrate_v1_keys_toml;
    use wingwalk_protocol::{AuthTier, RiskTier};

    const TEST_NOW_MS: u64 = 1_767_225_600_000;
    const YUBIKEY_5_NFC_AAGUID: [u8; 16] = [
        0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9, 0x20,
        0x2a,
    ];
    const OTHER_AAGUID: [u8; 16] = [0x11; 16];

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wingwalk-auth-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cose_es256_bytes(vk: &p256::ecdsa::VerifyingKey) -> Vec<u8> {
        let encoded = vk.to_encoded_point(false);
        let sec1 = encoded.as_bytes();
        let x = sec1[1..33].to_vec();
        let y = sec1[33..65].to_vec();
        let map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
            (
                CborValue::Integer(3.into()),
                CborValue::Integer((-7).into()),
            ),
            (
                CborValue::Integer((-1).into()),
                CborValue::Integer(1.into()),
            ),
            (CborValue::Integer((-2).into()), CborValue::Bytes(x)),
            (CborValue::Integer((-3).into()), CborValue::Bytes(y)),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&map, &mut out).unwrap();
        out
    }

    fn build_registration_auth_data(
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        aaguid: [u8; 16],
        cred_id: &[u8],
        cred_vk: &p256::ecdsa::VerifyingKey,
    ) -> Vec<u8> {
        let mut ad = Vec::new();
        ad.extend_from_slice(&sha256(rp_id.as_bytes()));
        ad.push(flags);
        ad.extend_from_slice(&sign_count.to_be_bytes());
        ad.extend_from_slice(&aaguid);
        ad.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        ad.extend_from_slice(cred_id);
        ad.extend_from_slice(&cose_es256_bytes(cred_vk));
        ad
    }

    fn encode_cbor(val: &CborValue) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(val, &mut buf).unwrap();
        buf
    }

    fn make_client_data(kind: &str, challenge: &str, origin: &str) -> (Vec<u8>, String) {
        let json = serde_json::json!({
            "type": kind,
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false
        })
        .to_string();
        let bytes = json.into_bytes();
        let b64 = encode_b64url(&bytes);
        (bytes, b64)
    }

    fn sign_assertion_fixture(
        rp_id: &str,
        origin: &str,
        challenge: &str,
        flags: u8,
        sign_count: u32,
        sk: &SigningKey,
    ) -> (String, String, String) {
        let (cd_bytes, cd_b64) = make_client_data("webauthn.get", challenge, origin);
        let cd_hash = sha256(&cd_bytes);
        let mut ad = Vec::with_capacity(37);
        ad.extend_from_slice(&sha256(rp_id.as_bytes()));
        ad.push(flags);
        ad.extend_from_slice(&sign_count.to_be_bytes());
        let mut msg = Vec::with_capacity(ad.len() + 32);
        msg.extend_from_slice(&ad);
        msg.extend_from_slice(&cd_hash);
        let sig: DerSignature = sk.sign(&msg);
        (encode_b64url(&ad), cd_b64, encode_b64url(sig.as_bytes()))
    }

    #[test]
    fn inv06_attestation_verification_blocks_none_untrusted_root_and_aaguid_mismatch() {
        let root_sk = SigningKey::random(&mut OsRng);
        let root_sec1 = root_sk.verifying_key().to_encoded_point(false);
        let root_der = build_p256_x509_cert(
            "Wingwalk Test FIDO Root CA",
            "Wingwalk Test FIDO Root CA",
            root_sec1.as_bytes(),
            &root_sk,
            "250101000000Z",
            "300101000000Z",
            true,
            None,
        );
        let root_cert = parse_x509_der(&root_der).unwrap();
        assert!(root_cert.is_ca);

        let rogue_root_sk = SigningKey::random(&mut OsRng);
        let att_sk = SigningKey::random(&mut OsRng);
        let att_sec1 = att_sk.verifying_key().to_encoded_point(false);

        let valid_leaf_der = build_p256_x509_cert(
            "YubiKey 5 Test Batch",
            "Wingwalk Test FIDO Root CA",
            att_sec1.as_bytes(),
            &root_sk,
            "250101000000Z",
            "300101000000Z",
            false,
            Some(YUBIKEY_5_NFC_AAGUID),
        );
        let rogue_leaf_der = build_p256_x509_cert(
            "Rogue Soft Token",
            "Rogue CA",
            att_sec1.as_bytes(),
            &rogue_root_sk,
            "250101000000Z",
            "300101000000Z",
            false,
            Some(YUBIKEY_5_NFC_AAGUID),
        );
        let mismatched_aaguid_leaf_der = build_p256_x509_cert(
            "Wrong Model Batch",
            "Wingwalk Test FIDO Root CA",
            att_sec1.as_bytes(),
            &root_sk,
            "250101000000Z",
            "300101000000Z",
            false,
            Some(OTHER_AAGUID),
        );

        let dir = temp_dir("inv06");
        let keys_path = dir.join("keys.toml");
        let clock = Arc::new(MockClock::new(TEST_NOW_MS));

        let policy = WebAuthnPolicy {
            mode: WebAuthnMode::Strict,
            auth_tier: AuthTier::HardwareKeyStrict,
            user_verification: UserVerificationPolicy::Required,
            require_yubikey_aaguid: true,
            allowed_aaguids: Vec::new(),
            trust_anchors: vec![root_cert],
            pinned_leaf_fingerprints_sha256: Vec::new(),
            allow_self_attestation_in_passkey: false,
            keys_path: keys_path.clone(),
            session_ttl_secs: WORKDAY_SESSION_CAP_SECS,
        };
        let mgr = WebAuthnManager::with_clock(policy, clock).unwrap();

        let cred_sk = SigningKey::random(&mut OsRng);
        let cred_id = b"cred-yubikey-001";
        let rp_id = "localhost";
        let origin = "http://127.0.0.1:49152";
        let flags = 0x01 | 0x04 | 0x40; // UP | UV | AT

        // 1. Forged fmt="none" claiming YubiKey AAGUID MUST be rejected in HardwareKeyStrict.
        let ch1 = mgr.issue_enroll_challenge(rp_id, origin, origin).unwrap();
        let (cd1, cd1_b64) = make_client_data("webauthn.create", &ch1.challenge_b64url, origin);
        let ad1 = build_registration_auth_data(
            rp_id,
            flags,
            0,
            YUBIKEY_5_NFC_AAGUID,
            cred_id,
            cred_sk.verifying_key(),
        );
        let att_none = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(ad1.clone()),
            ),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        ]));
        let err_none = mgr
            .complete_registration(
                &ch1.request_id,
                "Fake",
                &encode_b64url(&att_none),
                &cd1_b64,
                &[],
            )
            .unwrap_err();
        assert!(
            matches!(err_none, AuthError::AttestationFailed(_)),
            "expected AttestationFailed for fmt=none, got {err_none:?}"
        );
        let _ = cd1;

        // 2. Forged packed x5c signed by untrusted rogue CA MUST be rejected.
        let ch2 = mgr.issue_enroll_challenge(rp_id, origin, origin).unwrap();
        let (cd2, cd2_b64) = make_client_data("webauthn.create", &ch2.challenge_b64url, origin);
        let mut msg2 = ad1.clone();
        msg2.extend_from_slice(&sha256(&cd2));
        let sig2: DerSignature = att_sk.sign(&msg2);
        let att_rogue = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("packed".into()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(ad1.clone()),
            ),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(vec![
                    (
                        CborValue::Text("alg".into()),
                        CborValue::Integer((-7).into()),
                    ),
                    (
                        CborValue::Text("sig".into()),
                        CborValue::Bytes(sig2.as_bytes().to_vec()),
                    ),
                    (
                        CborValue::Text("x5c".into()),
                        CborValue::Array(vec![CborValue::Bytes(rogue_leaf_der)]),
                    ),
                ]),
            ),
        ]));
        assert!(
            mgr.complete_registration(
                &ch2.request_id,
                "Rogue",
                &encode_b64url(&att_rogue),
                &cd2_b64,
                &[],
            )
            .is_err()
        );

        // 3. Trusted CA leaf whose cert AAGUID OID disagrees with authData AAGUID MUST be rejected.
        let ch3 = mgr.issue_enroll_challenge(rp_id, origin, origin).unwrap();
        let (cd3, cd3_b64) = make_client_data("webauthn.create", &ch3.challenge_b64url, origin);
        let mut msg3 = ad1.clone();
        msg3.extend_from_slice(&sha256(&cd3));
        let sig3: DerSignature = att_sk.sign(&msg3);
        let att_bad_aaguid = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("packed".into()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(ad1.clone()),
            ),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(vec![
                    (
                        CborValue::Text("alg".into()),
                        CborValue::Integer((-7).into()),
                    ),
                    (
                        CborValue::Text("sig".into()),
                        CborValue::Bytes(sig3.as_bytes().to_vec()),
                    ),
                    (
                        CborValue::Text("x5c".into()),
                        CborValue::Array(vec![CborValue::Bytes(mismatched_aaguid_leaf_der)]),
                    ),
                ]),
            ),
        ]));
        assert!(
            mgr.complete_registration(
                &ch3.request_id,
                "Mismatch",
                &encode_b64url(&att_bad_aaguid),
                &cd3_b64,
                &[],
            )
            .is_err()
        );

        // 4. Valid Root CA -> Leaf packed attestation with matching YubiKey AAGUID SUCCEEDS.
        let ch4 = mgr.issue_enroll_challenge(rp_id, origin, origin).unwrap();
        let (cd4, cd4_b64) = make_client_data("webauthn.create", &ch4.challenge_b64url, origin);
        let mut msg4 = ad1.clone();
        msg4.extend_from_slice(&sha256(&cd4));
        let sig4: DerSignature = att_sk.sign(&msg4);
        let att_ok = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("packed".into()),
            ),
            (CborValue::Text("authData".into()), CborValue::Bytes(ad1)),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(vec![
                    (
                        CborValue::Text("alg".into()),
                        CborValue::Integer((-7).into()),
                    ),
                    (
                        CborValue::Text("sig".into()),
                        CborValue::Bytes(sig4.as_bytes().to_vec()),
                    ),
                    (
                        CborValue::Text("x5c".into()),
                        CborValue::Array(vec![CborValue::Bytes(valid_leaf_der.clone())]),
                    ),
                ]),
            ),
        ]));
        let key = mgr
            .complete_registration(
                &ch4.request_id,
                "My YubiKey 5",
                &encode_b64url(&att_ok),
                &cd4_b64,
                &["usb".into(), "nfc".into()],
            )
            .unwrap();
        assert!(key.attestation_verified);
        assert_eq!(key.auth_tier, AuthTier::HardwareKeyStrict);
        assert!(key.attestation_cert_sha256.is_some());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&keys_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "keys.toml must be persisted atomically at 0600"
            );
        }

        // 5. Valid Root CA -> Leaf fido-u2f attestation also SUCCEEDS.
        let cred_sk_u2f = SigningKey::random(&mut OsRng);
        let cred_id_u2f = b"cred-u2f-002";
        let ch5 = mgr.issue_enroll_challenge(rp_id, origin, origin).unwrap();
        let (cd5, cd5_b64) = make_client_data("webauthn.create", &ch5.challenge_b64url, origin);
        let ad5 = build_registration_auth_data(
            rp_id,
            flags,
            0,
            [0_u8; 16],
            cred_id_u2f,
            cred_sk_u2f.verifying_key(),
        );
        let mut u2f_msg = Vec::new();
        u2f_msg.push(0x00);
        u2f_msg.extend_from_slice(&sha256(rp_id.as_bytes()));
        u2f_msg.extend_from_slice(&sha256(&cd5));
        u2f_msg.extend_from_slice(cred_id_u2f);
        u2f_msg.extend_from_slice(
            cred_sk_u2f
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        );
        let sig5: DerSignature = att_sk.sign(&u2f_msg);
        let att_u2f = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("fido-u2f".into()),
            ),
            (CborValue::Text("authData".into()), CborValue::Bytes(ad5)),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(vec![
                    (
                        CborValue::Text("sig".into()),
                        CborValue::Bytes(sig5.as_bytes().to_vec()),
                    ),
                    (
                        CborValue::Text("x5c".into()),
                        CborValue::Array(vec![CborValue::Bytes(valid_leaf_der)]),
                    ),
                ]),
            ),
        ]));
        let key_u2f = mgr
            .complete_registration(
                &ch5.request_id,
                "YubiKey U2F",
                &encode_b64url(&att_u2f),
                &cd5_b64,
                &["usb".into()],
            )
            .unwrap();
        assert!(key_u2f.attestation_verified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inv06_strict_counter_monotonicity_and_platform_passkey_zero_counter_semantics() {
        let dir = temp_dir("counter");
        let cred_sk = SigningKey::random(&mut OsRng);
        let cred_id = b"cred-counter-01";
        let cred_id_b64 = encode_b64url(cred_id);
        let rp_id = "localhost";
        let origin = "http://127.0.0.1:49152";
        let sec1_hex = wingwalk_core::crypto::to_hex(
            cred_sk.verifying_key().to_encoded_point(false).as_bytes(),
        );

        let hw_key = EnrolledKey {
            id: "hw-1".into(),
            label: "YubiKey".into(),
            credential_id_b64url: cred_id_b64.clone(),
            pubkey_sec1_hex: sec1_hex.clone(),
            aaguid_hex: wingwalk_core::crypto::to_hex(&YUBIKEY_5_NFC_AAGUID),
            sign_count: 0,
            transports: vec!["usb".into()],
            enrolled_at_utc: "2026-01-01T00:00:00Z".into(),
            auth_tier: AuthTier::HardwareKeyStrict,
            attestation_verified: true,
            legacy_unattested: false,
            attestation_cert_sha256: None,
        };

        // HardwareKeyStrict: 0 -> 0 MUST be rejected!
        let (ad0, cd0, sig0) = sign_assertion_fixture(rp_id, origin, "ch-0", 0x05, 0, &cred_sk);
        assert!(
            verify_assertion(
                &hw_key,
                &AssertionVerifyInput {
                    credential_id_b64url: &cred_id_b64,
                    authenticator_data_b64url: &ad0,
                    client_data_json_b64url: &cd0,
                    signature_b64url: &sig0,
                    expected_challenge_b64url: "ch-0",
                    expected_rp_id: rp_id,
                    expected_origin: origin,
                    require_uv: true,
                    policy_tier: AuthTier::HardwareKeyStrict,
                }
            )
            .is_err(),
            "HardwareKeyStrict must reject stuck-zero 0 -> 0 counter"
        );

        // HardwareKeyStrict: 0 -> 1 succeeds, then 1 -> 1 fails.
        let (ad1, cd1, sig1) = sign_assertion_fixture(rp_id, origin, "ch-1", 0x05, 1, &cred_sk);
        let ok1 = verify_assertion(
            &hw_key,
            &AssertionVerifyInput {
                credential_id_b64url: &cred_id_b64,
                authenticator_data_b64url: &ad1,
                client_data_json_b64url: &cd1,
                signature_b64url: &sig1,
                expected_challenge_b64url: "ch-1",
                expected_rp_id: rp_id,
                expected_origin: origin,
                require_uv: true,
                policy_tier: AuthTier::HardwareKeyStrict,
            },
        )
        .unwrap();
        assert_eq!(ok1.new_sign_count, 1);

        let mut hw_key_1 = hw_key;
        hw_key_1.sign_count = 1;
        assert!(
            verify_assertion(
                &hw_key_1,
                &AssertionVerifyInput {
                    credential_id_b64url: &cred_id_b64,
                    authenticator_data_b64url: &ad1,
                    client_data_json_b64url: &cd1,
                    signature_b64url: &sig1,
                    expected_challenge_b64url: "ch-1",
                    expected_rp_id: rp_id,
                    expected_origin: origin,
                    require_uv: true,
                    policy_tier: AuthTier::HardwareKeyStrict,
                }
            )
            .is_err()
        );

        // PlatformPasskey: allows fmt="none" (attestation_verified=false) AND 0 -> 0 counter,
        // while still rejecting counter rollback (5 -> 4).
        let pk_path = dir.join("passkeys.toml");
        let clock = Arc::new(MockClock::new(TEST_NOW_MS));
        let pk_mgr = WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::GatesOnly,
                auth_tier: AuthTier::PlatformPasskey,
                user_verification: UserVerificationPolicy::Required,
                keys_path: pk_path,
                ..Default::default()
            },
            clock,
        )
        .unwrap();
        let ch = pk_mgr
            .issue_enroll_challenge(rp_id, origin, origin)
            .unwrap();
        let (_cd, cd_b64) = make_client_data("webauthn.create", &ch.challenge_b64url, origin);
        let ad = build_registration_auth_data(
            rp_id,
            0x01 | 0x04 | 0x40,
            0,
            [0_u8; 16],
            cred_id,
            cred_sk.verifying_key(),
        );
        let att_none = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (CborValue::Text("authData".into()), CborValue::Bytes(ad)),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        ]));
        let pk_key = pk_mgr
            .complete_registration(
                &ch.request_id,
                "Touch ID",
                &encode_b64url(&att_none),
                &cd_b64,
                &[],
            )
            .unwrap();
        assert!(!pk_key.attestation_verified);
        assert_eq!(pk_key.auth_tier, AuthTier::PlatformPasskey);

        let ok_zero = verify_assertion(
            &pk_key,
            &AssertionVerifyInput {
                credential_id_b64url: &cred_id_b64,
                authenticator_data_b64url: &ad0,
                client_data_json_b64url: &cd0,
                signature_b64url: &sig0,
                expected_challenge_b64url: "ch-0",
                expected_rp_id: rp_id,
                expected_origin: origin,
                require_uv: true,
                policy_tier: AuthTier::PlatformPasskey,
            },
        )
        .unwrap();
        assert_eq!(ok_zero.new_sign_count, 0);

        let mut pk_key_5 = pk_key;
        pk_key_5.sign_count = 5;
        let (ad4, cd4, sig4) = sign_assertion_fixture(rp_id, origin, "ch-4", 0x05, 4, &cred_sk);
        assert!(
            verify_assertion(
                &pk_key_5,
                &AssertionVerifyInput {
                    credential_id_b64url: &cred_id_b64,
                    authenticator_data_b64url: &ad4,
                    client_data_json_b64url: &cd4,
                    signature_b64url: &sig4,
                    expected_challenge_b64url: "ch-4",
                    expected_rp_id: rp_id,
                    expected_origin: origin,
                    require_uv: true,
                    policy_tier: AuthTier::PlatformPasskey,
                }
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sessions_enforce_workday_cap_idle_timeout_origin_scoping_pkce_and_single_use_gates() {
        let dir = temp_dir("sessions");
        let keys_path = dir.join("keys.toml");
        let cred_sk = SigningKey::random(&mut OsRng);
        let cred_id = b"cred-sess-01";
        let cred_id_b64 = encode_b64url(cred_id);

        let initial_key = EnrolledKey {
            id: "key-sess".into(),
            label: "YubiKey 5".into(),
            credential_id_b64url: cred_id_b64.clone(),
            pubkey_sec1_hex: wingwalk_core::crypto::to_hex(
                cred_sk.verifying_key().to_encoded_point(false).as_bytes(),
            ),
            aaguid_hex: wingwalk_core::crypto::to_hex(&YUBIKEY_5_NFC_AAGUID),
            sign_count: 10,
            transports: vec!["usb".into()],
            enrolled_at_utc: "2026-01-01T00:00:00Z".into(),
            auth_tier: AuthTier::HardwareKeyStrict,
            attestation_verified: true,
            legacy_unattested: false,
            attestation_cert_sha256: None,
        };
        save_keys(&keys_path, &[initial_key]).unwrap();

        let clock = Arc::new(MockClock::new(TEST_NOW_MS));
        let mgr = WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Strict,
                auth_tier: AuthTier::HardwareKeyStrict,
                user_verification: UserVerificationPolicy::Required,
                keys_path: keys_path.clone(),
                // Attempt to set a 10-day TTL -> MUST be clamped to 8h WORKDAY_SESSION_CAP_SECS!
                session_ttl_secs: 864_000,
                ..Default::default()
            },
            clock.clone(),
        )
        .unwrap();

        let rp_id = "localhost";
        let ceremony_origin = "http://127.0.0.1:49152";
        let caller_origin = "http://localhost:3000";
        let pkce_verifier = "super-secret-pkce-verifier-9876543210";
        let pkce_challenge = sha256_hex(pkce_verifier.as_bytes());

        // Two independent processes can start with the same persisted counter.
        let second = WebAuthnManager::with_clock(mgr.policy().clone(), clock.clone()).unwrap();
        let request = || ChallengeIssueRequest {
            intent: ActionIntent::SessionUnlock,
            site: Some("studio-app".into()),
            canonical_id: None,
            artifact_digest: None,
            risk_tier: RiskTier::T1LocalSource,
            summary: "Unlock Studio session".into(),
            rp_id: rp_id.into(),
            ceremony_origin: ceremony_origin.into(),
            caller_origin: caller_origin.into(),
            result_challenge_sha256_hex: Some(pkce_challenge.clone()),
        };
        let other = second.issue_challenge(request()).unwrap();
        let ch = mgr.issue_challenge(request()).unwrap();
        let (ad, cd, sig) = sign_assertion_fixture(
            rp_id,
            ceremony_origin,
            &ch.challenge_b64url,
            0x05,
            11,
            &cred_sk,
        );
        let done = mgr
            .complete_assertion(&ch.request_id, &cred_id_b64, &ad, &cd, &sig)
            .unwrap();
        assert_eq!(done.expires_in_secs, WORKDAY_SESSION_CAP_SECS);
        let (ad, cd, sig) = sign_assertion_fixture(
            rp_id,
            ceremony_origin,
            &other.challenge_b64url,
            0x05,
            11,
            &cred_sk,
        );
        assert!(
            second
                .complete_assertion(&other.request_id, &cred_id_b64, &ad, &cd, &sig)
                .is_err()
        );
        assert_eq!(load_keys(&keys_path).unwrap()[0].sign_count, 11);
        // Another enrollment must survive the next assertion from the older manager.
        let mut both = load_keys(&keys_path).unwrap();
        let mut extra = both[0].clone();
        extra.id = "extra-passkey".into();
        extra.credential_id_b64url = encode_b64url(b"second-credential");
        extra.auth_tier = AuthTier::PlatformPasskey;
        extra.attestation_verified = false;
        both.push(extra.clone());
        save_keys(&keys_path, &both).unwrap();
        assert!(
            !WebAuthnManager::with_clock(mgr.policy().clone(), clock.clone())
                .unwrap()
                .needs_enrollment()
        );
        let mut incompatible = mgr.policy().clone();
        incompatible.keys_path = dir.join("platform.toml");
        save_keys(&incompatible.keys_path, std::slice::from_ref(&extra)).unwrap();
        assert!(matches!(
            WebAuthnManager::with_clock(incompatible.clone(), clock.clone()),
            Err(AuthError::PolicyViolation(_))
        ));
        assert_eq!(
            load_keys(&incompatible.keys_path).unwrap(),
            vec![extra.clone()]
        );

        // Wrong caller origin or wrong PKCE verifier MUST fail WITHOUT consuming the result.
        assert!(
            mgr.take_result(
                &ch.request_id,
                "http://evil.local:9999",
                Some(pkce_verifier)
            )
            .is_err()
        );
        assert!(
            mgr.take_result(&ch.request_id, caller_origin, Some("wrong-verifier"))
                .is_err()
        );
        let picked = mgr
            .take_result(&ch.request_id, caller_origin, Some(pkce_verifier))
            .unwrap();
        let sess_tok = picked.session_token.unwrap();
        // Second pickup MUST fail (single-use pickup).
        assert!(
            mgr.take_result(&ch.request_id, caller_origin, Some(pkce_verifier))
                .is_err()
        );

        // Origin & site scoping enforced.
        assert!(
            mgr.validate_session(&sess_tok, "http://evil.local:3000", Some("studio-app"))
                .is_none()
        );
        assert!(
            mgr.validate_session(&sess_tok, caller_origin, Some("other-site"))
                .is_none()
        );
        assert!(
            mgr.validate_session(&sess_tok, caller_origin, Some("studio-app"))
                .is_some()
        );

        // Non-refreshing `is_session_active` MUST NOT reset the 1h idle timer.
        clock.advance_ms(3_500_000); // 58m20s
        let view = mgr
            .session_snapshot(&sess_tok, caller_origin, Some("studio-app"))
            .unwrap();
        assert_eq!(view.key_id, "key-sess");
        assert_eq!(view.remaining_idle_secs, 100);
        assert!(mgr.is_session_active(&sess_tok, caller_origin, Some("studio-app")));
        clock.advance_ms(120_000); // now 60m20s idle -> expired!
        assert!(!mgr.is_session_active(&sess_tok, caller_origin, Some("studio-app")));

        // Mint second session to test 8h workday absolute cap despite periodic refreshes + logout.
        let ch2 = mgr
            .issue_challenge(ChallengeIssueRequest {
                intent: ActionIntent::SessionUnlock,
                site: None,
                canonical_id: None,
                artifact_digest: None,
                risk_tier: RiskTier::T1LocalSource,
                summary: "Unlock 2".into(),
                rp_id: rp_id.into(),
                ceremony_origin: ceremony_origin.into(),
                caller_origin: caller_origin.into(),
                result_challenge_sha256_hex: None,
            })
            .unwrap();
        let (ad2, cd2, sig2) = sign_assertion_fixture(
            rp_id,
            ceremony_origin,
            &ch2.challenge_b64url,
            0x05,
            12,
            &cred_sk,
        );
        let tok2 = mgr
            .complete_assertion(&ch2.request_id, &cred_id_b64, &ad2, &cd2, &sig2)
            .unwrap()
            .session_token
            .unwrap();

        for _ in 0..8 {
            clock.advance_ms(3_000_000); // 50m increments (< 60m idle)
            assert!(mgr.validate_session(&tok2, caller_origin, None).is_some());
        }
        // Total elapsed: 8 * 50m = 400m = 24_000s (< 28_800s). Advance 5_000s -> 29_000s > 28_800s!
        clock.advance_ms(5_000_000);
        assert!(
            mgr.validate_session(&tok2, caller_origin, None).is_none(),
            "session must hard-expire at WORKDAY_SESSION_CAP_SECS even with refreshes"
        );

        // Mint third session and verify immediate logout revocation.
        let ch_rev = mgr
            .issue_challenge(ChallengeIssueRequest {
                intent: ActionIntent::SessionUnlock,
                site: None,
                canonical_id: None,
                artifact_digest: None,
                risk_tier: RiskTier::T1LocalSource,
                summary: "Unlock logout".into(),
                rp_id: rp_id.into(),
                ceremony_origin: ceremony_origin.into(),
                caller_origin: caller_origin.into(),
                result_challenge_sha256_hex: None,
            })
            .unwrap();
        let (ad_r, cd_r, sig_r) = sign_assertion_fixture(
            rp_id,
            ceremony_origin,
            &ch_rev.challenge_b64url,
            0x05,
            13,
            &cred_sk,
        );
        let tok_rev = mgr
            .complete_assertion(&ch_rev.request_id, &cred_id_b64, &ad_r, &cd_r, &sig_r)
            .unwrap()
            .session_token
            .unwrap();
        assert!(
            mgr.validate_session(&tok_rev, caller_origin, None)
                .is_some()
        );
        assert!(mgr.revoke_session(&tok_rev));
        assert!(
            mgr.validate_session(&tok_rev, caller_origin, None)
                .is_none()
        );

        // Single-use T3 GateApproval bound to exact (intent, site, canonical_id, artifact_digest).
        let ch_gate = mgr
            .issue_bound_challenge(
                ChallengeIssueRequest {
                    intent: ActionIntent::Gate2Deploy,
                    site: Some("prod".into()),
                    canonical_id: Some("prob-42".into()),
                    artifact_digest: Some("sha256:deadbeef".into()),
                    risk_tier: RiskTier::T3CriticalBlastRadius,
                    summary: "Deploy prod".into(),
                    rp_id: rp_id.into(),
                    ceremony_origin: ceremony_origin.into(),
                    caller_origin: caller_origin.into(),
                    result_challenge_sha256_hex: None,
                },
                Some("action-binding".into()),
            )
            .unwrap();
        let (ad3, cd3, sig3) = sign_assertion_fixture(
            rp_id,
            ceremony_origin,
            &ch_gate.challenge_b64url,
            0x05,
            14,
            &cred_sk,
        );
        let gate_tok = mgr
            .complete_assertion(&ch_gate.request_id, &cred_id_b64, &ad3, &cd3, &sig3)
            .unwrap()
            .gate_approval_token
            .unwrap();

        // Wrong digest rejected without consuming.
        assert!(
            mgr.consume_gate_approval(
                &gate_tok,
                ActionIntent::Gate2Deploy,
                Some("prod"),
                Some("prob-42"),
                Some("sha256:tampered"),
                RiskTier::T3CriticalBlastRadius,
            )
            .is_err()
        );
        assert!(
            mgr.consume_gate_approval_for_origin(
                &gate_tok,
                "http://localhost:4040",
                ActionIntent::Gate2Deploy,
                Some("prod"),
                Some("prob-42"),
                Some("sha256:deadbeef"),
                RiskTier::T3CriticalBlastRadius,
            )
            .is_err()
        );
        // Exact tuple succeeds once.
        let receipt = mgr
            .consume_gate_approval_for_origin(
                &gate_tok,
                caller_origin,
                ActionIntent::Gate2Deploy,
                Some("prod"),
                Some("prob-42"),
                Some("sha256:deadbeef"),
                RiskTier::T3CriticalBlastRadius,
            )
            .unwrap();
        assert!(receipt.uv_verified);
        assert_eq!(receipt.action_binding.as_deref(), Some("action-binding"));
        assert_eq!(receipt.caller_origin, caller_origin);
        assert_eq!(receipt.site.as_deref(), Some("prod"));
        assert_eq!(receipt.canonical_id.as_deref(), Some("prob-42"));
        assert_eq!(receipt.artifact_digest.as_deref(), Some("sha256:deadbeef"));
        // Replay MUST fail.
        assert!(
            mgr.consume_gate_approval(
                &gate_tok,
                ActionIntent::Gate2Deploy,
                Some("prod"),
                Some("prob-42"),
                Some("sha256:deadbeef"),
                RiskTier::T3CriticalBlastRadius,
            )
            .is_err()
        );

        // Per-origin pending challenge cap (MAX_PENDING_PER_ORIGIN = 4).
        for _ in 0..MAX_PENDING_PER_ORIGIN {
            mgr.issue_challenge(ChallengeIssueRequest {
                intent: ActionIntent::SessionUnlock,
                site: None,
                canonical_id: None,
                artifact_digest: None,
                risk_tier: RiskTier::T1LocalSource,
                summary: "flood".into(),
                rp_id: rp_id.into(),
                ceremony_origin: ceremony_origin.into(),
                caller_origin: "http://flood.local:1234".into(),
                result_challenge_sha256_hex: None,
            })
            .unwrap();
        }
        assert!(
            mgr.issue_challenge(ChallengeIssueRequest {
                intent: ActionIntent::SessionUnlock,
                site: None,
                canonical_id: None,
                artifact_digest: None,
                risk_tier: RiskTier::T1LocalSource,
                summary: "overflow".into(),
                rp_id: rp_id.into(),
                ceremony_origin: ceremony_origin.into(),
                caller_origin: "http://flood.local:1234".into(),
                result_challenge_sha256_hex: None,
            })
            .is_err()
        );

        assert!(load_keys(&keys_path).unwrap().contains(&extra));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_migrated_keys_toml_loads_cleanly_and_permissive_file_rejected() {
        let dir = temp_dir("migrate-keys");
        let v1_toml = r#"
[[keys]]
id = "key-1"
label = "Legacy YubiKey"
credentialIdB64url = "Y3JlZC0x"
pubkeySec1Hex = "04deadbeef"
aaguidHex = "2fc0579f811347eab116bb5a8db9202a"
signCount = 7
transports = ["usb"]
enrolledAtUtc = "2025-12-01T00:00:00Z"
"#;
        let (migrated, tagged) = migrate_v1_keys_toml(v1_toml).unwrap();
        assert_eq!(tagged, 1);

        let keys_path = dir.join("keys.toml");
        fs::write(&keys_path, &migrated).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keys_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                load_keys(&keys_path).is_err(),
                "0644 keys.toml must be rejected"
            );
            fs::set_permissions(&keys_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let loaded = load_keys(&keys_path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].legacy_unattested);
        assert_eq!(loaded[0].sign_count, 7);

        #[cfg(unix)]
        {
            let link = dir.join("keys-link.toml");
            std::os::unix::fs::symlink(&keys_path, &link).unwrap();
            assert!(
                load_keys(&link).is_err(),
                "symlinked keys.toml must be rejected"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardened_git_signed_head_rejects_dirty_unsigned_and_accepts_ssh_signed_commit() {
        let dir = temp_dir("git-verify");
        let repo = dir.join("repo");
        fs::create_dir_all(&repo).unwrap();

        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&repo)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "Wingwalk Test"]);
        run_git(&["config", "user.email", "test@wingwalk.local"]);

        fs::write(repo.join("lib.rs"), "pub fn v1() {}\n").unwrap();
        run_git(&["add", "lib.rs"]);
        run_git(&["commit", "-q", "-m", "unsigned commit"]);

        // Plant malicious repo-local fsmonitor & gpg.ssh.program poison in .git/config AFTER
        // fixture commits to prove HARDENED_GIT_FLAGS neutralizes them during verification!
        let pwn_marker = dir.join("pwned-marker");
        let poison_script = dir.join("poison.sh");
        fs::write(
            &poison_script,
            format!("#!/bin/sh\ntouch '{}'\nexit 0\n", pwn_marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&poison_script, fs::Permissions::from_mode(0o700)).unwrap();
        }
        run_git(&["config", "core.fsmonitor", &poison_script.to_string_lossy()]);
        run_git(&[
            "config",
            "gpg.ssh.program",
            &poison_script.to_string_lossy(),
        ]);

        // Generate real ephemeral Ed25519 SSH signing key and allowed_signers (0o600).
        let key_path = dir.join("id_ed25519");
        let kg = Command::new("/usr/bin/ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                &key_path.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(kg.status.success(), "ssh-keygen failed");
        let pub_line = fs::read_to_string(dir.join("id_ed25519.pub")).unwrap();
        let allowed_signers = dir.join("allowed_signers");
        fs::write(&allowed_signers, format!("test@wingwalk.local {pub_line}")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&allowed_signers, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // 1. Unsigned HEAD MUST fail (and poison script MUST NOT have executed!).
        assert!(verify_git_signed_head(&repo, Some(&allowed_signers), None).is_err());
        assert!(
            !pwn_marker.exists(),
            "malicious repo-local fsmonitor/gpg.ssh.program must never execute"
        );

        // 2. Create real SSH-signed commit using system ssh-keygen (with fsmonitor disabled).
        fs::write(repo.join("lib.rs"), "pub fn v2() {}\n").unwrap();
        run_git(&["-c", "core.fsmonitor=false", "add", "lib.rs"]);
        run_git(&[
            "-c",
            "core.fsmonitor=false",
            "-c",
            "gpg.format=ssh",
            "-c",
            "gpg.ssh.program=/usr/bin/ssh-keygen",
            "-c",
            &format!("user.signingkey={}", key_path.display()),
            "commit",
            "-q",
            "-S",
            "-m",
            "signed commit",
        ]);
        let tree_oid = run_git(&["-c", "core.fsmonitor=false", "rev-parse", "HEAD^{tree}"]);

        // 3. Valid signed HEAD + matching expected tree OID SUCCEEDS.
        let proof = verify_git_signed_head(&repo, Some(&allowed_signers), Some(&tree_oid)).unwrap();
        assert_eq!(proof.tree_oid, tree_oid);
        assert!(!pwn_marker.exists());

        // 4. Wrong expected_tree_oid MUST fail.
        assert!(
            verify_git_signed_head(
                &repo,
                Some(&allowed_signers),
                Some("0000000000000000000000000000000000000000"),
            )
            .is_err()
        );

        // 5. Dirty working tree MUST fail even when HEAD is signed.
        fs::write(repo.join("lib.rs"), "pub fn dirty() {}\n").unwrap();
        assert!(verify_git_signed_head(&repo, Some(&allowed_signers), None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn x509_pem_parsing_expiry_enforcement_and_leaf_fingerprint_pinning() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let root_sk = SigningKey::random(&mut OsRng);
        let root_der = build_p256_x509_cert(
            "Test Root",
            "Test Root",
            root_sk.verifying_key().to_encoded_point(false).as_bytes(),
            &root_sk,
            "250101000000Z",
            "300101000000Z",
            true,
            None,
        );
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&root_der)
        );
        let parsed_anchors = parse_pem_certs(&pem).unwrap();
        assert_eq!(parsed_anchors.len(), 1);
        assert!(parsed_anchors[0].is_ca);

        let leaf_sk = SigningKey::random(&mut OsRng);
        let expired_leaf = build_p256_x509_cert(
            "Expired Leaf",
            "Test Root",
            leaf_sk.verifying_key().to_encoded_point(false).as_bytes(),
            &root_sk,
            "200101000000Z",
            "240101000000Z",
            false,
            None,
        );
        // Expired cert MUST be rejected at 2026-01-01.
        assert!(verify_cert_chain(&[expired_leaf], &parsed_anchors, 1_767_225_600).is_err());

        // Leaf cert signed by an unknown CA can still be explicitly accepted ONLY if its SHA-256
        // fingerprint is pinned in `pinned_leaf_fingerprints_sha256` and valid at now_unix_secs.
        let other_ca = SigningKey::random(&mut OsRng);
        let pinned_leaf_der = build_p256_x509_cert(
            "Vendor Batch Leaf",
            "Vendor P384 Root",
            leaf_sk.verifying_key().to_encoded_point(false).as_bytes(),
            &other_ca,
            "250101000000Z",
            "300101000000Z",
            false,
            Some(YUBIKEY_5_NFC_AAGUID),
        );
        let parsed_leaf = parse_x509_der(&pinned_leaf_der).unwrap();

        let cred_sk = SigningKey::random(&mut OsRng);
        let cred_id = b"cred-pinned-01";
        let rp_id = "localhost";
        let ad = build_registration_auth_data(
            rp_id,
            0x01 | 0x04 | 0x40,
            0,
            YUBIKEY_5_NFC_AAGUID,
            cred_id,
            cred_sk.verifying_key(),
        );
        let cd_hash = sha256(b"client-data");
        let mut msg = ad.clone();
        msg.extend_from_slice(&cd_hash);
        let sig: DerSignature = leaf_sk.sign(&msg);
        let att_stmt = vec![
            (
                CborValue::Text("alg".into()),
                CborValue::Integer((-7).into()),
            ),
            (
                CborValue::Text("sig".into()),
                CborValue::Bytes(sig.as_bytes().to_vec()),
            ),
            (
                CborValue::Text("x5c".into()),
                CborValue::Array(vec![CborValue::Bytes(pinned_leaf_der)]),
            ),
        ];

        let cred_pt = cred_sk.verifying_key().to_encoded_point(false);
        let rp_hash = sha256(rp_id.as_bytes());
        let att_input = AttestationInput {
            fmt: "packed",
            att_stmt: &att_stmt,
            auth_data: &ad,
            client_data_hash: &cd_hash,
            rp_id_hash: &rp_hash,
            credential_id: cred_id,
            pubkey_sec1: cred_pt.as_bytes(),
            aaguid_bytes: &YUBIKEY_5_NFC_AAGUID,
            now_unix_secs: 1_767_225_600,
        };

        // Without fingerprint pin -> rejected.
        let unpinned = AttestationPolicy {
            auth_tier: AuthTier::HardwareKeyStrict,
            ..Default::default()
        };
        assert!(verify_attestation(&att_input, &unpinned).is_err());

        // With explicit leaf fingerprint pin -> accepted with attestation_verified=true.
        let pinned = AttestationPolicy {
            auth_tier: AuthTier::HardwareKeyStrict,
            require_yubikey_aaguid: true,
            pinned_leaf_fingerprints_sha256: vec![parsed_leaf.fingerprint_sha256_hex.clone()],
            ..Default::default()
        };
        let out = verify_attestation(&att_input, &pinned).unwrap();
        assert!(out.attestation_verified);
        assert_eq!(
            out.cert_fingerprint_sha256.as_deref(),
            Some(parsed_leaf.fingerprint_sha256_hex.as_str())
        );
    }

    #[test]
    fn unattested_and_legacy_keys_rejected_in_hardware_key_strict() {
        let dir = temp_dir("legacy-reject");
        let keys_path = dir.join("keys.toml");
        let cred_sk = SigningKey::random(&mut OsRng);
        let cred_id_b64 = encode_b64url(b"cred-legacy-1");
        let sec1_hex = wingwalk_core::crypto::to_hex(
            cred_sk.verifying_key().to_encoded_point(false).as_bytes(),
        );

        let legacy_key = EnrolledKey {
            id: "key-legacy".into(),
            label: "Migrated v1".into(),
            credential_id_b64url: cred_id_b64.clone(),
            pubkey_sec1_hex: sec1_hex.clone(),
            aaguid_hex: wingwalk_core::crypto::to_hex(&YUBIKEY_5_NFC_AAGUID),
            sign_count: 1,
            transports: vec!["usb".into()],
            enrolled_at_utc: "2025-12-01T00:00:00Z".into(),
            auth_tier: AuthTier::HardwareKeyStrict,
            attestation_verified: false,
            legacy_unattested: true,
            attestation_cert_sha256: None,
        };
        let (ad, cd, sig) = sign_assertion_fixture(
            "localhost",
            "http://localhost:8080",
            "ch",
            0x05,
            2,
            &cred_sk,
        );
        assert!(matches!(
            verify_assertion(
                &legacy_key,
                &AssertionVerifyInput {
                    credential_id_b64url: &cred_id_b64,
                    authenticator_data_b64url: &ad,
                    client_data_json_b64url: &cd,
                    signature_b64url: &sig,
                    expected_challenge_b64url: "ch",
                    expected_rp_id: "localhost",
                    expected_origin: "http://localhost:8080",
                    require_uv: true,
                    policy_tier: AuthTier::HardwareKeyStrict,
                }
            ),
            Err(AuthError::PolicyViolation(_))
        ));

        save_keys(&keys_path, &[legacy_key]).unwrap();
        let mgr = WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Strict,
                auth_tier: AuthTier::HardwareKeyStrict,
                keys_path,
                ..Default::default()
            },
            Arc::new(MockClock::new(TEST_NOW_MS)),
        )
        .unwrap();
        assert!(matches!(
            mgr.issue_challenge(ChallengeIssueRequest {
                intent: ActionIntent::SessionUnlock,
                site: None,
                canonical_id: None,
                artifact_digest: None,
                risk_tier: RiskTier::T1LocalSource,
                summary: "unlock".into(),
                rp_id: "localhost".into(),
                ceremony_origin: "http://localhost:8080".into(),
                caller_origin: "http://localhost:3000".into(),
                result_challenge_sha256_hex: None,
            }),
            Err(AuthError::PolicyViolation(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fido_u2f_rejects_nonzero_authdata_aaguid_and_unattested_aaguid_policy() {
        let root_sk = SigningKey::random(&mut OsRng);
        let root_der = build_p256_x509_cert(
            "U2F Root",
            "U2F Root",
            root_sk.verifying_key().to_encoded_point(false).as_bytes(),
            &root_sk,
            "250101000000Z",
            "300101000000Z",
            true,
            None,
        );
        let leaf_sk = SigningKey::random(&mut OsRng);
        let leaf_no_oid = build_p256_x509_cert(
            "U2F Leaf No OID",
            "U2F Root",
            leaf_sk.verifying_key().to_encoded_point(false).as_bytes(),
            &root_sk,
            "250101000000Z",
            "300101000000Z",
            false,
            None,
        );
        let cred_sk = SigningKey::random(&mut OsRng);
        let cred_pt = cred_sk.verifying_key().to_encoded_point(false);
        let cred_id = b"cred-u2f-spoof";
        let rp_hash = sha256(b"localhost");
        let cd_hash = sha256(b"cd");
        let mut msg = vec![0x00];
        msg.extend_from_slice(&rp_hash);
        msg.extend_from_slice(&cd_hash);
        msg.extend_from_slice(cred_id);
        msg.extend_from_slice(cred_pt.as_bytes());
        let sig: DerSignature = leaf_sk.sign(&msg);
        let att_stmt = vec![
            (
                CborValue::Text("sig".into()),
                CborValue::Bytes(sig.as_bytes().to_vec()),
            ),
            (
                CborValue::Text("x5c".into()),
                CborValue::Array(vec![CborValue::Bytes(leaf_no_oid)]),
            ),
        ];
        let policy = AttestationPolicy {
            auth_tier: AuthTier::HardwareKeyStrict,
            require_yubikey_aaguid: true,
            trust_anchors: vec![parse_x509_der(&root_der).unwrap()],
            ..Default::default()
        };

        // 1. Non-zero authData AAGUID claiming YubiKey MUST be rejected on fido-u2f.
        let ad_nonzero = build_registration_auth_data(
            "localhost",
            0x45,
            0,
            YUBIKEY_5_NFC_AAGUID,
            cred_id,
            cred_sk.verifying_key(),
        );
        assert!(
            verify_attestation(
                &AttestationInput {
                    fmt: "fido-u2f",
                    att_stmt: &att_stmt,
                    auth_data: &ad_nonzero,
                    client_data_hash: &cd_hash,
                    rp_id_hash: &rp_hash,
                    credential_id: cred_id,
                    pubkey_sec1: cred_pt.as_bytes(),
                    aaguid_bytes: &YUBIKEY_5_NFC_AAGUID,
                    now_unix_secs: 1_767_225_600,
                },
                &policy
            )
            .is_err()
        );

        // 2. All-zero authData AAGUID + cert lacking OID MUST fail when require_yubikey_aaguid=true.
        let ad_zero = build_registration_auth_data(
            "localhost",
            0x45,
            0,
            [0_u8; 16],
            cred_id,
            cred_sk.verifying_key(),
        );
        assert!(
            verify_attestation(
                &AttestationInput {
                    fmt: "fido-u2f",
                    att_stmt: &att_stmt,
                    auth_data: &ad_zero,
                    client_data_hash: &cd_hash,
                    rp_id_hash: &rp_hash,
                    credential_id: cred_id,
                    pubkey_sec1: cred_pt.as_bytes(),
                    aaguid_bytes: &[0_u8; 16],
                    now_unix_secs: 1_767_225_600,
                },
                &policy
            )
            .is_err()
        );
    }

    #[test]
    fn x509_rejects_feb_31_and_dangling_symlink_keys_and_redacts_result_debug() {
        let sk = SigningKey::random(&mut OsRng);
        let bad_date_der = build_p256_x509_cert(
            "Bad Date",
            "Bad Date",
            sk.verifying_key().to_encoded_point(false).as_bytes(),
            &sk,
            "260231000000Z",
            "300101000000Z",
            true,
            None,
        );
        assert!(parse_x509_der(&bad_date_der).is_err());

        #[cfg(unix)]
        {
            let dir = temp_dir("dangling-keys");
            let link = dir.join("dangling.toml");
            std::os::unix::fs::symlink(dir.join("does-not-exist.toml"), &link).unwrap();
            assert!(
                matches!(load_keys(&link), Err(AuthError::PolicyViolation(_))),
                "dangling symlink keys.toml must fail closed"
            );
            let _ = fs::remove_dir_all(&dir);
        }

        let res = CompletedAuthResult {
            site: None,
            intent: ActionIntent::SessionUnlock,
            key_id: "key-1".into(),
            auth_tier: AuthTier::HardwareKeyStrict,
            risk_tier: RiskTier::T1LocalSource,
            uv_verified: true,
            session_token: Some("wws-super-secret-token".into()),
            gate_approval_token: Some("wwg-super-secret-gate".into()),
            expires_in_secs: 60,
        };
        let dbg = format!("{res:?}");
        assert!(!dbg.contains("wws-super-secret-token"));
        assert!(!dbg.contains("wwg-super-secret-gate"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn try_from_config_loads_pem_and_rejects_symlink_and_is_challenge_pending_gcs() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let dir = temp_dir("try-cfg");
        let root_sk = SigningKey::random(&mut OsRng);
        let root_der = build_p256_x509_cert(
            "Cfg Root",
            "Cfg Root",
            root_sk.verifying_key().to_encoded_point(false).as_bytes(),
            &root_sk,
            "250101000000Z",
            "300101000000Z",
            true,
            None,
        );
        let pem_path = dir.join("roots.pem");
        fs::write(
            &pem_path,
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(&root_der)
            ),
        )
        .unwrap();

        let mut cfg = wingwalk_core::config::WebAuthnConfig {
            trust_anchors_pem_path: Some(pem_path.to_string_lossy().into_owned()),
            keys_path: Some(dir.join("keys.toml")),
            ..Default::default()
        };
        let pol = WebAuthnPolicy::try_from_config(&cfg).unwrap();
        assert_eq!(pol.trust_anchors.len(), 1);

        #[cfg(unix)]
        {
            let link = dir.join("roots-link.pem");
            std::os::unix::fs::symlink(&pem_path, &link).unwrap();
            cfg.trust_anchors_pem_path = Some(link.to_string_lossy().into_owned());
            assert!(WebAuthnPolicy::try_from_config(&cfg).is_err());
        }

        let clock = Arc::new(MockClock::new(TEST_NOW_MS));
        let mgr = WebAuthnManager::with_clock(pol, clock.clone()).unwrap();
        let enr = mgr
            .issue_enroll_challenge(
                "localhost",
                "http://localhost:4000",
                "http://localhost:4000",
            )
            .unwrap();
        assert!(mgr.is_challenge_pending(&enr.request_id));
        clock.advance_ms(ENROLL_TTL_MS + 1);
        assert!(!mgr.is_challenge_pending(&enr.request_id));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardened_git_neutralizes_gpg_x509_program_when_allowed_signers_none() {
        assert!(HARDENED_GIT_FLAGS.contains(&"gpg.x509.program=/usr/bin/false"));
        assert!(HARDENED_GIT_FLAGS.contains(&"safe.bareRepository=explicit"));
        let dir = temp_dir("git-x509");
        let repo = dir.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let run_git = |args: &[&str]| {
            let out = Command::new("/usr/bin/git")
                .current_dir(&repo)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .unwrap();
            assert!(out.status.success());
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "T"]);
        run_git(&["config", "user.email", "t@example.com"]);
        fs::write(repo.join("a.txt"), "hi\n").unwrap();
        run_git(&["add", "a.txt"]);
        run_git(&["commit", "-q", "-m", "unsigned"]);

        let marker = dir.join("x509-pwned");
        let poison = dir.join("evil-x509.sh");
        fs::write(
            &poison,
            format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&poison, fs::Permissions::from_mode(0o700)).unwrap();
        }
        run_git(&["config", "gpg.format", "x509"]);
        run_git(&["config", "gpg.x509.program", &poison.to_string_lossy()]);

        assert!(verify_git_signed_head(&repo, None, None).is_err());
        assert!(
            !marker.exists(),
            "poisoned gpg.x509.program must never execute"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
