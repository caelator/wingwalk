#![forbid(unsafe_code)]

//! Hardened Protocol v2 localhost HTTP/SSE bridge (`L3` crate).
//!
//! Trait-seamed via [`BridgeService`] so it compiles cleanly without depending on monolith
//! daemon or repair implementations.

pub mod error;
pub mod http;
pub mod server;
pub mod service;

pub use error::{BridgeError, Result};
pub use http::{
    AUTH_JSON_MAX_BODY_BYTES, AUTH_MEDIA_MAX_BODY_BYTES, DEFAULT_WRITE_TIMEOUT, HttpRequestHead,
    MAX_HEADER_COUNT, MAX_HEADER_LINE_BYTES, MAX_REQUEST_LINE_BYTES, MAX_TOTAL_HEADER_BYTES,
    PRE_AUTH_MAX_BODY_BYTES, linger_close_stream, read_bounded_body,
    read_bounded_body_with_timeout, read_bounded_line, read_request_head,
    read_request_head_with_timeout, validate_loopback_host_header, validate_media_magic,
    write_json_response, write_raw_response,
};
pub use server::{BridgeServer, BridgeServerConfig};
pub use service::{
    BoxFuture, BridgeEvent, BridgeService, ChallengeWysiwysContext, MediaUploadResult,
    RequestContext,
};

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey};
    use rand::rngs::OsRng;
    use serde_json::{Value, json};
    use std::fs;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use wingwalk_auth::{
        ActionIntent, EnrolledKey, GateApprovalReceipt, WebAuthnManager, WebAuthnPolicy,
        encode_b64url, save_keys,
    };
    use wingwalk_core::clock::MockClock;
    use wingwalk_core::config::{UserVerificationPolicy, WebAuthnMode};
    use wingwalk_core::crypto::{
        SecretBytes, hkdf_sha256, hmac_sha256_hex, random_hex, sha256, sha256_hex, to_hex,
    };
    use wingwalk_protocol::{
        AuthTier, DiffFileSummary, PROTOCOL_HEADER, PROTOCOL_VERSION, RiskFlag, RiskFlagKind,
        RiskTier, Severity,
    };

    const TEST_NOW_MS: u64 = 1_767_225_600_000;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wingwalk-bridge-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockService;

    impl BridgeService for MockService {
        fn health<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async {
                Ok(json!({ "ok": true, "seats": [], "site": "demo", "siteAllowed": true }))
            })
        }

        fn list_sessions<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "sessions": [{ "canonicalId": "prob-1" }] })) })
        }

        fn get_session<'a>(
            &'a self,
            _ctx: RequestContext,
            canonical_id: String,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move { Ok(json!({ "canonicalId": canonical_id, "session": null })) })
        }

        fn delete_session<'a>(
            &'a self,
            _ctx: RequestContext,
            canonical_id: String,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move { Ok(json!({ "deleted": true, "canonicalId": canonical_id })) })
        }

        fn explain<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "canonicalId": "prob-explain-1" })) })
        }

        fn stage_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            body: Value,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move { Ok(json!({ "staged": true, "body": body })) })
        }

        fn approve_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
            gate_receipt: Option<GateApprovalReceipt>,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move {
                Ok(json!({
                    "approved": true,
                    "gateKeyId": gate_receipt.map(|r| r.key_id),
                }))
            })
        }

        fn reject_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "rejected": true })) })
        }

        fn revert_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
            gate_receipt: Option<GateApprovalReceipt>,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move {
                Ok(json!({
                    "reverted": true,
                    "gateKeyId": gate_receipt.map(|r| r.key_id),
                }))
            })
        }

        fn deploy<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
            gate_receipt: Option<GateApprovalReceipt>,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move {
                Ok(json!({
                    "deployed": true,
                    "uvVerified": gate_receipt.as_ref().map(|r| r.uv_verified),
                    "gateKeyId": gate_receipt.map(|r| r.key_id),
                }))
            })
        }

        fn store_media<'a>(
            &'a self,
            _ctx: RequestContext,
            mime_type: String,
            _filename: Option<String>,
            bytes: Vec<u8>,
        ) -> BoxFuture<'a, Result<MediaUploadResult>> {
            Box::pin(async move {
                Ok(MediaUploadResult {
                    media_ref_id: format!("media-{}", random_hex(6)),
                    sha256: sha256_hex(&bytes),
                    bytes: bytes.len(),
                    mime_type,
                })
            })
        }

        fn challenge_context<'a>(
            &'a self,
            _ctx: RequestContext,
            intent: ActionIntent,
            canonical_id: Option<String>,
        ) -> BoxFuture<'a, Result<ChallengeWysiwysContext>> {
            Box::pin(async move {
                let is_deploy = intent == ActionIntent::Gate2Deploy;
                Ok(ChallengeWysiwysContext {
                    site: "demo-site".into(),
                    canonical_id: canonical_id.unwrap_or_else(|| "prob-42".into()),
                    workspace_path: "/tmp/demo-workspace".into(),
                    artifact_digest: "sha256:abc123".into(),
                    risk_tier: if is_deploy {
                        RiskTier::T3CriticalBlastRadius
                    } else {
                        RiskTier::T2HighImpact
                    },
                    files: vec![DiffFileSummary {
                        path: "src/lib.rs".into(),
                        added_lines: 10,
                        removed_lines: 2,
                        ..Default::default()
                    }],
                    risk_flags: vec![RiskFlag {
                        kind: if is_deploy {
                            RiskFlagKind::DeployExecution
                        } else {
                            RiskFlagKind::SecurityOrAuthSurface
                        },
                        severity: Severity::Critical,
                        summary: "Production deploy requires hardware touch".into(),
                        path: Some("src/lib.rs".into()),
                    }],
                    commands_to_run: vec!["cargo build --release".into()],
                    summary: format!("WYSIWYS summary for {}", intent.as_str()),
                })
            })
        }
    }

    async fn raw_http(
        addr: SocketAddr,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String, Value) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut req = format!("{method} {target} HTTP/1.1\r\n");
        let mut has_host = false;
        let mut has_cl = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            if k.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            }
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_host {
            req.push_str(&format!("Host: 127.0.0.1:{}\r\n", addr.port()));
        }
        if !has_cl {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("Connection: close\r\n\r\n");
        let _ = s.write_all(req.as_bytes()).await;
        if !body.is_empty() {
            // Server may intentionally reject and close early on 413/431 before reading body.
            let _ = s.write_all(body).await;
        }
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        let text = String::from_utf8_lossy(&resp).into_owned();
        let (hdr_part, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = hdr_part
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let parsed = serde_json::from_str(body_part).unwrap_or(Value::Null);
        (status, hdr_part.to_owned(), parsed)
    }

    fn sign_assertion(
        rp_id: &str,
        origin: &str,
        challenge: &str,
        sign_count: u32,
        sk: &SigningKey,
    ) -> (String, String, String) {
        let cd = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false
        })
        .to_string();
        let cd_hash = sha256(cd.as_bytes());
        let mut ad = Vec::with_capacity(37);
        ad.extend_from_slice(&sha256(rp_id.as_bytes()));
        ad.push(0x05); // UP | UV
        ad.extend_from_slice(&sign_count.to_be_bytes());
        let mut msg = ad.clone();
        msg.extend_from_slice(&cd_hash);
        let sig: DerSignature = sk.sign(&msg);
        (
            encode_b64url(&ad),
            encode_b64url(cd.as_bytes()),
            encode_b64url(sig.as_bytes()),
        )
    }

    fn setup_enrolled_manager(
        dir: &std::path::Path,
        mode: WebAuthnMode,
    ) -> (Arc<WebAuthnManager>, Arc<MockClock>, SigningKey, String) {
        let sk = SigningKey::random(&mut OsRng);
        let cred_id_b64 = encode_b64url(b"cred-bridge-01");
        let keys_path = dir.join("keys.toml");
        save_keys(
            &keys_path,
            &[EnrolledKey {
                id: "yk-primary".into(),
                label: "YubiKey 5".into(),
                credential_id_b64url: cred_id_b64.clone(),
                pubkey_sec1_hex: to_hex(sk.verifying_key().to_encoded_point(false).as_bytes()),
                aaguid_hex: "2fc0579f811347eab116bb5a8db9202a".into(),
                sign_count: 1,
                transports: vec!["usb".into()],
                enrolled_at_utc: "2026-01-01T00:00:00Z".into(),
                auth_tier: AuthTier::HardwareKeyStrict,
                attestation_verified: true,
                legacy_unattested: false,
                attestation_cert_sha256: None,
            }],
        )
        .unwrap();

        let clock = Arc::new(MockClock::new(TEST_NOW_MS));
        let mgr = Arc::new(
            WebAuthnManager::with_clock(
                WebAuthnPolicy {
                    mode,
                    auth_tier: AuthTier::HardwareKeyStrict,
                    user_verification: UserVerificationPolicy::Required,
                    keys_path,
                    ..Default::default()
                },
                clock.clone(),
            )
            .unwrap(),
        );
        (mgr, clock, sk, cred_id_b64)
    }

    #[tokio::test]
    async fn refuses_non_loopback_bind_and_enforces_dns_rebinding_cors_and_preauth_oom_caps() {
        let dir = temp_dir("guards");
        let (mgr, _, _, _) = setup_enrolled_manager(&dir, WebAuthnMode::Off);
        let non_loopback = BridgeServerConfig {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            ..Default::default()
        };
        assert!(
            BridgeServer::start(non_loopback, Arc::new(MockService), mgr.clone())
                .await
                .is_err(),
            "must refuse 0.0.0.0 bind"
        );

        let token = "static-bridge-secret-1234";
        let cfg = BridgeServerConfig {
            bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
            allow_origins: vec!["http://localhost:3000".into()],
            allow_mutations: true,
            ..Default::default()
        };
        let srv = BridgeServer::start(cfg, Arc::new(MockService), mgr)
            .await
            .unwrap();

        // 1. DNS-rebinding Host: evil.com MUST be rejected with 403.
        let (st_host, _, _) = raw_http(
            srv.addr(),
            "GET",
            "/api/health",
            &[
                ("Host", "evil.com"),
                ("Authorization", &format!("Bearer {token}")),
            ],
            b"",
        )
        .await;
        assert_eq!(st_host, 403);

        // 2. Non-allowlisted Origin MUST be rejected with 403.
        let (st_origin, _, _) = raw_http(
            srv.addr(),
            "GET",
            "/api/health",
            &[
                ("Origin", "https://attacker.example"),
                ("Authorization", &format!("Bearer {token}")),
            ],
            b"",
        )
        .await;
        assert_eq!(st_origin, 403);

        // 3. Pre-auth 16 KiB body cap: 32 KiB POST to /api/auth/challenge -> 413 Payload Too Large!
        let oversized = vec![b'a'; PRE_AUTH_MAX_BODY_BYTES + 1024];
        let (st_oom, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/challenge",
            &[("Content-Type", "application/json")],
            &oversized,
        )
        .await;
        assert_eq!(st_oom, 413, "pre-auth body > 16 KiB must return 413");

        // 4. Oversized header line (> 8 KiB) -> 431 Request Header Fields Too Large!
        let big_hdr = "x".repeat(MAX_HEADER_LINE_BYTES + 100);
        let (st_hdr, _, _) = raw_http(
            srv.addr(),
            "GET",
            "/api/health",
            &[("X-Evil-Pad", &big_hdr)],
            b"",
        )
        .await;
        assert_eq!(st_hdr, 431);

        // 5. GET /api/auth/result MUST be rejected with 405 Method Not Allowed (POST only!).
        let (st_get_res, _, _) =
            raw_http(srv.addr(), "GET", "/api/auth/result?cid=abc", &[], b"").await;
        assert_eq!(st_get_res, 405);

        // 6. HKDF-SHA256 + HMAC-SHA256 /api/handshake proof verification!
        let nonce = "0123456789abcdef0123456789abcdef";
        let origin = "http://localhost:3000";
        let (st_hs, hdrs_hs, body_hs) = raw_http(
            srv.addr(),
            "GET",
            &format!("/api/handshake?nonce={nonce}&site=demo"),
            &[("Origin", origin)],
            b"",
        )
        .await;
        assert_eq!(st_hs, 200);
        assert!(hdrs_hs.contains(&format!("{PROTOCOL_HEADER}: {PROTOCOL_VERSION}")));
        let expected_hmac = hmac_sha256_hex(
            token.as_bytes(),
            format!("wingwalk-server-proof:{nonce}:{origin}").as_bytes(),
        );
        assert_eq!(body_hs["proof"], expected_hmac);
        let expected_hkdf = to_hex(
            hkdf_sha256(
                token.as_bytes(),
                Some(nonce.as_bytes()),
                format!("wingwalk-v2-session:{origin}:demo").as_bytes(),
                32,
            )
            .unwrap()
            .expose_secret(),
        );
        assert_eq!(body_hs["hkdfSessionBinding"], expected_hkdf);

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parameterized_route_matrix_enforces_auth_and_handles_all_v2_routes_and_binary_upload()
    {
        let dir = temp_dir("matrix");
        let (mgr, _, _, _) = setup_enrolled_manager(&dir, WebAuthnMode::Off);
        let token = "bridge-tok-matrix-9999";
        let srv = BridgeServer::start(
            BridgeServerConfig {
                bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
                allow_origins: vec!["http://localhost:3000".into()],
                allow_mutations: true,
                ..Default::default()
            },
            Arc::new(MockService),
            mgr,
        )
        .await
        .unwrap();

        // 1. Parameterized unauthenticated rejection matrix across 100% of protected v2 routes.
        let protected_routes: &[(&str, &str)] = &[
            ("GET", "/api/health"),
            ("POST", "/api/health"),
            ("GET", "/api/sessions"),
            ("POST", "/api/sessions"),
            ("GET", "/api/session?id=prob-1"),
            ("POST", "/api/session"),
            ("POST", "/api/session/delete"),
            ("POST", "/api/media/upload"),
            ("POST", "/api/media/upload/chunk"),
            ("POST", "/api/explain"),
            ("POST", "/api/repair"),
            ("POST", "/api/repair/approve"),
            ("POST", "/api/repair/reject"),
            ("POST", "/api/revert"),
            ("POST", "/api/deploy"),
            ("GET", "/api/events?id=prob-1"),
            ("POST", "/api/auth/logout"),
        ];
        for (method, path) in protected_routes {
            let (st, _, _) = raw_http(srv.addr(), method, path, &[], b"{}").await;
            assert_eq!(
                st, 401,
                "unauthenticated {method} {path} must return 401, got {st}"
            );
        }

        // 2. Authenticated happy path across v2 JSON routes.
        let auth_hdr = format!("Bearer {token}");
        let json_routes: &[(&str, &str, &str)] = &[
            ("GET", "/api/health", ""),
            ("GET", "/api/sessions", ""),
            ("GET", "/api/session?id=prob-1", ""),
            ("POST", "/api/session/delete", r#"{"canonicalId":"prob-1"}"#),
            ("POST", "/api/explain", r#"{"title":"t","userPrompt":"p"}"#),
            ("POST", "/api/repair", r#"{"canonicalId":"prob-1"}"#),
            (
                "POST",
                "/api/repair/approve",
                r#"{"canonicalId":"prob-1","patchSha256":"abc"}"#,
            ),
            ("POST", "/api/repair/reject", r#"{"canonicalId":"prob-1"}"#),
            ("POST", "/api/revert", r#"{"canonicalId":"prob-1"}"#),
            ("POST", "/api/deploy", r#"{"canonicalId":"prob-1"}"#),
        ];
        for (method, path, body) in json_routes {
            let (st, hdrs, _) = raw_http(
                srv.addr(),
                method,
                path,
                &[
                    ("Authorization", &auth_hdr),
                    ("Content-Type", "application/json"),
                ],
                body.as_bytes(),
            )
            .await;
            assert_eq!(st, 200, "authenticated {method} {path} failed with {st}");
            assert!(hdrs.contains(&format!("{PROTOCOL_HEADER}: {PROTOCOL_VERSION}")));
        }

        // 3. Binary POST /api/media/upload: valid PNG succeeds; bogus magic fails 400; >16 MiB fails 413.
        let mut fake_png = b"\x89PNG\r\n\x1a\n".to_vec();
        fake_png.extend_from_slice(&[0_u8; 64]);
        let (st_png, _, body_png) = raw_http(
            srv.addr(),
            "POST",
            "/api/media/upload",
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "image/png"),
                ("X-Wingwalk-Filename", "shot.png"),
            ],
            &fake_png,
        )
        .await;
        assert_eq!(st_png, 200);
        assert_eq!(body_png["mimeType"], "image/png");
        assert_eq!(body_png["bytes"], fake_png.len());

        let (st_bad_magic, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/media/upload",
            &[("Authorization", &auth_hdr), ("Content-Type", "image/png")],
            b"NOT_A_PNG_FILE",
        )
        .await;
        assert_eq!(st_bad_magic, 400);

        // Claim Content-Length > 16 MiB -> rejected 413 immediately without reading body.
        let too_big_cl = (AUTH_MEDIA_MAX_BODY_BYTES + 1).to_string();
        let (st_big, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/media/upload",
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "image/png"),
                ("Content-Length", &too_big_cl),
            ],
            b"",
        )
        .await;
        assert_eq!(st_big, 413);

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn webauthn_strict_pkce_gate2_deploy_and_sse_instant_logout_disconnect_and_pool_isolation()
     {
        let dir = temp_dir("strict-flow");
        let (mgr, _clock, sk, cred_id_b64) = setup_enrolled_manager(&dir, WebAuthnMode::Strict);
        let caller_origin = "http://localhost:3000";
        let srv = BridgeServer::start(
            BridgeServerConfig {
                allow_origins: vec![caller_origin.into()],
                allow_mutations: true,
                // Tiny SSE pool (1) to prove SSE saturation CANNOT starve regular API requests!
                max_sse_concurrency: 1,
                max_api_concurrency: 8,
                sse_liveness_check_ms: 100,
                ..Default::default()
            },
            Arc::new(MockService),
            mgr,
        )
        .await
        .unwrap();

        // 1. Issue SessionUnlock challenge with RFC 7636 S256 base64url PKCE commitment.
        let pkce_verifier = "pkce-verifier-random-secret-0123456789";
        let pkce_challenge_b64url = encode_b64url(&sha256(pkce_verifier.as_bytes()));
        let (st_ch, _, body_ch) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/challenge",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "intent": "session:unlock",
                "site": "demo-site",
                "resultChallenge": pkce_challenge_b64url,
            }))
            .unwrap()
            .as_slice(),
        )
        .await;
        assert_eq!(st_ch, 200);
        let cid = body_ch["challengeId"].as_str().unwrap().to_owned();
        let challenge_b64 = body_ch["challenge"].as_str().unwrap().to_owned();
        let auth_url_str = body_ch["authUrl"].as_str().unwrap();
        assert!(auth_url_str.starts_with(srv.ceremony_origin()));
        assert!(!auth_url_str.contains("verifier="));
        assert_eq!(body_ch["allowCredentials"][0]["type"], "public-key");
        assert_eq!(body_ch["allowCredentials"][0]["id"], cred_id_b64);

        // 2. Verify WYSIWYS /api/auth/challenge-info returns files, riskFlags, commandsToRun, workspacePath!
        let (st_info, _, body_info) = raw_http(
            srv.addr(),
            "GET",
            &format!("/api/auth/challenge-info?cid={cid}"),
            &[],
            b"",
        )
        .await;
        assert_eq!(st_info, 200);
        assert_eq!(body_info["workspacePath"], "/tmp/demo-workspace");
        assert!(!body_info["files"].as_array().unwrap().is_empty());
        assert!(!body_info["riskFlags"].as_array().unwrap().is_empty());
        assert!(!body_info["commandsToRun"].as_array().unwrap().is_empty());

        // 3. Complete WebAuthn assertion via /api/auth/verify against canonical `http://localhost:<port>` ceremony origin.
        let (ad, cd, sig) =
            sign_assertion("localhost", srv.ceremony_origin(), &challenge_b64, 2, &sk);
        let (st_ver, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/verify",
            &[("Content-Type", "application/json")],
            serde_json::to_vec(&json!({
                "challengeId": cid,
                "credentialId": cred_id_b64,
                "authenticatorData": ad,
                "clientDataJSON": cd,
                "signature": sig,
            }))
            .unwrap()
            .as_slice(),
        )
        .await;
        assert_eq!(st_ver, 200);

        // 4. PKCE mismatch on POST /api/auth/result MUST fail 401 without consuming the result!
        let (st_bad_pkce, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/result",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "cid": cid, "resultVerifier": "wrong-verifier" }))
                .unwrap()
                .as_slice(),
        )
        .await;
        assert_eq!(st_bad_pkce, 401);

        // Valid PKCE verifier succeeds!
        let (st_res, _, body_res) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/result",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "cid": cid, "resultVerifier": pkce_verifier }))
                .unwrap()
                .as_slice(),
        )
        .await;
        assert_eq!(st_res, 200);
        let session_tok = body_res["sessionToken"].as_str().unwrap().to_owned();
        assert_eq!(body_res["site"], "demo-site");
        let auth_hdr = format!("Bearer {session_tok}");
        let hint = wingwalk_core::crypto::sha256_hex(session_tok.as_bytes());
        let nonce = "hello-bridge-12345678";
        let (st_proof, _, proof) = raw_http(
            srv.addr(),
            "GET",
            &format!("/api/handshake?nonce={nonce}&sessionHint={hint}&site=demo-site"),
            &[("Origin", caller_origin)],
            b"",
        )
        .await;
        assert_eq!(st_proof, 200);
        assert_eq!(proof["bridgeId"], body_res["bridgeId"]);
        assert_eq!(
            proof["proof"],
            wingwalk_core::crypto::hmac_sha256_hex(
                session_tok.as_bytes(),
                format!("wingwalk-server-proof:{nonce}:{caller_origin}").as_bytes()
            )
        );
        let (wrong_site, _, _) = raw_http(
            srv.addr(),
            "GET",
            &format!("/api/handshake?nonce={nonce}&sessionHint={hint}&site=other"),
            &[("Origin", caller_origin)],
            b"",
        )
        .await;
        assert_eq!(wrong_site, 401);

        // 5. Gate 2 /api/deploy without approval token -> 202 gateRequired!
        let (st_g2_init, _, body_g2_init) = raw_http(
            srv.addr(),
            "POST",
            "/api/deploy",
            &[
                ("Origin", caller_origin),
                ("X-Wingwalk-Site", "demo-site"),
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
            ],
            br#"{"canonicalId":"prob-42","artifactDigest":"sha256:abc123","resultChallenge":"75dfb0fe5dd443e70a42189a01b225e32e1aa470c0ab4430b7d0e7d32e692a56"}"#,
        )
        .await;
        assert_eq!(st_g2_init, 202);
        let g2_cid = body_g2_init["gateRequired"]["challengeId"]
            .as_str()
            .unwrap()
            .to_owned();
        let (_, _, g2_info) = raw_http(
            srv.addr(),
            "GET",
            &format!("/api/auth/challenge-info?cid={g2_cid}"),
            &[],
            b"",
        )
        .await;
        let g2_chal = g2_info["challenge"].as_str().unwrap().to_owned();
        let (ad2, cd2, sig2) = sign_assertion("localhost", srv.ceremony_origin(), &g2_chal, 3, &sk);
        let (st_g2_ver, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/verify",
            &[("Content-Type", "application/json")],
            serde_json::to_vec(&json!({
                "challengeId": g2_cid,
                "credentialId": cred_id_b64,
                "authenticatorData": ad2,
                "clientDataJSON": cd2,
                "signature": sig2,
            }))
            .unwrap()
            .as_slice(),
        )
        .await;
        assert_eq!(st_g2_ver, 200);

        let (st_g2_res, _, body_g2_res) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/result",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "cid": g2_cid, "resultVerifier":"s256-long-forward-protected-proof-fixture-1234567890" }))
                .unwrap()
                .as_slice(),
        )
        .await;
        assert_eq!(st_g2_res, 200);
        let gate_tok = body_g2_res["gateApprovalToken"]
            .as_str()
            .unwrap()
            .to_owned();

        // Retry /api/deploy with single-use Gate 2 token -> 200 OK!
        let deploy_body = serde_json::to_vec(&json!({
            "canonicalId": "prob-42",
            "artifactDigest": "sha256:abc123",
            "webauthnApprovalToken": gate_tok,
        }))
        .unwrap();
        let (st_dep, _, body_dep) = raw_http(
            srv.addr(),
            "POST",
            "/api/deploy",
            &[
                ("Origin", caller_origin),
                ("X-Wingwalk-Site", "demo-site"),
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
            ],
            &deploy_body,
        )
        .await;
        assert_eq!(st_dep, 200);
        assert_eq!(body_dep["deployed"], true);
        assert_eq!(body_dep["uvVerified"], true);

        // Replay of the exact same Gate 2 token MUST fail 401!
        let (st_replay, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/deploy",
            &[
                ("Origin", caller_origin),
                ("X-Wingwalk-Site", "demo-site"),
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
            ],
            &deploy_body,
        )
        .await;
        assert_eq!(st_replay, 401);

        // 6. SSE stream pool isolation + push broadcast + instant disconnect (<< 1s) on logout!
        let mut sse_stream = TcpStream::connect(srv.addr()).await.unwrap();
        let sse_req = format!(
            "GET /api/events?id=prob-42&site=demo-site HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Origin: {caller_origin}\r\n\
             Authorization: {auth_hdr}\r\n\r\n",
            srv.addr().port()
        );
        sse_stream.write_all(sse_req.as_bytes()).await.unwrap();

        // Read initial SSE headers + `: connected`.
        let mut init_buf = vec![0_u8; 512];
        let n0 = tokio::time::timeout(Duration::from_secs(2), sse_stream.read(&mut init_buf))
            .await
            .unwrap()
            .unwrap();
        let init_str = String::from_utf8_lossy(&init_buf[..n0]);
        assert!(
            init_str.contains("text/event-stream"),
            "sse init: {init_str}"
        );

        // SSE pool is now full (1/1): a 2nd SSE returns 503, while regular API /api/health STILL returns 200!
        let (st_sse2, _, _) = raw_http(
            srv.addr(),
            "GET",
            "/api/events?id=prob-42&site=demo-site",
            &[("Origin", caller_origin), ("Authorization", &auth_hdr)],
            b"",
        )
        .await;
        assert_eq!(st_sse2, 503, "2nd SSE should hit dedicated SSE cap");

        let (st_health_during_sse, _, _) = raw_http(
            srv.addr(),
            "GET",
            "/api/health?site=demo-site",
            &[("Origin", caller_origin), ("Authorization", &auth_hdr)],
            b"",
        )
        .await;
        assert_eq!(
            st_health_during_sse, 200,
            "regular API must never be starved by full SSE semaphore"
        );

        // Push event arrives immediately via broadcast (no polling).
        srv.publish_event(BridgeEvent {
            canonical_id: Some("prob-42".into()),
            event_name: "session".into(),
            data_json: r#"{"canonicalId":"prob-42","phase":"COMPLETED"}"#.into(),
        });
        let mut accumulated = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !accumulated.contains("event: session") {
            let mut ev_buf = vec![0_u8; 512];
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n1 = tokio::time::timeout(rem, sse_stream.read(&mut ev_buf))
                .await
                .expect("push SSE event must arrive immediately")
                .unwrap();
            assert!(
                n1 > 0,
                "SSE closed unexpectedly before event: {accumulated}"
            );
            accumulated.push_str(&String::from_utf8_lossy(&ev_buf[..n1]));
        }

        // Logout -> SSE MUST close within <= 1s (typically < 20ms)!
        let logout_start = Instant::now();
        let (st_logout, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/logout",
            &[
                ("Origin", caller_origin),
                ("X-Wingwalk-Site", "demo-site"),
                ("Authorization", &auth_hdr),
            ],
            b"{}",
        )
        .await;
        assert_eq!(st_logout, 200);

        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), sse_stream.read_to_end(&mut tail))
            .await
            .expect("SSE stream MUST close within <= 1s of session logout")
            .unwrap();
        let elapsed = logout_start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "SSE close took {elapsed:?} (>= 1s)"
        );
        assert!(
            String::from_utf8_lossy(&tail).contains("event: unauthorized"),
            "SSE should emit unauthorized event before closing"
        );

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn chunked_media_upload_and_sse_expiry_close_within_one_second() {
        let dir = temp_dir("chunk-expiry");
        let (mgr, clock, sk, cred_id_b64) = setup_enrolled_manager(&dir, WebAuthnMode::GatesOnly);
        let token = "chunk-bridge-tok-0001";
        let caller_origin = "http://localhost:3000";
        let srv = BridgeServer::start(
            BridgeServerConfig {
                bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
                allow_origins: vec![caller_origin.into()],
                sse_liveness_check_ms: 80,
                ..Default::default()
            },
            Arc::new(MockService),
            mgr,
        )
        .await
        .unwrap();

        // 1. Two-part chunked JPEG upload via /api/media/upload/chunk (NMH media path).
        let auth_hdr = format!("Bearer {token}");
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpeg.extend_from_slice(&[0x42; 60]);
        let (p0, p1) = jpeg.split_at(32);
        let (st0, _, b0) = raw_http(
            srv.addr(),
            "POST",
            "/api/media/upload/chunk",
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "uploadId": "up-1",
                "chunkIndex": 0,
                "totalChunks": 2,
                "mimeType": "image/jpeg",
                "filename": "frame.jpg",
                "chunkBase64": encode_b64url(p0),
            }))
            .unwrap()
            .as_slice(),
        )
        .await;
        assert_eq!(st0, 202);
        assert_eq!(b0["status"], "chunk_received");

        // Even a colliding upload ID cannot join chunks across two sites.
        let (other_status, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/media/upload/chunk",
            &[
                ("Authorization", &auth_hdr),
                ("X-Wingwalk-Site", "other"),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "uploadId": "up-1",
                "chunkIndex": 1,
                "totalChunks": 2,
                "mimeType": "image/jpeg",
                "filename": "frame.jpg",
                "chunkBase64": encode_b64url(p1),
            }))
            .unwrap()
            .as_slice(),
        )
        .await;
        assert_eq!(other_status, 202);

        let (st1, _, b1) = raw_http(
            srv.addr(),
            "POST",
            "/api/media/upload/chunk",
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "uploadId": "up-1",
                "chunkIndex": 1,
                "totalChunks": 2,
                "mimeType": "image/jpeg",
                "filename": "frame.jpg",
                "chunkBase64": encode_b64url(p1),
            }))
            .unwrap()
            .as_slice(),
        )
        .await;
        assert_eq!(st1, 200);
        assert_eq!(b1["mimeType"], "image/jpeg");
        assert_eq!(b1["bytes"], jpeg.len());

        // 2. Mint WebAuthn session, open SSE, advance MockClock past 1h idle -> SSE closes <= 1s!
        let (_, _, ch) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/challenge",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            br#"{"intent":"session:unlock","site":"demo-site","resultChallenge":"75dfb0fe5dd443e70a42189a01b225e32e1aa470c0ab4430b7d0e7d32e692a56"}"#,
        )
        .await;
        let cid = ch["challengeId"].as_str().unwrap();
        let chal = ch["challenge"].as_str().unwrap();
        let (ad, cd, sig) = sign_assertion("localhost", srv.ceremony_origin(), chal, 2, &sk);
        let (stv, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/verify",
            &[("Content-Type", "application/json")],
            serde_json::to_vec(&json!({
                "challengeId": cid,
                "credentialId": cred_id_b64,
                "authenticatorData": ad,
                "clientDataJSON": cd,
                "signature": sig,
            }))
            .unwrap()
            .as_slice(),
        )
        .await;
        assert_eq!(stv, 200);
        let (_, _, res) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/result",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "cid": cid, "resultVerifier":"s256-long-forward-protected-proof-fixture-1234567890" }))
                .unwrap()
                .as_slice(),
        )
        .await;
        let sess_tok = res["sessionToken"].as_str().unwrap();

        let mut sse = TcpStream::connect(srv.addr()).await.unwrap();
        sse.write_all(
            format!(
                "GET /api/events?id=prob-1&site=demo-site HTTP/1.1\r\n\
                 Host: 127.0.0.1:{}\r\n\
                 Origin: {caller_origin}\r\n\
                 Authorization: Bearer {sess_tok}\r\n\r\n",
                srv.addr().port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = vec![0_u8; 512];
        let _ = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut buf))
            .await
            .unwrap()
            .unwrap();

        // Advance MockClock past 1h sliding idle -> non-refreshing SSE check MUST close <= 1s!
        clock.advance_ms(3_660_000);
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), sse.read_to_end(&mut tail))
            .await
            .expect("SSE stream must close <= 1s on session idle expiry")
            .unwrap();
        assert!(String::from_utf8_lossy(&tail).contains("session_expired"));

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn expired_unverified_challenge_returns_410_gone_and_preauth_does_not_starve_api() {
        let dir = temp_dir("410-preauth");
        let (mgr, clock, _, _) = setup_enrolled_manager(&dir, WebAuthnMode::GatesOnly);
        let token = "tok-preauth-iso-1234";
        let caller_origin = "http://localhost:3000";
        let srv = BridgeServer::start(
            BridgeServerConfig {
                bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
                allow_origins: vec![caller_origin.into()],
                max_preauth_concurrency: 1,
                max_api_concurrency: 4,
                ..Default::default()
            },
            Arc::new(MockService),
            mgr,
        )
        .await
        .unwrap();

        let (st_ch, _, ch) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/challenge",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            br#"{"intent":"session:unlock","site":"demo-site","resultChallenge":"75dfb0fe5dd443e70a42189a01b225e32e1aa470c0ab4430b7d0e7d32e692a56"}"#,
        )
        .await;
        assert_eq!(st_ch, 200);
        let cid = ch["challengeId"].as_str().unwrap().to_owned();

        // Hold the sole pre-auth permit with a long-poll on /api/auth/result.
        let addr = srv.addr();
        let cid_c = cid.clone();
        let lp_task = tokio::spawn(async move {
            raw_http(
                addr,
                "POST",
                "/api/auth/result",
                &[
                    ("Origin", caller_origin),
                    ("Content-Type", "application/json"),
                ],
                serde_json::to_vec(&json!({ "cid": cid_c, "waitMs": 300 }))
                    .unwrap()
                    .as_slice(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Authenticated /api/health MUST still return 200 while pre-auth pool is saturated!
        let (st_health, _, _) = raw_http(
            srv.addr(),
            "GET",
            "/api/health?site=demo-site",
            &[
                ("Origin", caller_origin),
                ("Authorization", &format!("Bearer {token}")),
            ],
            b"",
        )
        .await;
        assert_eq!(st_health, 200);
        let (st_lp, _, body_lp) = lp_task.await.unwrap();
        assert_eq!(st_lp, 202);
        assert_eq!(body_lp["status"], "pending");

        // Advance MockClock past challenge TTL (10 minutes) -> /api/auth/result returns 410 Gone
        // and /api/auth/challenge-info returns 404 Not Found!
        clock.advance_ms(600_000);
        let (st_gone, _, body_gone) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/result",
            &[
                ("Origin", caller_origin),
                ("Content-Type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "cid": cid, "waitMs": 5_000 }))
                .unwrap()
                .as_slice(),
        )
        .await;
        assert_eq!(st_gone, 410);
        assert_eq!(body_gone["status"], "expired");

        let (st_info, _, _) = raw_http(
            srv.addr(),
            "GET",
            &format!("/api/auth/challenge-info?cid={cid}"),
            &[],
            b"",
        )
        .await;
        assert_eq!(st_info, 404);

        // When keys are already enrolled, unauthenticated /api/auth/enroll/challenge MUST fail 401.
        let (st_enr, _, _) = raw_http(
            srv.addr(),
            "POST",
            "/api/auth/enroll/challenge",
            &[("Content-Type", "application/json")],
            b"{}",
        )
        .await;
        assert_eq!(st_enr, 401);

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
