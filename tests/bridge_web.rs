#![cfg(feature = "bridge")]

use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wingwalk::bridge::start_bridge_server;
use wingwalk::{
    BridgeConfig, CalloutSubject, RepairPhase, SimulatedBackend, SiteTarget, WingwalkConfig,
};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "wingwalk-bridge-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[allow(clippy::too_many_arguments)]
async fn raw_http_with_headers(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    host: &str,
    origin: Option<&str>,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(o) = origin {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), resp_body.to_owned())
}

async fn raw_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    host: &str,
    origin: Option<&str>,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String, String) {
    raw_http_with_headers(addr, method, path, host, origin, token, &[], body).await
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut w = [0_u32; 64];
        for (i, ch) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([ch[0], ch[1], ch[2], ch[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = [0_u8; 32];
    for (i, w) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut k = [0_u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256_bytes(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner_in = Vec::with_capacity(64 + msg.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(msg);
    let inner = sha256_bytes(&inner_in);
    let mut outer_in = Vec::with_capacity(64 + 32);
    outer_in.extend_from_slice(&opad);
    outer_in.extend_from_slice(&inner);
    sha256_bytes(&outer_in)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn bridge_enforces_host_origin_bearer_and_runs_explain_repair_roundtrip() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cfg = WingwalkConfig::default();
        cfg.bridge.port = 0;
        cfg.bridge.allow_origins = vec!["http://localhost:3000".into()];
        cfg.bridge.allow_mutations = true;
        cfg.wingwalk.mode = "sim".into();

        let handle = start_bridge_server(cfg, Some(Arc::new(SimulatedBackend::instant())), true)
            .await
            .expect("bridge start");

        let addr = handle.addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let tok = handle.token().to_owned();

        // 1. Bad Host -> 403
        let (st, _, _) = raw_http(
            addr,
            "GET",
            "/api/health",
            "evil.example.com",
            None,
            Some(&tok),
            None,
        )
        .await;
        assert_eq!(st, 403);

        // 2. Bad Origin -> 403
        let (st, _, _) = raw_http(
            addr,
            "GET",
            "/api/health",
            &host,
            Some("https://evil.example.com"),
            Some(&tok),
            None,
        )
        .await;
        assert_eq!(st, 403);

        // 3. Missing / wrong token -> 401
        let (st, _, _) = raw_http(
            addr,
            "GET",
            "/api/health",
            &host,
            Some("http://localhost:3000"),
            Some("wrong-token"),
            None,
        )
        .await;
        assert_eq!(st, 401);

        // 4. OPTIONS preflight includes PNA header
        let (st, head, _) = raw_http(
            addr,
            "OPTIONS",
            "/api/explain",
            &host,
            Some("http://localhost:3000"),
            None,
            None,
        )
        .await;
        assert_eq!(st, 204);
        assert!(head.contains("Access-Control-Allow-Private-Network: true"));

        // 5. Widget JS serves closed Shadow DOM component (and rejects missing Origin)
        let (st_no_org, _, _) =
            raw_http(addr, "GET", "/wingwalk.js", &host, None, None, None).await;
        assert_eq!(st_no_org, 403);

        let (st, _, js) = raw_http(
            addr,
            "GET",
            "/wingwalk.js",
            &host,
            Some("http://localhost:3000"),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert!(js.contains("wingwalk-bubble"));
        assert!(js.contains("attachShadow({ mode: 'closed' })"));

        // 6. Explain + poll session + OOB-approved repair end-to-end
        let explain_body = json!({
            "title": "Button Misaligned",
            "category": "CSS",
            "currentValue": "12px off",
            "uiHint": "Fix button alignment",
            "userPrompt": "Center this button",
            "deliberation": "parallel"
        })
        .to_string();
        let (st, _, resp) = raw_http(
            addr,
            "POST",
            "/api/explain",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&explain_body),
        )
        .await;
        assert_eq!(st, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp).unwrap();
        let cid = parsed["canonicalId"].as_str().unwrap().to_owned();

        let mut ready = false;
        for _ in 0..40 {
            let (st, _, body) = raw_http(
                addr,
                "GET",
                &format!("/api/session?id={cid}"),
                &host,
                Some("http://localhost:3000"),
                Some(&tok),
                None,
            )
            .await;
            assert_eq!(st, 200);
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            if v["session"]["loading"] == false && !v["session"]["diagnosis"].is_null() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ready, "simulated explain via bridge must finish");

        // Initial repair call issues OOB approval challenge (202) without leaking code.
        let repair_body = json!({ "canonicalId": cid }).to_string();
        let (st, _, chal_resp) = raw_http(
            addr,
            "POST",
            "/api/repair",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&repair_body),
        )
        .await;
        assert_eq!(st, 202);
        let chal_json: serde_json::Value = serde_json::from_str(&chal_resp).unwrap();
        assert_eq!(chal_json["approvalRequired"], true);
        let challenge_id = chal_json["challengeId"].as_str().unwrap().to_owned();
        let code = handle
            .pending_approval_code(&challenge_id)
            .expect("pending approval code must exist");
        assert!(
            !chal_resp.contains(&code),
            "HTTP response must never leak approval code"
        );

        let approved_body = json!({
            "canonicalId": cid,
            "challengeId": challenge_id,
            "approvalCode": code,
        })
        .to_string();
        let (st, _, _) = raw_http(
            addr,
            "POST",
            "/api/repair",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&approved_body),
        )
        .await;
        assert_eq!(st, 200);

        handle.shutdown();
    });
}

#[test]
fn bridge_defaults_and_script_load_are_fail_closed() {
    let defaults = BridgeConfig::default();
    assert_eq!(defaults.port, 0);
    assert!(defaults.allow_origins.is_empty());
    assert!(!defaults.allow_mutations);

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cfg = WingwalkConfig::default();
        cfg.bridge.port = 0;
        cfg.bridge.allow_origins = vec!["http://localhost:3000".into()];
        cfg.wingwalk.mode = "sim".into();

        let handle = start_bridge_server(cfg, Some(Arc::new(SimulatedBackend::instant())), true)
            .await
            .expect("bridge start");
        let addr = handle.addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let tok = handle.token().to_owned();

        assert!(!handle.script_tag().contains("data-token"));
        assert!(!handle.script_tag().contains(&tok));

        // Missing Origin on /wingwalk.js -> 403
        let (st, _, _) = raw_http(addr, "GET", "/wingwalk.js", &host, None, None, None).await;
        assert_eq!(st, 403);

        // no-cors script load -> 403
        let (st, _, _) = raw_http_with_headers(
            addr,
            "GET",
            "/wingwalk.js",
            &host,
            Some("http://localhost:3000"),
            None,
            &[("Sec-Fetch-Mode", "no-cors")],
            None,
        )
        .await;
        assert_eq!(st, 403);

        // Allowed Origin with CORS -> 200 and hardened widget source
        let (st, _, js) = raw_http_with_headers(
            addr,
            "GET",
            "/wingwalk.js",
            &host,
            Some("http://localhost:3000"),
            None,
            &[("Sec-Fetch-Mode", "cors")],
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert!(!js.contains("localStorage"));
        assert!(!js.contains("innerHTML"));
        assert!(!js.contains("window.prompt"));
        assert!(!js.contains("EventSource"));
        assert!(!js.contains("41900"));
        assert!(js.contains("crypto.subtle"));

        // Query-string ?token= auth must be rejected (401)
        let (st, _, _) = raw_http(
            addr,
            "GET",
            &format!("/api/events?id=x&token={tok}"),
            &host,
            Some("http://localhost:3000"),
            None,
            None,
        )
        .await;
        assert_eq!(st, 401);

        // Query-string ?token= on /api/health must also be rejected (401)
        let (st, _, _) = raw_http(
            addr,
            "GET",
            &format!("/api/health?token={tok}"),
            &host,
            Some("http://localhost:3000"),
            None,
            None,
        )
        .await;
        assert_eq!(st, 401);

        handle.shutdown();
    });
}

#[test]
fn bridge_handshake_verifies_server_identity_with_hmac() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cfg = WingwalkConfig::default();
        cfg.bridge.port = 0;
        cfg.bridge.allow_origins = vec!["http://localhost:3000".into()];
        cfg.wingwalk.mode = "sim".into();

        let handle = start_bridge_server(cfg, Some(Arc::new(SimulatedBackend::instant())), true)
            .await
            .expect("bridge start");
        let addr = handle.addr();
        let host = format!("127.0.0.1:{}", addr.port());

        let nonce = "0123456789abcdef0123456789abcdef";
        let (st, _, body) = raw_http(
            addr,
            "GET",
            &format!("/api/handshake?nonce={nonce}"),
            &host,
            Some("http://localhost:3000"),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        let proof = parsed["proof"].as_str().unwrap();

        let expected = hmac_sha256_hex(
            handle.token().as_bytes(),
            format!("wingwalk-server-proof:{nonce}:http://localhost:3000").as_bytes(),
        );
        assert_eq!(proof, expected);

        let wrong = hmac_sha256_hex(
            b"squatter-token",
            format!("wingwalk-server-proof:{nonce}:http://localhost:3000").as_bytes(),
        );
        assert_ne!(proof, wrong);

        handle.shutdown();
    });
}

#[test]
fn bridge_isolates_sites_by_origin_and_hides_site_list_from_health() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cfg = WingwalkConfig::default();
        cfg.bridge.port = 0;
        cfg.wingwalk.mode = "sim".into();
        cfg.sites = vec![
            SiteTarget {
                name: "site_a".into(),
                origins: vec!["http://localhost:3001".into()],
                ..Default::default()
            },
            SiteTarget {
                name: "site_b".into(),
                origins: vec!["http://localhost:3002".into()],
                ..Default::default()
            },
        ];

        let handle = start_bridge_server(cfg, Some(Arc::new(SimulatedBackend::instant())), true)
            .await
            .expect("bridge start");
        let addr = handle.addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let tok = handle.token().to_owned();

        // /api/health from site_a must NOT leak site_b or all site names
        let (st, _, health_body) = raw_http(
            addr,
            "GET",
            "/api/health",
            &host,
            Some("http://localhost:3001"),
            Some(&tok),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let health: serde_json::Value = serde_json::from_str(&health_body).unwrap();
        assert_eq!(health["site"], "site_a");
        assert!(health.get("sites").is_none());
        assert!(!health_body.contains("site_b"));

        // site_a trying to target site_b via body `site` override must get 403
        let cross_body = json!({
            "title": "Cross-site attempt",
            "site": "site_b",
            "userPrompt": "steal site_b"
        })
        .to_string();
        let (st, _, _) = raw_http(
            addr,
            "POST",
            "/api/explain",
            &host,
            Some("http://localhost:3001"),
            Some(&tok),
            Some(&cross_body),
        )
        .await;
        assert_eq!(st, 403);

        handle.shutdown();
    });
}

#[test]
fn bridge_enforces_mutation_flag_can_fix_murderboard_diff_approval_and_deploy_gates() {
    let ws = temp_dir("full-gates");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

    fn sim_patch(root: &std::path::Path) -> wingwalk::Result<Vec<String>> {
        fs::write(root.join("lib.rs"), "pub fn v() -> i32 { 2 }\n")?;
        Ok(vec!["lib.rs".into()])
    }

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        // Part A: allow_mutations == false blocks /api/repair
        let mut ro_cfg = WingwalkConfig::default();
        ro_cfg.bridge.port = 0;
        ro_cfg.bridge.allow_origins = vec!["http://localhost:3000".into()];
        ro_cfg.bridge.allow_mutations = false;
        ro_cfg.wingwalk.mode = "sim".into();

        let ro_handle =
            start_bridge_server(ro_cfg, Some(Arc::new(SimulatedBackend::instant())), true)
                .await
                .unwrap();
        let ro_addr = ro_handle.addr();
        let ro_host = format!("127.0.0.1:{}", ro_addr.port());
        let ro_tok = ro_handle.token().to_owned();
        let (st, _, _) = raw_http(
            ro_addr,
            "POST",
            "/api/repair",
            &ro_host,
            Some("http://localhost:3000"),
            Some(&ro_tok),
            Some(&json!({ "canonicalId": "anything" }).to_string()),
        )
        .await;
        assert_eq!(st, 403);
        ro_handle.shutdown();

        // Part B: allow_mutations == true enforces can_fix, murderboard, diff approval, deploy gate
        let mut cfg = WingwalkConfig::default();
        cfg.bridge.port = 0;
        cfg.bridge.allow_origins = vec!["http://localhost:3000".into()];
        cfg.bridge.allow_mutations = true;
        cfg.wingwalk.workspace = ws.clone();
        cfg.wingwalk.mode = "live".into();
        cfg.repair.isolated_worktree = true;
        cfg.repair.require_diff_approval = true;
        cfg.repair.verify_cmd = Some(vec!["sh".into(), "-c".into(), "exit 0".into()]);
        cfg.repair.build_cmd = None;
        cfg.repair.deploy_cmd = Some(vec!["sh".into(), "-c".into(), "echo deployed-ok".into()]);

        let backend = Arc::new(SimulatedBackend {
            step_delay: Duration::ZERO,
            apply_patch_fn: Some(sim_patch),
            simulate_murderboard_blocker: true,
            ..SimulatedBackend::instant()
        });
        let handle = start_bridge_server(cfg, Some(backend), false)
            .await
            .unwrap();
        let addr = handle.addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let tok = handle.token().to_owned();

        // Deploy before any repair -> 409
        let (st, _, _) = raw_http(
            addr,
            "POST",
            "/api/deploy",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&json!({ "canonicalId": "nonexistent" }).to_string()),
        )
        .await;
        assert_eq!(st, 409);

        // Explain with murderboard -> blocked diagnosis -> POST /api/repair returns 403
        let (st, _, exp_body) = raw_http(
            addr,
            "POST",
            "/api/explain",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(
                &json!({
                    "title": "Blocked Bug",
                    "deliberation": "murderboard",
                    "userPrompt": "Check"
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(st, 200);
        let mb_cid = serde_json::from_str::<serde_json::Value>(&exp_body).unwrap()["canonicalId"]
            .as_str()
            .unwrap()
            .to_owned();

        for _ in 0..40 {
            let (_, _, sbody) = raw_http(
                addr,
                "GET",
                &format!("/api/session?id={mb_cid}"),
                &host,
                Some("http://localhost:3000"),
                Some(&tok),
                None,
            )
            .await;
            let v: serde_json::Value = serde_json::from_str(&sbody).unwrap();
            if v["session"]["loading"] == false {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (st, _, _) = raw_http(
            addr,
            "POST",
            "/api/repair",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&json!({ "canonicalId": mb_cid }).to_string()),
        )
        .await;
        assert_eq!(st, 403, "murderboard_blocked must block /api/repair");

        // Now run Parallel explain -> repair -> AWAITING_DIFF_APPROVAL -> approve -> COMPLETED -> deploy
        let (st, _, p_body) = raw_http(
            addr,
            "POST",
            "/api/explain",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(
                &json!({
                    "title": "Fixable Bug",
                    "deliberation": "parallel",
                    "userPrompt": "Fix"
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(st, 200);
        let cid = serde_json::from_str::<serde_json::Value>(&p_body).unwrap()["canonicalId"]
            .as_str()
            .unwrap()
            .to_owned();

        for _ in 0..40 {
            let (_, _, sbody) = raw_http(
                addr,
                "GET",
                &format!("/api/session?id={cid}"),
                &host,
                Some("http://localhost:3000"),
                Some(&tok),
                None,
            )
            .await;
            let v: serde_json::Value = serde_json::from_str(&sbody).unwrap();
            if v["session"]["loading"] == false {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Start repair with OOB code
        let (st, _, ch1) = raw_http(
            addr,
            "POST",
            "/api/repair",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&json!({ "canonicalId": cid }).to_string()),
        )
        .await;
        assert_eq!(st, 202);
        let ch1_id = serde_json::from_str::<serde_json::Value>(&ch1).unwrap()["challengeId"]
            .as_str()
            .unwrap()
            .to_owned();
        let ch1_code = handle.pending_approval_code(&ch1_id).unwrap();
        let (st, _, _) = raw_http(
            addr,
            "POST",
            "/api/repair",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(
                &json!({
                    "canonicalId": cid,
                    "challengeId": ch1_id,
                    "approvalCode": ch1_code
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(st, 200);

        // Wait for AWAITING_DIFF_APPROVAL
        let mut patch_sha = String::new();
        for _ in 0..40 {
            let (_, _, sbody) = raw_http(
                addr,
                "GET",
                &format!("/api/session?id={cid}"),
                &host,
                Some("http://localhost:3000"),
                Some(&tok),
                None,
            )
            .await;
            let v: serde_json::Value = serde_json::from_str(&sbody).unwrap();
            if v["repair"]["phase"] == "AWAITING_DIFF_APPROVAL" {
                patch_sha = v["repair"]["patchSha256"].as_str().unwrap().to_owned();
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!patch_sha.is_empty());

        // Deploy while awaiting diff approval -> 409
        let (st, _, _) = raw_http(
            addr,
            "POST",
            "/api/deploy",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&json!({ "canonicalId": cid }).to_string()),
        )
        .await;
        assert_eq!(st, 409);

        // Approve diff with OOB code
        let (st, _, ch2) = raw_http(
            addr,
            "POST",
            "/api/repair/approve",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&json!({ "canonicalId": cid, "patchSha256": patch_sha }).to_string()),
        )
        .await;
        assert_eq!(st, 202);
        let ch2_id = serde_json::from_str::<serde_json::Value>(&ch2).unwrap()["challengeId"]
            .as_str()
            .unwrap()
            .to_owned();
        let ch2_code = handle.pending_approval_code(&ch2_id).unwrap();
        let (st, _, _) = raw_http(
            addr,
            "POST",
            "/api/repair/approve",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(
                &json!({
                    "canonicalId": cid,
                    "patchSha256": patch_sha,
                    "challengeId": ch2_id,
                    "approvalCode": ch2_code
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(st, 200);

        // Wait for COMPLETED
        let mut completed = false;
        for _ in 0..40 {
            let (_, _, sbody) = raw_http(
                addr,
                "GET",
                &format!("/api/session?id={cid}"),
                &host,
                Some("http://localhost:3000"),
                Some(&tok),
                None,
            )
            .await;
            let v: serde_json::Value = serde_json::from_str(&sbody).unwrap();
            if v["repair"]["phase"] == "COMPLETED" {
                assert_eq!(v["repair"]["verified"], true);
                completed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(completed);

        // Now deploy with OOB code -> 200
        let (st, _, ch3) = raw_http(
            addr,
            "POST",
            "/api/deploy",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(&json!({ "canonicalId": cid }).to_string()),
        )
        .await;
        assert_eq!(st, 202);
        let ch3_id = serde_json::from_str::<serde_json::Value>(&ch3).unwrap()["challengeId"]
            .as_str()
            .unwrap()
            .to_owned();
        let ch3_code = handle.pending_approval_code(&ch3_id).unwrap();
        let (st, _, deploy_body) = raw_http(
            addr,
            "POST",
            "/api/deploy",
            &host,
            Some("http://localhost:3000"),
            Some(&tok),
            Some(
                &json!({
                    "canonicalId": cid,
                    "challengeId": ch3_id,
                    "approvalCode": ch3_code
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(st, 200);
        let dj: serde_json::Value = serde_json::from_str(&deploy_body).unwrap();
        assert_eq!(dj["deployed"], true);

        handle.shutdown();
    });

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn unused_subject_import_compile_guard() {
    let _ = CalloutSubject::info("id", "t", "c", "v", "h");
    let _ = RepairPhase::AwaitingDiffApproval;
}
