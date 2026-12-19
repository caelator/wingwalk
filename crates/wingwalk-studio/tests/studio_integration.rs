#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wingwalk_auth::{WebAuthnManager, WebAuthnPolicy};
use wingwalk_bridge::{BridgeServer, BridgeServerConfig};
use wingwalk_core::clock::MockClock;
use wingwalk_core::config::WebAuthnMode;
use wingwalk_core::crypto::{SecretBytes, random_hex};
use wingwalk_protocol::WatchEventKind;
use wingwalk_studio::{
    ProjectProfile, STUDIO_STRICT_CSP, StudioActor, StudioActorHandle, StudioRuntimeConfig,
    StudioShellConfig, StudioShellHost, StudioTab, studio_csp_for_bridge,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("ww-studio-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    let mut has_host = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{}\r\n", addr.port()));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let (hdr, body_str) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, hdr.to_owned(), body_str.to_owned())
}

#[tokio::test]
async fn profile_switch_immediately_stops_active_mic_watch_and_helper_browser() {
    let tmp = TempDir::new("profile-switch");
    let ws1 = tmp.path().join("ws1");
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(&ws1).unwrap();
    fs::create_dir_all(&ws2).unwrap();

    let p1 = ProjectProfile::local("proj-a", "Alpha", &ws1, tmp.path().join("j1"));
    let p2 = ProjectProfile::local("proj-b", "Beta", &ws2, tmp.path().join("j2"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));

    let actor = StudioActor::new(p1, clock).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());

    // Start Watch Me + live mic + supervised helper child.
    let _watch_id = handle.start_watch(true).await.unwrap();
    assert!(!handle.snapshot_latest().watch_sensors.mic_live);
    handle.set_mic_state(true, false).await.unwrap();
    let _seq = handle
        .record_watch_event(WatchEventKind::Scroll { dx: 0.0, dy: 40.0 })
        .await
        .unwrap();
    let mut dummy_helper = std::process::Command::new("/bin/sleep");
    dummy_helper.arg("30");
    handle.spawn_helper_browser(dummy_helper).await.unwrap();

    let before = handle.snapshot_latest();
    assert!(before.watch_sensors.watch_live);
    assert!(before.watch_sensors.mic_live);
    assert!(before.helper_browser_running);

    // Switch profile -> MUST immediately stop mic, Watch Me, and helper browser!
    let after = handle.switch_profile(p2).await.unwrap();
    assert_eq!(after.active_profile_id, "proj-b");
    assert_eq!(after.profile_switch_count, 1);
    assert!(
        !after.watch_sensors.watch_live,
        "Watch Me must stop on profile switch"
    );
    assert!(
        !after.watch_sensors.mic_live,
        "Live mic must stop on profile switch"
    );
    assert!(
        !after.helper_browser_running,
        "Helper browser child must be reaped on profile switch"
    );

    // Lock-free UI snapshot read + non-blocking try_set_tab never block.
    assert!(handle.try_set_tab(StudioTab::ThreadsAndDiff));
    let tab_snap = handle
        .set_tab(StudioTab::ProjectAndGuardrails)
        .await
        .unwrap();
    assert_eq!(tab_snap.active_tab, StudioTab::ProjectAndGuardrails);
}

#[tokio::test]
async fn studio_bridge_service_runs_end_to_end_stage_approve_and_undo_with_workspace_actor() {
    let tmp = TempDir::new("bridge-e2e");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

    let profile = ProjectProfile::local("demo", "Demo App", &ws, tmp.path().join("journal"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let service = handle.bridge_service();

    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock,
        )
        .unwrap(),
    );

    let tok = "studio-e2e-bridge-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        service,
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 1. /api/explain runs REAL 3-seat DeliberationEngine returning seatNotes + diagnosis!
    let (st_exp, _, body_exp) = http_req(
        srv.addr(),
        "POST",
        "/api/explain",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:studio-e2e","deliberation":"murderboard","title":"Fix version","userPrompt":"bump to 2"}"#,
    )
    .await;
    assert_eq!(st_exp, 200, "explain failed: {body_exp}");
    let exp_json: Value = serde_json::from_str(&body_exp).unwrap();
    assert_eq!(exp_json["status"], "diagnosed");
    assert_eq!(exp_json["mode"], "sim");
    assert_eq!(exp_json["seatNotes"].as_array().unwrap().len(), 3);
    assert!(exp_json["diagnosis"].is_object());

    let job_body = serde_json::json!({"operationId":exp_json["operationId"]}).to_string();
    let job_headers = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    assert_eq!(
        http_req(srv.addr(), "POST", "/api/jobs", &[], b"{}")
            .await
            .0,
        401
    );
    let (status, _, job) = http_req(
        srv.addr(),
        "POST",
        "/api/jobs",
        &job_headers,
        job_body.as_bytes(),
    )
    .await;
    assert_eq!(status, 200, "{job}");
    let info: Value = serde_json::from_str(&job).unwrap();
    assert_eq!(info["state"], "succeeded");
    assert_eq!(info["kind"], "explain");
    assert_eq!(info["cancellable"], false);
    assert!(!job.contains("bump to 2"));
    let (status, _, expired) = http_req(
        srv.addr(),
        "POST",
        "/api/jobs/cancel",
        &job_headers,
        job_body.as_bytes(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&expired).unwrap()["state"],
        "succeeded"
    );
    assert_eq!(
        http_req(
            srv.addr(),
            "POST",
            "/api/explain",
            &job_headers,
            job_body.as_bytes()
        )
        .await
        .0,
        400
    );

    // 1b. /api/studio/state, /api/watch/*, and /api/metrics round-trip!
    let (st_state, _, body_state) = http_req(
        srv.addr(),
        "GET",
        "/api/studio/state",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_state, 200, "studio state failed: {body_state}");
    let state_json: Value = serde_json::from_str(&body_state).unwrap();
    assert_eq!(state_json["activeProfileName"], "Demo App");

    let (st_ws, _, body_ws) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/start",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"enableMic":true}"#,
    )
    .await;
    assert_eq!(st_ws, 200, "watch start failed: {body_ws}");

    let watch = serde_json::from_str::<Value>(&body_ws).unwrap();
    assert_eq!(watch["micLive"], false);
    let (st_we, _, body_we) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/event",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        serde_json::json!({"watchId":watch["watchId"],"clientSeq":1,"kind":"click","x":120,"y":80,"target":"#btn","tMs":0}).to_string().as_bytes(),
    )
    .await;
    assert_eq!(st_we, 200, "watch event failed: {body_we}");

    let (st_wstop, _, body_wstop) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/stop",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        body_ws.as_bytes(),
    )
    .await;
    assert_eq!(st_wstop, 200, "watch stop failed: {body_wstop}");

    let (st_met, _, body_met) = http_req(
        srv.addr(),
        "GET",
        "/api/metrics",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_met, 200, "metrics failed: {body_met}");
    let met_json: Value = serde_json::from_str(&body_met).unwrap();
    assert!(met_json["api_requests_total"].as_u64().unwrap() >= 5);
    assert_eq!(met_json["active_profile"], "Demo App");

    // 2. /api/repair (stage Myers diff in isolated staging dir)
    let (st_rep, _, body_rep) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[("Authorization", &auth), ("Content-Type", "application/json")],
        br#"{"canonicalId":"session:studio-e2e","edits":{"src/lib.rs":"pub fn v() -> u32 { 2 }\n"}}"#,
    )
    .await;
    assert_eq!(st_rep, 200, "repair stage failed: {body_rep}");
    let rep_json: Value = serde_json::from_str(&body_rep).unwrap();
    let sha = rep_json["patchSha256"].as_str().unwrap().to_owned();
    // Live file must still be `1` prior to approval!
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 1 }\n"
    );

    let headers = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let (missing, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/repair/approve",
        &headers,
        br#"{"canonicalId":"session:studio-e2e"}"#,
    )
    .await;
    assert_eq!(missing, 400);
    let stale =
        serde_json::json!({"canonicalId":"session:studio-e2e","patchSha256":sha,"generation":0});
    let (status, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/repair/approve",
        &headers,
        stale.to_string().as_bytes(),
    )
    .await;
    assert_eq!(status, 400);
    assert!(
        fs::read_to_string(ws.join("src/lib.rs"))
            .unwrap()
            .contains("{ 1 }")
    );
    // 3. /api/repair/approve -> atomically promotes to live workspace with disk backup
    let approve_body = format!(r#"{{"canonicalId":"session:studio-e2e","patchSha256":"{sha}"}}"#);
    let (st_app, _, body_app) = http_req(
        srv.addr(),
        "POST",
        "/api/repair/approve",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        approve_body.as_bytes(),
    )
    .await;
    assert_eq!(st_app, 200, "approve failed: {body_app}");
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 2 }\n"
    );

    let (force, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/revert",
        &headers,
        br#"{"canonicalId":"session:studio-e2e","force":true}"#,
    )
    .await;
    assert_eq!(force, 403);
    // The durable backup stays addressable after its transient session disappears.
    let (deleted, _, msg) = http_req(
        srv.addr(),
        "POST",
        "/api/session/delete",
        &headers,
        br#"{"canonicalId":"session:studio-e2e"}"#,
    )
    .await;
    assert_eq!(deleted, 200, "{msg}");
    let (st, _, msg) = http_req(srv.addr(), "POST", "/api/undo/history", &headers, b"{}").await;
    assert_eq!(st, 200, "{msg}");
    let page: Value = serde_json::from_str(&msg).unwrap();
    assert_eq!(page["backups"].as_array().unwrap().len(), 1);
    assert!(page["next"].is_null());
    let backup = &page["backups"][0];
    assert_eq!(backup["patchSha256"], sha);
    assert_eq!(backup["fileCount"], 1);
    let undo = serde_json::json!({"canonicalId":"session:studio-e2e","backupId":backup["backupId"],"generation":backup["generation"]});
    for (key, bad) in [
        ("canonicalId", Value::from("session:wrong")),
        (
            "generation",
            Value::from(backup["generation"].as_u64().unwrap() + 1),
        ),
    ] {
        let mut stale = undo.clone();
        stale[key] = bad;
        let (st, _, msg) = http_req(
            srv.addr(),
            "POST",
            "/api/revert",
            &headers,
            stale.to_string().as_bytes(),
        )
        .await;
        assert_eq!(st, 403, "{msg}");
    }
    let (st_rev, _, body_rev) = http_req(
        srv.addr(),
        "POST",
        "/api/revert",
        &headers,
        undo.to_string().as_bytes(),
    )
    .await;
    assert_eq!(st_rev, 200, "revert failed: {body_rev}");
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 1 }\n"
    );

    let (st, _, msg) = http_req(srv.addr(), "POST", "/api/undo/history", &headers, b"{}").await;
    assert_eq!(st, 200, "{msg}");
    let page: Value = serde_json::from_str(&msg).unwrap();
    assert_eq!(page["backups"], serde_json::json!([]));

    srv.shutdown();
}

#[tokio::test]
async fn retained_undo_survives_restart_session_eviction_and_conflicting_edits() {
    use serde_json::json;
    use wingwalk_bridge::{BridgeService, RequestContext};
    let tmp = TempDir::new("undo-eviction");
    let ws = tmp.path().join("ws");
    let other = tmp.path().join("other");
    fs::create_dir(&ws).unwrap();
    fs::create_dir(&other).unwrap();
    let profile = ProjectProfile::local("demo", "Demo", &ws, tmp.path().join("journal"));
    let clock = Arc::new(MockClock::new(10_000));
    let path = ws.join("file");
    fs::write(&path, "original").unwrap();
    let id = "session:evicted";
    let select = |generation, backup_id: &str| json!({"canonicalId":id, "generation":generation, "backupId":backup_id});
    let (first, second) = {
        let mut actor = StudioActor::new(profile.clone(), clock.clone()).unwrap();
        let journal = actor.workspace_mut().journal();
        let apply = |generation, contents| {
            clock.advance_ms(1);
            let backup = journal
                .create_streaming_backup(id, generation, &ws, &["file".into()], "patch")
                .unwrap();
            fs::write(&path, contents).unwrap();
            journal.record_applied_state(&backup.backup_id).unwrap()
        };
        let first = apply(1, "one");
        let second = apply(2, "two");
        // Fill the active map with newer, distinct sessions and a foreign record.
        let mut fixture = second.clone();
        for n in 0..=256 {
            fixture.backup_id = format!("bk-capacity-{n}");
            fixture.session_id = format!("session:new-{n}");
            fixture.created_at_ms += 1;
            if n == 256 {
                fixture.workspace_root = other.canonicalize().unwrap();
            }
            let dir = journal.backups_dir().join(&fixture.backup_id);
            fs::create_dir(&dir).unwrap();
            fs::write(
                dir.join("manifest.json"),
                serde_json::to_vec(&fixture).unwrap(),
            )
            .unwrap();
        }
        (select(1, &first.backup_id), select(2, &second.backup_id))
    };
    let mut restarted = StudioActor::new(profile, clock).unwrap();
    assert!(
        restarted
            .workspace_mut()
            .session_snapshot(&wingwalk_protocol::CanonicalProblemId::parse(id).unwrap())
            .is_none()
    );
    let handle = StudioActorHandle::spawn(restarted, &tokio::runtime::Handle::current());
    let service = handle.bridge_service();
    let ctx = RequestContext {
        capture_session: None,
        caller_origin: "http://localhost".into(),
        key_id: None,
        site: Some("demo".into()),
        mutations_enabled: true,
        page_origin: None,
    };
    let mut request = json!({});
    let mut ids = std::collections::BTreeSet::new();
    loop {
        let page = service.undo_history(ctx.clone(), request).await.unwrap();
        let records = page["backups"].as_array().unwrap();
        assert!(records.len() <= 25);
        for record in records {
            assert!(ids.insert(record["backupId"].as_str().unwrap().to_owned()));
        }
        if page["next"].is_null() {
            break;
        }
        request = json!({"after":page["next"]});
    }
    assert_eq!(ids.len(), 258);
    assert!(!ids.contains("bk-capacity-256"));
    assert!(ids.contains(first["backupId"].as_str().unwrap()));
    let binding = |body| service.undo_context(ctx.clone(), body);
    assert_ne!(
        binding(first.clone()).await.unwrap().binding_digest(),
        binding(second.clone()).await.unwrap().binding_digest()
    );
    let undo = |body| service.revert_repair(ctx.clone(), body, None);
    assert!(undo(first.clone()).await.is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "two");
    undo(second.clone()).await.unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "one");
    assert!(binding(second.clone()).await.is_err());
    assert!(
        service
            .undo_history(ctx.clone(), json!({"after":second["backupId"]}))
            .await
            .is_err()
    );
    undo(first).await.unwrap();
    assert_eq!(fs::read_to_string(path).unwrap(), "original");
}

#[tokio::test]
async fn studio_shell_host_enforces_strict_csp_loopback_and_blocks_traversal() {
    let tmp = TempDir::new("shell-host");
    let ui_dir = tmp.path().join("studio-ui");
    let auth_dir = tmp.path().join("auth-page");
    fs::create_dir_all(&ui_dir).unwrap();
    fs::create_dir_all(&auth_dir).unwrap();
    fs::write(ui_dir.join("index.html"), "<!doctype html><h1>Studio</h1>").unwrap();
    fs::write(auth_dir.join("index.html"), "<!doctype html><h1>Auth</h1>").unwrap();
    fs::write(tmp.path().join("secret.txt"), "TOP SECRET").unwrap();

    let slot = Arc::new(wingwalk_media::FrameSlot::new("shell-test"));

    // Non-loopback bind MUST fail closed!
    assert!(
        StudioShellHost::start(
            StudioShellConfig {
                bind_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                studio_ui_root: ui_dir.clone(),
                auth_page_root: Some(auth_dir.clone()),
                widget_root: None,
            },
            Arc::clone(&slot),
        )
        .await
        .is_err()
    );

    let host = StudioShellHost::start_with_runtime_config(
        StudioShellConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            studio_ui_root: ui_dir,
            auth_page_root: Some(auth_dir),
            widget_root: None,
        },
        Some(StudioRuntimeConfig {
            bridge_id: "test-bridge".into(),
            enrollment_required: false,
            enrollment_ready: true,
            enrollment_file: None,
            bridge_url: "http://127.0.0.1:49152".into(),
            auth_url: "http://localhost:49153/auth".into(),
            mode: "sim".into(),
            webauthn_mode: "strict".into(),
            dev_token: None,
            workspace: "/tmp/ws".into(),
            allow_mutations: false,
            protocol_version: 2,
        }),
        slot,
    )
    .await
    .unwrap();

    let expected_csp = studio_csp_for_bridge(Some("http://127.0.0.1:49152"));
    assert!(!STUDIO_STRICT_CSP.contains("127.0.0.1:*"));
    assert!(!expected_csp.contains('*'));

    // 0. /studio-config.json exposes runtime discovery payload with pinned strict CSP!
    let (st_cfg, hdr_cfg, body_cfg) =
        http_req(host.addr(), "GET", "/studio-config.json", &[], b"").await;
    assert_eq!(st_cfg, 200);
    assert!(hdr_cfg.contains(&format!("Content-Security-Policy: {expected_csp}")));
    assert!(hdr_cfg.contains("Cross-Origin-Resource-Policy: same-origin"));
    let cfg_json: Value = serde_json::from_str(&body_cfg).unwrap();
    assert_eq!(cfg_json["bridgeUrl"], "http://127.0.0.1:49152");
    assert_eq!(cfg_json["protocolVersion"], 2);
    assert!(cfg_json.get("devToken").is_none());

    // 1. Studio index serves with pinned strict CSP + nosniff + DENY!
    let (st_idx, hdr_idx, body_idx) = http_req(host.addr(), "GET", "/", &[], b"").await;
    assert_eq!(st_idx, 200);
    assert!(body_idx.contains("Studio"));
    assert!(hdr_idx.contains(&format!("Content-Security-Policy: {expected_csp}")));
    assert!(hdr_idx.contains("X-Frame-Options: DENY"));
    assert!(hdr_idx.contains("X-Content-Type-Options: nosniff"));

    // 2. /auth route serves auth-page bundle with connect-src 'self' strict CSP.
    let (st_auth, hdr_auth, body_auth) =
        http_req(host.addr(), "GET", "/auth?cid=abc", &[], b"").await;
    assert_eq!(st_auth, 200);
    assert!(body_auth.contains("Auth"));
    assert!(hdr_auth.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));

    // 2b. /widget-frame.html serves safe zero-inline fallback HTML.
    let (st_wf, hdr_wf, body_wf) =
        http_req(host.addr(), "GET", "/widget-frame.html", &[], b"").await;
    assert_eq!(st_wf, 200);
    assert!(hdr_wf.contains("Cross-Origin-Resource-Policy: cross-origin"));
    assert!(!body_wf.contains("<script"));
    assert!(!body_wf.contains("<style"));

    // 3. Path traversal (`/../secret.txt`) MUST be blocked 403!
    let (st_trav, _, _) = http_req(host.addr(), "GET", "/../secret.txt", &[], b"").await;
    assert_eq!(st_trav, 403);

    // 4. DNS-rebinding Host (`evil.com`, `[::1].evil.com`) MUST be blocked 403!
    let (st_host, _, _) = http_req(host.addr(), "GET", "/", &[("Host", "evil.com")], b"").await;
    assert_eq!(st_host, 403);
    let (st_v6_host, _, _) =
        http_req(host.addr(), "GET", "/", &[("Host", "[::1].evil.com")], b"").await;
    assert_eq!(st_v6_host, 403);

    // 5. Built-in /favicon.ico and /favicon.svg return 200 OK with strict CSP (0 console 404s!).
    let (st_ico, hdr_ico, body_ico) = http_req(host.addr(), "GET", "/favicon.ico", &[], b"").await;
    assert_eq!(st_ico, 200);
    assert!(hdr_ico.contains("Content-Type: image/x-icon"));
    assert!(hdr_ico.contains(&format!("Content-Security-Policy: {expected_csp}")));
    assert!(!body_ico.is_empty());

    let (st_svg, hdr_svg, body_svg) = http_req(host.addr(), "GET", "/favicon.svg", &[], b"").await;
    assert_eq!(st_svg, 200);
    assert!(hdr_svg.contains("Content-Type: image/svg+xml"));
    assert!(hdr_svg.contains(&format!("Content-Security-Policy: {expected_csp}")));
    assert!(body_svg.contains("<svg"));

    host.shutdown();
}

#[tokio::test]
async fn workspace_wingwalk_toml_allowed_extensions_are_honored_on_boot_and_profile_switch() {
    let tmp = TempDir::new("ws-toml-policy");
    let ws_a = tmp.path().join("ws-a");
    let ws_b = tmp.path().join("ws-b");
    fs::create_dir_all(ws_a.join("app")).unwrap();
    fs::create_dir_all(ws_b.join("app")).unwrap();
    fs::write(ws_a.join("app/main.py"), "print('v1')\n").unwrap();
    fs::write(ws_a.join("README.md"), "# docs\n").unwrap();
    // Legacy v1 wingwalk.toml without schema_version or auto_test_in_worktree.
    fs::write(
        ws_a.join("wingwalk.toml"),
        "[wingwalk]\nworkspace = \".\"\n\n[repair]\nallowed_extensions = [\"rs\", \"toml\", \"py\", \"html\", \"js\", \"css\"]\n",
    )
    .unwrap();
    fs::write(ws_b.join("app/script.py"), "x = 1\n").unwrap();
    fs::write(
        ws_b.join("wingwalk.toml"),
        "schema_version = 2\n\n[repair]\nallowed_extensions = [\"py\", \"html\"]\n",
    )
    .unwrap();

    // 1. Boot profile loads `<ws_a>/wingwalk.toml` and keeps fail-closed `auto_test_in_worktree = false`.
    let profile_a = ProjectProfile::local("ws-a", "Workspace A", &ws_a, tmp.path().join("j-a"));
    assert_eq!(profile_a.config_path, Some(ws_a.join("wingwalk.toml")));
    assert_eq!(
        profile_a.config.repair.allowed_extensions,
        vec!["rs", "toml", "py", "html", "js", "css"]
    );
    assert!(
        !profile_a.config.repair.auto_test_in_worktree,
        "auto_test_in_worktree must stay fail-closed false when omitted"
    );

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile_a, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock,
        )
        .unwrap(),
    );
    let tok = "ws-toml-policy-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 2. `/api/studio/state` reports the loaded `allowedExtensions`.
    let (st_state, _, body_state) = http_req(
        srv.addr(),
        "GET",
        "/api/studio/state",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_state, 200);
    let state_json: Value = serde_json::from_str(&body_state).unwrap();
    assert_eq!(
        state_json["guardrails"]["allowedExtensions"],
        serde_json::json!(["rs", "toml", "py", "html", "js", "css"])
    );
    assert_eq!(state_json["guardrails"]["autoTestInWorktree"], false);

    // 3. Staging a `.py` repair SUCCEEDS under ws-a's wingwalk.toml, while unlisted `.md` is BLOCKED!
    let (st_py, _, body_py) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:py-ok","edits":{"app/main.py":"print('v2')\n"}}"#,
    )
    .await;
    assert_eq!(st_py, 200, "py repair should succeed: {body_py}");

    let (st_md, _, body_md) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br##"{"canonicalId":"session:md-blocked","edits":{"README.md":"# blocked\n"}}"##,
    )
    .await;
    assert_eq!(st_md, 400, "unlisted .md must still be rejected: {body_md}");

    // 4. Un-allowlisted workspace switch MUST fail closed with 403 Forbidden!
    let switch_body = serde_json::json!({
        "workspace": ws_b.display().to_string(),
        "name": "Workspace B"
    })
    .to_string();
    let (st_sw_denied, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/studio/profile",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        switch_body.as_bytes(),
    )
    .await;
    assert_eq!(
        st_sw_denied, 403,
        "un-allowlisted workspace switch must be rejected with 403"
    );

    // Explicitly allow ws_b, verify traversal profile id is rejected with 400, then switch cleanly.
    handle.allow_workspace(&ws_b).await.unwrap();
    let bad_id_body = serde_json::json!({
        "id": "../evil",
        "workspace": ws_b.display().to_string(),
        "name": "Evil"
    })
    .to_string();
    let (st_bad_id, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/studio/profile",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        bad_id_body.as_bytes(),
    )
    .await;
    assert_eq!(
        st_bad_id, 400,
        "traversal profile id must be rejected with 400"
    );

    let (st_sw, _, body_sw) = http_req(
        srv.addr(),
        "POST",
        "/api/studio/profile",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        switch_body.as_bytes(),
    )
    .await;
    assert_eq!(st_sw, 200, "profile switch failed: {body_sw}");
    let sw_json: Value = serde_json::from_str(&body_sw).unwrap();
    assert_eq!(sw_json["activeProfileId"], ProjectProfile::LOCAL_SITE);
    assert_eq!(
        sw_json["guardrails"]["allowedExtensions"],
        serde_json::json!(["py", "html"])
    );

    srv.shutdown();
}

#[tokio::test]
async fn f013_rejected_repair_never_leaks_staging_worktrees() {
    let tmp = TempDir::new("f013-no-wt-leak");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();

    // Initialize a real git repo so `prepare_staging` allocates real git worktrees!
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&ws)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "commit.gpgsign", "false"]);
    git(&["add", "."]);
    git(&["commit", "-m", "initial"]);

    let count_worktrees = || -> usize {
        git(&["worktree", "list", "--porcelain"])
            .lines()
            .filter(|l| l.starts_with("worktree "))
            .count()
    };
    assert_eq!(count_worktrees(), 1);

    let profile = ProjectProfile::local("leak-check", "Leak Check", &ws, tmp.path().join("j"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock,
        )
        .unwrap(),
    );
    let tok = "f013-no-leak-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 1. Path traversal edit -> 400 BEFORE worktree alloc; 0 leaked worktrees.
    let (st_trav, _, body_trav) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:f013-trav","edits":{"../../etc/evil.rs":"fn bad() {}\n"}}"#,
    )
    .await;
    assert_eq!(st_trav, 400, "traversal must be 400: {body_trav}");
    assert_eq!(count_worktrees(), 1, "traversal must leak 0 worktrees");

    // 2. Absolute path edit -> 400 BEFORE worktree alloc; 0 leaked worktrees.
    let (st_abs, _, body_abs) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:f013-abs","edits":{"/tmp/evil.rs":"fn bad() {}\n"}}"#,
    )
    .await;
    assert_eq!(st_abs, 400, "absolute path must be 400: {body_abs}");
    assert_eq!(count_worktrees(), 1, "absolute path must leak 0 worktrees");

    // 3. Empty/missing edits -> 400 BEFORE worktree alloc; 0 leaked worktrees.
    let (st_empty, _, body_empty) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:f013-empty","edits":{}}"#,
    )
    .await;
    assert_eq!(st_empty, 400, "empty edits must be 400: {body_empty}");
    assert_eq!(count_worktrees(), 1, "empty edits must leak 0 worktrees");

    // 4. Disallowed extension (`probe.md`) -> fails during finalize_staging (400), MUST abort & clean up worktree!
    let (st_md, _, body_md) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br##"{"canonicalId":"session:f013-md","edits":{"probe.md":"# blocked\n"}}"##,
    )
    .await;
    assert_eq!(st_md, 400, "disallowed .md must be 400: {body_md}");
    assert_eq!(
        count_worktrees(),
        1,
        "disallowed extension failure in finalize_staging must abort & remove worktree"
    );

    srv.shutdown();
}

async fn http_req_bytes(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    let mut has_host = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{}\r\n", addr.port()));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let split_pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let hdr = String::from_utf8_lossy(&buf[..split_pos]).into_owned();
    let body_bytes = if split_pos + 4 <= buf.len() {
        buf[split_pos + 4..].to_vec()
    } else {
        Vec::new()
    };
    let code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, hdr, body_bytes)
}

#[tokio::test]
async fn step2_surface_viewport_capture_detected_clis_and_voice_fail_closed() {
    let tmp = TempDir::new("step2-surface");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let profile = ProjectProfile::local("step2", "Step2 Studio", &ws, tmp.path().join("j"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock,
        )
        .unwrap(),
    );
    let tok = "step2-surface-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 1. `GET /api/studio/state` includes `detectedClis` array and `activeSurface` object.
    let (st_state, _, body_state) = http_req(
        srv.addr(),
        "GET",
        "/api/studio/state",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_state, 200);
    let state_json: Value = serde_json::from_str(&body_state).unwrap();
    assert!(state_json["detectedClis"].is_array());
    assert_eq!(state_json["activeSurface"]["connected"], false);
    assert_eq!(state_json["activeSurface"]["kind"], "none");

    // 2. `GET /api/surface/frame` returns 204 No Content when FrameSlot is empty.
    let (st_idle, hdr_idle, bytes_idle) = http_req_bytes(
        srv.addr(),
        "GET",
        "/api/surface/frame",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_idle, 204, "idle frame must return 204: {hdr_idle}");
    assert!(bytes_idle.is_empty());

    // 3. Headless `POST /api/surface/capture-region` before any frame must fail without storing a placeholder.
    let (st_cap0, _, body_cap0) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/capture-region",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"x":10,"y":20,"w":100,"h":50}"#,
    )
    .await;
    assert_eq!(st_cap0, 503, "{body_cap0}");
    assert!(!body_cap0.contains("mediaId"));

    // 4. `POST /api/surface/connect`: truthful `slot_only` (`connected: false`) before live frames arrive!
    let (st_scr, _, body_scr) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"screen","label":"Main Display"}"#,
    )
    .await;
    assert_eq!(st_scr, 200, "screen connect failed: {body_scr}");
    let scr_json: Value = serde_json::from_str(&body_scr).unwrap();
    assert_eq!(scr_json["connected"], false);
    assert_eq!(scr_json["status"], "slot_only");
    assert_eq!(scr_json["kind"], "screen");
    assert_eq!(scr_json["label"], "Main Display");

    let (st_ssh, _, body_ssh) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"ssh_pty","host":"192.0.2.10","user":"dev","port":2222}"#,
    )
    .await;
    assert_eq!(st_ssh, 200, "ssh_pty connect failed: {body_ssh}");
    let ssh_json: Value = serde_json::from_str(&body_ssh).unwrap();
    assert_eq!(ssh_json["connected"], false);
    assert_eq!(ssh_json["status"], "slot_only");
    assert_eq!(ssh_json["kind"], "ssh_pty");
    assert_eq!(ssh_json["target"], "dev@192.0.2.10:2222");

    let (st_dev, _, body_dev) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"device","url":"http://127.0.0.1:18765/frame","label":"Test Device"}"#,
    )
    .await;
    assert_eq!(st_dev, 200, "device connect failed: {body_dev}");
    let dev_json: Value = serde_json::from_str(&body_dev).unwrap();
    assert_eq!(dev_json["connected"], false);
    assert_eq!(dev_json["status"], "slot_only");
    assert_eq!(dev_json["kind"], "device");

    // Native sources require the operator's exact configured target, even for local feeds.
    for target in [
        serde_json::json!({"kind":"ssh_pty","host":"example.invalid","nativeCapture":true}),
        serde_json::json!({"kind":"device","url":"http://127.0.0.1:18765/frame","nativeCapture":true}),
    ] {
        let (status, _, _) = http_req(
            srv.addr(),
            "POST",
            "/api/surface/connect",
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            target.to_string().as_bytes(),
        )
        .await;
        assert_eq!(status, 403);
    }
    let (st_bad_kind, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"telepathy"}"#,
    )
    .await;
    assert_eq!(st_bad_kind, 400);

    for ssrf_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://2852039166/latest/meta-data",
        "http://0xa9fea9fe/latest/meta-data",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
    ] {
        let body = serde_json::json!({ "kind": "device", "url": ssrf_url }).to_string();
        let (st_ssrf, _, _) = http_req(
            srv.addr(),
            "POST",
            "/api/surface/connect",
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            body.as_bytes(),
        )
        .await;
        assert_eq!(st_ssrf, 403, "SSRF guard must block `{ssrf_url}` with 403");
    }

    // 5. Push a real 16x12 RGBA frame into `FrameSlot` -> `GET /api/surface/frame` returns 200 image/png!
    let rgba = [56u8, 189, 248, 255].repeat(16 * 12);
    let frame = Arc::new(
        wingwalk_media::FrameHandle::new_rgba(
            9,
            120,
            16,
            12,
            wingwalk_media::AlphaMode::Opaque,
            rgba,
        )
        .unwrap(),
    );
    handle.frame_slot().push(frame);

    // Once a live frame arrives, activeSurface flips truthfully to connected=true, status="live".
    let (st_live, _, body_live) = http_req(
        srv.addr(),
        "GET",
        "/api/studio/state",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_live, 200);
    let live_json: Value = serde_json::from_str(&body_live).unwrap();
    assert_eq!(live_json["activeSurface"]["connected"], true);
    assert_eq!(live_json["activeSurface"]["status"], "live");

    let (st_frame, hdr_frame, png_bytes) = http_req_bytes(
        srv.addr(),
        "GET",
        "/api/surface/frame",
        &[
            ("Authorization", &auth),
            ("Origin", &format!("http://127.0.0.1:{}", srv.addr().port())),
        ],
        b"",
    )
    .await;
    assert_eq!(st_frame, 200, "expected 200 PNG frame: {hdr_frame}");
    assert!(hdr_frame.contains("Content-Type: image/png"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Seq: 9"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Width: 16"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Height: 12"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Seq, X-Wingwalk-Frame-Width"));
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(
        u32::from_be_bytes(png_bytes[16..20].try_into().unwrap()),
        16
    );
    assert_eq!(
        u32::from_be_bytes(png_bytes[20..24].try_into().unwrap()),
        12
    );

    // 6. `POST /api/surface/capture-region` crops the live 16x12 frame to exact 8x6 PNG!
    let (st_cap1, _, body_cap1) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/capture-region",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"x":2,"y":2,"w":8,"h":6,"canonicalId":"session:step2-crop"}"#,
    )
    .await;
    assert_eq!(st_cap1, 200, "live capture-region failed: {body_cap1}");
    let cap1_json: Value = serde_json::from_str(&body_cap1).unwrap();
    let captured_png_media_id = cap1_json["mediaId"].as_str().unwrap().to_owned();
    assert_eq!(cap1_json["hasLiveFrame"], true);
    assert_eq!(cap1_json["width"], 8);
    assert_eq!(cap1_json["height"], 6);
    assert_eq!(cap1_json["sha256"].as_str().unwrap().len(), 64);

    // Invalid region bounds -> 400.
    let (st_bad_reg, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/capture-region",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"x":0,"y":0,"w":0,"h":10}"#,
    )
    .await;
    assert_eq!(st_bad_reg, 400);

    let headers = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let mut incidents = Vec::new();
    for _ in 0..2 {
        let body = serde_json::json!({"mediaId":captured_png_media_id,"userPrompt":"explain this frame","deliberation":"parallel"});
        let (status, _, result) = http_req(
            srv.addr(),
            "POST",
            "/api/explain",
            &headers,
            body.to_string().as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "{result}");
        incidents.push(
            serde_json::from_str::<Value>(&result).unwrap()["canonicalId"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    assert_ne!(incidents[0], incidents[1]);
    // 7. `POST /api/surface/disconnect` tears down surface cleanly.
    let (st_disc, _, body_disc) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/disconnect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_disc, 200, "disconnect failed: {body_disc}");
    let disc_json: Value = serde_json::from_str(&body_disc).unwrap();
    assert_eq!(disc_json["connected"], false);
    assert_eq!(disc_json["kind"], "none");
    assert!(handle.frame_slot().latest_ref().is_none());

    // 8. `POST /api/voice/transcribe` fails closed on missing/unknown/non-WAV mediaId.
    let (st_v_missing, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_v_missing, 400);

    let (st_v_unknown, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"mediaId":"media-does-not-exist"}"#,
    )
    .await;
    assert_eq!(st_v_unknown, 400);

    let bad_mime_body = serde_json::json!({ "mediaId": captured_png_media_id }).to_string();
    let (st_v_png, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        bad_mime_body.as_bytes(),
    )
    .await;
    assert_eq!(st_v_png, 400);

    let (status, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/session/delete",
        &headers,
        serde_json::json!({"canonicalId":incidents[0]})
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(status, 200);
    let body = serde_json::json!({"mediaId":captured_png_media_id});
    let (status, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/explain",
        &headers,
        body.to_string().as_bytes(),
    )
    .await;
    assert_eq!(
        status, 400,
        "deleted evidence must no longer be retrievable"
    );

    // Raw filesystem path parameter MUST be rejected (removed in v0.2.1).
    let (st_v_path, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"wavPath":"/etc/passwd"}"#,
    )
    .await;
    assert_eq!(st_v_path, 400);

    // 9. `POST /api/deploy` without configured `repair.deploy_cmd` returns 501 Not Implemented.
    let (st_dep, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/deploy",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_dep, 501);

    // 10. `POST /api/watch/event` rejects inactive watch (400) and unknown event types (400).
    let (st_we_inactive, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/event",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"type":"scroll","dx":0,"dy":10}"#,
    )
    .await;
    assert_eq!(st_we_inactive, 400);

    let (st_wstart, _, start_json) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/start",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"enableMic":false}"#,
    )
    .await;
    assert_eq!(st_wstart, 200);

    let start = serde_json::from_str::<Value>(&start_json).unwrap();
    let (st_we_unknown, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/event",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        serde_json::json!({"watchId":start["watchId"],"clientSeq":1,"type":"totally_unknown_kind"})
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(st_we_unknown, 400);

    let (st_we_ts, _, body_we_ts) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/event",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        serde_json::json!({"watchId":start["watchId"],"clientSeq":1,"type":"frame_spike","dtMs":48.5,"fps":20.6,"severity":"jank"}).to_string().as_bytes(),
    )
    .await;
    assert_eq!(
        st_we_ts, 200,
        "canonical TS frame_spike failed: {body_we_ts}"
    );
    let we_json: Value = serde_json::from_str(&body_we_ts).unwrap();
    assert!(we_json.get("elapsedSecs").is_some());

    srv.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_config_and_symlink_staged_repair_fail_closed() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlink-fail-closed");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let outside_toml = tmp.path().join("outside.toml");
    fs::write(&outside_toml, "schema_version = 2\n").unwrap();
    symlink(&outside_toml, ws.join("wingwalk.toml")).unwrap();

    // Symlinked wingwalk.toml must fail closed in try_local AND StudioActor::new.
    assert!(ProjectProfile::try_local("sym", "Sym", &ws, tmp.path().join("j-sym")).is_err());
    let profile_err = ProjectProfile::local("sym", "Sym", &ws, tmp.path().join("j-sym"));
    assert!(profile_err.config_error.is_some());
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    assert!(StudioActor::new(profile_err, clock.clone()).is_err());

    // Symlink target inside workspace must be rejected when staging an edit.
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(ws2.join("src")).unwrap();
    let outside_secret = tmp.path().join("outside.rs");
    fs::write(&outside_secret, "// untouched\n").unwrap();
    symlink(&outside_secret, ws2.join("src/link.rs")).unwrap();

    let p2 = ProjectProfile::try_local("sym2", "Sym2", &ws2, tmp.path().join("j2")).unwrap();
    let actor = StudioActor::new(p2, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock,
        )
        .unwrap(),
    );
    let tok = "symlink-stage-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");
    let (st_link, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:sym-escape","edits":{"src/link.rs":"// pwned\n"}}"#,
    )
    .await;
    assert_eq!(st_link, 403);
    assert_eq!(
        fs::read_to_string(&outside_secret).unwrap(),
        "// untouched\n"
    );
    srv.shutdown();
}

#[tokio::test]
async fn dirty_workspace_prepare_staging_returns_400_not_500() {
    let tmp = TempDir::new("dirty-stage-400");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    fs::write(ws.join("src/untouched.txt"), "clean\n").unwrap();

    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&ws)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "commit.gpgsign", "false"]);
    git(&["add", "."]);
    git(&["commit", "-m", "initial"]);

    // Dirty a tracked file so isolated worktree staging fails closed with PolicyViolation.
    fs::write(ws.join("src/untouched.txt"), "dirty\n").unwrap();

    let profile = ProjectProfile::local("dirty-check", "Dirty Check", &ws, tmp.path().join("j"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock,
        )
        .unwrap(),
    );
    let tok = "dirty-stage-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");
    let (st, _, body) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:dirty-ws","edits":{"src/lib.rs":"pub fn ok() -> u32 { 2 }\n"}}"#,
    )
    .await;
    assert_eq!(
        st, 400,
        "expected HTTP 400 on dirty workspace, got {st}: {body}"
    );
    assert!(
        body.contains("dirty tracked files"),
        "expected dirty tracked files error, got: {body}"
    );
    assert_eq!(
        fs::read_to_string(ws.join("src/untouched.txt")).unwrap(),
        "dirty\n"
    );
    srv.shutdown();
}

#[test]
fn startup_and_profile_switch_reject_unsafe_policy_and_unknown_schema() {
    let temp = TempDir::new("policy");
    let p = ProjectProfile::local("safe", "Safe", temp.path(), temp.path().join("journal"));
    let clock = Arc::new(MockClock::new(42));
    let mut actor = StudioActor::new(p.clone(), clock.clone()).unwrap();
    let mut bad = p.clone();
    bad.config.repair.isolated_worktree = false;
    assert!(StudioActor::new(bad.clone(), clock).is_err());
    assert!(actor.switch_profile(bad).is_err());
    let mut auth_change = p;
    auth_change.config.webauthn.mode = WebAuthnMode::Off;
    assert!(actor.switch_profile(auth_change).is_err());
    fs::write(temp.path().join("wingwalk.toml"), "schema_version=99").unwrap();
    assert!(
        ProjectProfile::try_local("unknown", "Future", temp.path(), temp.path().join("j")).is_err()
    );
    assert_eq!(actor.snapshot().profile_switch_count, 0);
}

#[tokio::test]
async fn watch_handles_are_private_and_delivery_survives_lost_replies() {
    use serde_json::json;
    let tmp = TempDir::new("watch-acks");
    let profile = ProjectProfile::local("watch", "Watch", tmp.path(), tmp.path().join("j"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let auth = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock.clone(),
        )
        .unwrap(),
    );
    let other = "http://localhost:4457";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            allow_origins: vec![other.to_owned()],
            bridge_token: SecretBytes::new(b"watch-session-token".to_vec()),
            ..Default::default()
        },
        handle.bridge_service(),
        auth,
    )
    .await
    .unwrap();
    let addr = srv.addr();
    let call = |path: &'static str, body: Value, other_session: bool, expected: u16| async move {
        let mut h = vec![
            ("Authorization", "Bearer watch-session-token"),
            ("Content-Type", "application/json"),
        ];
        if other_session {
            h.push(("Origin", other));
        }
        let (status, _, resp) = http_req(
            addr,
            if body.is_null() { "GET" } else { "POST" },
            path,
            &h,
            body.to_string().as_bytes(),
        )
        .await;
        assert_eq!(status, expected, "{path}: {resp}");
        serde_json::from_str::<Value>(&resp).unwrap()
    };
    let start = call("/api/watch/start", json!({}), false, 200).await;
    let id = &start["watchId"];
    let command = json!({"watchId":id});
    let other_state = call("/api/studio/state", Value::Null, true, 200).await;
    assert!(other_state["watchSensors"]["watchId"].is_null());
    call("/api/watch/heartbeat", command.clone(), true, 403).await;
    call("/api/watch/panic-discard", command.clone(), true, 403).await;
    call("/api/watch/start", json!({}), false, 400).await;
    let click = |n| json!({"watchId":id,"clientSeq":n,"kind":"click","x":2,"y":3,"tMs":0});
    call(
        "/api/watch/event",
        json!({"watchId":id,"kind":"click","x":2,"y":3}),
        false,
        400,
    )
    .await;
    let sent = call("/api/watch/event", click(1), false, 200).await;
    let replay = call("/api/watch/event", click(1), false, 200).await;
    assert_eq!(sent["seq"], replay["seq"]);
    assert_eq!(replay["ackThrough"], 1);
    let mut bad = click(1);
    bad["x"] = json!(22);
    call("/api/watch/event", bad, false, 400).await;
    call("/api/watch/event", click(3), false, 400).await;
    let restored = call("/api/studio/state", Value::Null, false, 200).await;
    assert_eq!(&restored["watchSensors"]["watchId"], id);
    assert_eq!(restored["watchSensors"]["ackThrough"], 1);
    let next = call("/api/watch/event", click(2), false, 200).await;
    assert_eq!(next["ackThrough"], 2);
    clock.advance_ms(12_000);
    call("/api/watch/heartbeat", command.clone(), false, 200).await;
    clock.advance_ms(12_000);
    let stop = call("/api/watch/stop", command.clone(), false, 200).await;
    assert_eq!(stop["eventsCount"], 2);
    assert_eq!(
        call("/api/watch/stop", command.clone(), false, 200).await,
        stop
    );
    call("/api/watch/panic-discard", command.clone(), false, 200).await;
    call("/api/watch/start", json!({}), false, 200).await;
    call("/api/watch/panic-discard", command, false, 200).await;
    assert!(handle.snapshot_latest().watch_sensors.watch_live);
    clock.advance_ms(15_001);
    // State queries do not renew the controller's lease.
    let expired = call("/api/studio/state", Value::Null, false, 200).await;
    assert_eq!(expired["watchSensors"]["watchLive"], false);
    call("/api/watch/start", json!({}), true, 200).await;
    call("/api/auth/logout", json!({}), true, 200).await;
    assert!(!handle.snapshot_latest().watch_sensors.watch_live);
    srv.shutdown();
}

/// Sign an assertion with the disposable software key for each test unlock.
/// The actual strict manager validates the counter, origin and session limits.
#[cfg(unix)]
fn capture_unlock(manager: &WebAuthnManager, key: &p256::ecdsa::SigningKey, count: u32) -> String {
    use p256::ecdsa::{DerSignature, signature::Signer};
    use wingwalk_auth::{ActionIntent, ChallengeIssueRequest, encode_b64url};
    use wingwalk_core::crypto::{sha256, sha256_hex};
    let origin = "http://localhost:4481";
    let ch = manager
        .issue_challenge(ChallengeIssueRequest {
            intent: ActionIntent::SessionUnlock,
            site: None,
            canonical_id: None,
            artifact_digest: None,
            risk_tier: wingwalk_protocol::RiskTier::T1LocalSource,
            summary: "Capture test".into(),
            rp_id: "localhost".into(),
            ceremony_origin: origin.into(),
            caller_origin: origin.into(),
            result_challenge_sha256_hex: Some(sha256_hex(b"disposable capture fixture")),
        })
        .unwrap();
    let client=serde_json::json!({"type":"webauthn.get","challenge":ch.challenge_b64url,"origin":origin,"crossOrigin":false}).to_string();
    let mut ad = sha256(b"localhost").to_vec();
    ad.push(0x05);
    ad.extend_from_slice(&count.to_be_bytes());
    let sig: DerSignature = key.sign(&[ad.as_slice(), &sha256(client.as_bytes())].concat());
    let done = manager
        .complete_assertion(
            &ch.request_id,
            &encode_b64url(b"capture-test"),
            &encode_b64url(&ad),
            &encode_b64url(client.as_bytes()),
            &encode_b64url(sig.as_bytes()),
        )
        .unwrap();
    format!("Bearer {}", done.session_token.unwrap())
}

/// Isolate helper discovery in a child test process so this never mutates the
/// test runner's environment or asks the OS for a real screen capture.
#[cfg(unix)]
#[tokio::test]
async fn synthetic_helper_exits_on_owner_loss() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use wingwalk_auth::{EnrolledKey, encode_b64url, save_keys};
    let tmp = TempDir::new("capture-lease");
    let Ok(dir) = std::env::var("WW_SYNTHETIC_CAPTURE_DIR") else {
        let png = tmp.path().join("test.png");
        image::RgbaImage::new(2, 2).save(&png).unwrap();
        let helper = tmp.path().join("synthetic-helper");
        fs::write(
            &helper,
            r#"#!/bin/sh
set -eu
cd "$WW_SYNTHETIC_CAPTURE_DIR"
echo $$ > pid
echo "WWFRAME $(wc -c < test.png)"
cat test.png
exec /bin/sleep 30
"#,
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "synthetic_helper_exits_on_owner_loss",
                "--nocapture",
            ])
            .env("WW_SYNTHETIC_CAPTURE_DIR", tmp.path())
            .env("WINGWALK_HELPER_BIN", &helper)
            .status()
            .unwrap();
        assert!(status.success());
        return;
    };
    let dir = PathBuf::from(dir);
    assert_eq!(
        wingwalk_platform::locate_wingwalk_helper().unwrap(),
        dir.join("synthetic-helper")
    );
    let keys = tmp.path().join("keys.toml");
    let key = p256::ecdsa::SigningKey::from_slice(&[11; 32]).unwrap();
    save_keys(
        &keys,
        &[EnrolledKey {
            id: "capture".into(),
            label: "Software fixture".into(),
            credential_id_b64url: encode_b64url(b"capture-test"),
            pubkey_sec1_hex: wingwalk_core::crypto::to_hex(
                key.verifying_key().to_encoded_point(false).as_bytes(),
            ),
            aaguid_hex: "2fc0579f811347eab116bb5a8db9202a".into(),
            sign_count: 0,
            transports: vec!["usb".into()],
            enrolled_at_utc: "2026-01-01T00:00:00Z".into(),
            auth_tier: wingwalk_protocol::AuthTier::HardwareKeyStrict,
            attestation_verified: true,
            legacy_unattested: false,
            attestation_cert_sha256: None,
        }],
    )
    .unwrap();
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let profile = ProjectProfile::local("capture", "Capture", tmp.path(), tmp.path().join("j"));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let manager = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Strict,
                keys_path: keys,
                session_ttl_secs: 60,
                ..Default::default()
            },
            clock.clone(),
        )
        .unwrap(),
    );
    let origin = "http://localhost:4481";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            allow_origins: vec![origin.into()],
            ..Default::default()
        },
        handle.bridge_service(),
        manager.clone(),
    )
    .await
    .unwrap();
    let addr = srv.addr();
    let mut count = 0;
    for stop in ["disconnect", "logout", "abandon", "expiry", "profile"] {
        count += 1;
        let token = capture_unlock(&manager, &key, count);
        let headers = [
            ("Origin", origin),
            ("Authorization", &token),
            ("Content-Type", "application/json"),
        ];
        if stop == "expiry" {
            clock.advance_ms(55_000);
        }
        let (code, _, response) = http_req(
            addr,
            "POST",
            "/api/surface/connect",
            &headers,
            br#"{"kind":"screen","nativeCapture":true}"#,
        )
        .await;
        assert_eq!(code, 200, "{response}");
        let frame = || http_req_bytes(addr, "GET", "/api/surface/frame", &headers, b"");
        for _ in 0..100 {
            if frame().await.0 == 200 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(frame().await.0, 200, "{stop}");
        let pid = fs::read_to_string(dir.join("pid"))
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap();
        count += 1;
        let second = capture_unlock(&manager, &key, count);
        let outsider = [("Origin", origin), ("Authorization", second.as_str())];
        assert_eq!(
            http_req_bytes(addr, "GET", "/api/surface/frame", &outsider, b"")
                .await
                .0,
            403
        );
        assert_eq!(
            http_req(addr, "POST", "/api/surface/disconnect", &outsider, b"{}")
                .await
                .0,
            403
        );
        assert!(handle.snapshot_latest().helper_browser_running);
        match stop {
            "disconnect" => assert_eq!(
                http_req(addr, "POST", "/api/surface/disconnect", &headers, b"{}")
                    .await
                    .0,
                200
            ),
            "logout" => assert_eq!(
                http_req(addr, "POST", "/api/auth/logout", &headers, b"{}")
                    .await
                    .0,
                200
            ),
            "profile" => {
                handle
                    .switch_profile(ProjectProfile::local(
                        "next",
                        "Next",
                        tmp.path(),
                        tmp.path().join("j2"),
                    ))
                    .await
                    .unwrap();
            }
            _ => {
                // A missing disconnect and an expired credential are both reaped
                // on a quiet actor, without needing another client request.
                clock.advance_ms(if stop == "expiry" { 5_001 } else { 15_001 });
                for _ in 0..50 {
                    if !handle.snapshot_latest().helper_browser_running {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
        assert!(!handle.snapshot_latest().helper_browser_running, "{stop}");
        assert!(
            !Command::new("/bin/kill")
                .args(["-0", &pid.to_string()])
                .output()
                .unwrap()
                .status
                .success(),
            "{stop}"
        );
        assert_eq!(
            http_req_bytes(addr, "GET", "/api/surface/frame", &outsider, b"")
                .await
                .0,
            204
        );
        assert!(handle.frame_slot().latest_ref().is_none());
    }
    srv.shutdown();
}
