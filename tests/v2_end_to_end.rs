#![forbid(unsafe_code)]

//! Wingwalk v2 end-to-end integration tests exercising the lean `wingwalk::*` public facade.

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use wingwalk::core::SessionClock;
use wingwalk::core::clock::MockClock;
use wingwalk::core::crypto::random_hex;
use wingwalk::core::migrate::migrate_v1_config_dir;
use wingwalk::council::{
    CalloutSubjectInput, DeliberationControl, DeliberationEngine, ExplainRequest, MockBehavior,
    MockModelBackend, WatchContextInput,
};
use wingwalk::protocol::{
    CanonicalProblemId, DeliberationMode, RoutingMode, SurfaceKind, WatchEventKind,
};
use wingwalk::repair::{
    FinalizeStagingInput, JournalStore, ProcessLiveness, RepairPolicy, UndoOutcome,
    WORKTREE_OWNER_FILE, WorkspaceActor, WorkspaceActorHandle, WorktreeOwnerMarker,
    compute_unified_diff, gc_orphaned_worktrees_and_backups,
};
use wingwalk::watch::{
    CausalAnomalyKind, HybridProblemCanonicalizer, ProblemInput, WatchCausalGraph,
    detect_causal_anomalies,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("ww-v2-e2e-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&p).expect("create temp dir");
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

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Wingwalk E2E")
        .env("GIT_AUTHOR_EMAIL", "e2e@example.com")
        .env("GIT_COMMITTER_NAME", "Wingwalk E2E")
        .env("GIT_COMMITTER_EMAIL", "e2e@example.com")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_apply_check(dir: &Path, diff: &str) -> bool {
    let mut child = Command::new("git")
        .current_dir(dir)
        .args(["apply", "--check", "-"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git apply --check");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(diff.as_bytes())
        .expect("write diff");
    child
        .wait_with_output()
        .expect("wait git apply")
        .status
        .success()
}

struct MockLiveness {
    alive: BTreeSet<u32>,
}

impl ProcessLiveness for MockLiveness {
    fn is_pid_alive(&self, pid: u32) -> bool {
        self.alive.contains(&pid)
    }
}

#[test]
fn e2e_v1_to_v2_config_migration_is_lossless_and_idempotent() {
    let tmp = TempDir::new("migrate");
    let cfg_dir = tmp.path().join("config");
    let projects_dir = cfg_dir.join("projects");
    fs::create_dir_all(&projects_dir).unwrap();

    fs::write(
        cfg_dir.join("wingwalk.toml"),
        "[wingwalk]\nworkspace = \".\"\nmode = \"auto\"\n",
    )
    .unwrap();
    fs::write(
        projects_dir.join("demo.toml"),
        "[wingwalk]\nproject_name = \"Demo\"\nworkspace = \".\"\n",
    )
    .unwrap();
    fs::write(
        cfg_dir.join("keys.toml"),
        "[[credentials]]\nid = \"cred1\"\nlabel = \"YubiKey\"\n",
    )
    .unwrap();
    fs::write(
        cfg_dir.join("allowed_signers"),
        "dev@example.com ssh-ed25519 AAAA\n",
    )
    .unwrap();

    let first = migrate_v1_config_dir(&cfg_dir).expect("first migration");
    assert!(!first.migrated_files.is_empty());
    assert!(cfg_dir.join("allowed_signers").is_file());

    // Running migration a second time must be lossless and idempotent.
    let second = migrate_v1_config_dir(&cfg_dir).expect("second migration");
    assert!(
        second.migrated_files.is_empty(),
        "second migration should be a no-op: {:?}",
        second.migrated_files
    );
}

#[test]
fn e2e_watch_causal_graph_anomalies_and_hybrid_canonicalizer() {
    let mock = Arc::new(MockClock::new(1_700_000_000_000));
    let clock = SessionClock::start(mock.clone());
    let mut graph = WatchCausalGraph::new("e2e-watch-1", SurfaceKind::Browser, "FlightDeck", clock)
        .expect("graph")
        .with_viewport(1280.0, 800.0, 2.0)
        .with_refresh_hz(60.0);

    // 1. Click -> slow network request initiated 150ms later, taking 2,000ms -> SlowResponseJank!
    mock.advance_ms(100);
    let _click_seq = graph.record_now(WatchEventKind::PointerClick {
        x: 320.0,
        y: 220.0,
        button: "left".into(),
        target: Some("#save-btn".into()),
    });
    mock.advance_ms(2_150);
    let _net_seq = graph.record_now(WatchEventKind::NetworkRequest {
        method: "POST".into(),
        url: "/api/telemetry/save".into(),
        status: Some(504),
        duration_ms: Some(2_000),
    });

    // 2. Continuous dwell >= 800ms at same pointer location -> HesitationHotspot!
    mock.advance_ms(1_000);
    let _m1 = graph.record_pointer_move(3_250, 640.0, 400.0, Some("Altitude Unit".into()));
    let _m2 = graph.record_pointer_move(4_300, 642.0, 401.0, Some("Altitude Unit".into()));

    // 3. Layout shift well after recent input (> 500ms) -> LayoutInstability!
    mock.advance_ms(2_100);
    let _cls_seq = graph.record_now(WatchEventKind::LayoutShift {
        score: 0.24,
        selector: Some("#alt-banner".into()),
    });
    graph.finalize_at(5_500);

    let anomalies = detect_causal_anomalies(&graph);
    let kinds: Vec<CausalAnomalyKind> = anomalies.iter().map(|a| a.kind).collect();
    assert!(
        kinds.contains(&CausalAnomalyKind::SlowResponseJank),
        "expected SlowResponseJank, got {kinds:?}"
    );
    assert!(
        kinds.contains(&CausalAnomalyKind::ActionTriggeredError),
        "expected ActionTriggeredError, got {kinds:?}"
    );
    assert!(
        kinds.contains(&CausalAnomalyKind::HesitationHotspot),
        "expected HesitationHotspot, got {kinds:?}"
    );
    assert!(
        kinds.contains(&CausalAnomalyKind::LayoutInstability),
        "expected LayoutInstability, got {kinds:?}"
    );

    let digest = graph.render_salient_digest(&anomalies, 1_200);
    assert!(digest.chars().count() <= 1_200);

    // HybridProblemCanonicalizer preserves provenance and normalizes dynamic route IDs.
    let canon = HybridProblemCanonicalizer::new();
    let p1 = canon.canonicalize(
        &ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "watch:click-1".into(),
            title: "Timeout saving telemetry".into(),
            category: "Network".into(),
            current_value: "504".into(),
            ui_hint: "POST /api/telemetry/42".into(),
            route_or_url: Some("/telemetry/42".into()),
            target_selector: Some("#save-btn".into()),
            error_signature: Some("HTTP 504 Gateway Timeout".into()),
            stack_top_frame: None,
            anomaly_kinds: vec![CausalAnomalyKind::SlowResponseJank],
            region: None,
            is_warning_or_error: true,
        },
        &[],
    );
    assert_eq!(p1.preserved_origin_id, "watch:click-1");
    let p2 = canon.canonicalize(
        &ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "watch:click-2".into(),
            title: "Timeout saving telemetry".into(),
            category: "Network".into(),
            current_value: "504".into(),
            ui_hint: "POST /api/telemetry/99".into(),
            route_or_url: Some("/telemetry/99".into()),
            target_selector: Some("#save-btn".into()),
            error_signature: Some("HTTP 504 Gateway Timeout".into()),
            stack_top_frame: None,
            anomaly_kinds: vec![CausalAnomalyKind::SlowResponseJank],
            region: None,
            is_warning_or_error: true,
        },
        &[],
    );
    assert_eq!(
        p1.canonical_id, p2.canonical_id,
        "structurally equivalent route IDs must canonicalize to the same problem ID"
    );
}

#[tokio::test]
async fn e2e_deliberation_engine_strict_majority_murderboard_and_sandbox_watch_staging() {
    let tmp = TempDir::new("council");
    let kf_path = tmp.path().join("frame1.png");
    fs::write(&kf_path, b"\x89PNG\r\n\x1a\nFAKEPNG").unwrap();

    // 1. Strict majority: 1:1 split MUST NOT pass can_fix.
    let two_seats = MockModelBackend::default_seats()
        .into_iter()
        .take(2)
        .collect();
    let mock_tie = Arc::new(MockModelBackend::new(two_seats));
    mock_tie.push_script(
        "sim-claude",
        1,
        MockBehavior::ReturnRaw(
            json!({
                "headline": "Fix conversion",
                "whatHappened": "Double 3.28x",
                "severity": "warn",
                "canFix": true,
                "fixTitle": "Remove extra 3.28",
                "fixPlan": "Return raw feet",
                "requiresRelaunch": false,
                "questionForUser": ""
            })
            .to_string(),
        ),
    );
    mock_tie.push_script(
        "sim-codex",
        1,
        MockBehavior::ReturnRaw(
            json!({
                "headline": "Verify sensor spec",
                "whatHappened": "Maybe meters",
                "severity": "info",
                "canFix": false,
                "fixTitle": "",
                "fixPlan": "",
                "requiresRelaunch": false,
                "questionForUser": "Are inputs feet or meters?"
            })
            .to_string(),
        ),
    );

    let engine_tie = DeliberationEngine::new(Arc::clone(&mock_tie));
    let tie_out = engine_tie
        .explain(
            ExplainRequest {
                subject: CalloutSubjectInput {
                    element_id: "banner:alt".into(),
                    title: "Altitude Mismatch".into(),
                    category: "Telemetry".into(),
                    current_value: "108,240 ft".into(),
                    ui_hint: "Check conversion".into(),
                    is_warning_or_error: true,
                    visual: None,
                    watch: Some(WatchContextInput {
                        session_id: "watch-e2e".into(),
                        bundle_json_path: None,
                        audio_wav_path: None,
                        selected_keyframes: Vec::new(),
                        fallback_keyframe_paths: vec![kf_path.clone()],
                        transcript: "Altitude is inflated".into(),
                        timeline_digest: "click #save -> 504".into(),
                        duration_ms: 2_200,
                        event_count: 4,
                        anomaly_summary: vec!["SlowResponseJank".into()],
                    }),
                },
                routing: RoutingMode::CouncilAll,
                deliberation: DeliberationMode::Parallel,
                user_prompt: Some("Diagnose altitude".into()),
                prior_turns: Vec::new(),
                app_context: json!({ "rawFt": 33000 }),
                exclude_seat_id: None,
                selected_seats: Vec::new(),
                seat_count: None,
                seat_models: BTreeMap::new(),
                seat_efforts: BTreeMap::new(),
                recent_events: Vec::new(),
            },
            DeliberationControl::default(),
        )
        .await
        .expect("tie deliberation");
    assert!(
        !tie_out.diagnosis.can_fix,
        "1:1 split must fail strict majority"
    );
    assert!(tie_out.diagnosis.question_for_user.contains("1/2"));

    // Verify Watch artifacts were staged inside the ephemeral sandbox (not raw external path).
    let calls = mock_tie.recorded_invocations();
    assert_eq!(calls.len(), 2);
    for c in &calls {
        assert!(!c.staged_images.is_empty());
        assert!(
            c.staged_images
                .iter()
                .all(|p| p != &kf_path && p.starts_with(&c.sandbox_root)),
            "Watch keyframes must be copied into sandbox, never referenced at original external path"
        );
        assert!(c.prompt.contains("nonce=\""));
    }

    // 2. Murderboard R2 fails closed on missing `verdict`.
    let mock_mb = Arc::new(MockModelBackend::default());
    for id in ["sim-claude", "sim-codex", "sim-gemini"] {
        mock_mb.push_script(
            id,
            2,
            MockBehavior::ReturnRaw(json!({ "headline": "Missing verdict" }).to_string()),
        );
    }
    let engine_mb = DeliberationEngine::new(mock_mb);
    let mb_out = engine_mb
        .explain(
            ExplainRequest {
                subject: CalloutSubjectInput {
                    element_id: "banner:alt".into(),
                    title: "Altitude Mismatch".into(),
                    category: "Telemetry".into(),
                    current_value: "108,240 ft".into(),
                    ui_hint: "Check conversion".into(),
                    is_warning_or_error: true,
                    visual: None,
                    watch: None,
                },
                routing: RoutingMode::AutoTiered,
                deliberation: DeliberationMode::Murderboard,
                user_prompt: Some("Audit patch".into()),
                prior_turns: Vec::new(),
                app_context: json!({ "rawFt": 33000 }),
                exclude_seat_id: None,
                selected_seats: Vec::new(),
                seat_count: None,
                seat_models: BTreeMap::new(),
                seat_efforts: BTreeMap::new(),
                recent_events: Vec::new(),
            },
            DeliberationControl::default(),
        )
        .await
        .expect("murderboard deliberation");
    assert!(mb_out.diagnosis.murderboard_blocked);
    assert!(!mb_out.diagnosis.can_fix);
}

#[tokio::test]
async fn e2e_workspace_actor_myers_diff_git_apply_backup_undo_and_orphan_gc() {
    let tmp = TempDir::new("repair-actor");
    let ws = tmp.path().join("repo");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(ws.join("src")).unwrap();
    git_in(&ws, &["init", "-b", "main"]);
    git_in(&ws, &["config", "commit.gpgsign", "false"]);

    let old_src = "pub fn convert_baro_altitude_ft(raw_ft: f64) -> f64 {\n    raw_ft * 3.28\n}\n";
    let new_src = "pub fn convert_baro_altitude_ft(raw_ft: f64) -> f64 {\n    raw_ft\n}\n";
    fs::write(ws.join("src/telemetry.rs"), old_src).unwrap();
    git_in(&ws, &["add", "."]);
    git_in(&ws, &["commit", "-m", "initial"]);

    // 1. Myers unified diff MUST be accepted by real `git apply --check -`!
    let unified = compute_unified_diff("src/telemetry.rs", Some(old_src), Some(new_src), 3)
        .expect("non-empty diff");
    assert!(unified.contains("@@ -"));
    assert!(
        git_apply_check(&ws, &unified),
        "generated Myers diff must pass real `git apply --check -`:\n{unified}"
    );

    // 2. WorkspaceActor stage -> TOCTOU promote -> durable disk backup -> reload & 3-way undo.
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let policy = RepairPolicy::new(&ws);
    let actor = WorkspaceActor::new(policy, &journal_dir, clock.clone()).unwrap();
    let handle = WorkspaceActorHandle::spawn(actor, &tokio::runtime::Handle::current());

    let cid = CanonicalProblemId::parse("prob:alt-mismatch").unwrap();
    let (lease, _cancel_rx) = handle.prepare_staging(cid.clone()).await.unwrap();
    fs::create_dir_all(lease.patch_root.join("src")).unwrap();
    fs::write(lease.patch_root.join("src/telemetry.rs"), new_src).unwrap();

    let (approval_vm, _bundle) = handle
        .finalize_staging(
            cid.clone(),
            lease.generation,
            FinalizeStagingInput {
                headline: "Remove duplicate 3.28x altitude scaling".into(),
                summary: "Pass calibrated feet through unchanged".into(),
                worktree_verify_passed: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Live file stays untouched until TOCTOU-verified approve_and_promote!
    assert_eq!(
        fs::read_to_string(ws.join("src/telemetry.rs")).unwrap(),
        old_src
    );

    let backup = handle
        .approve_and_promote(cid.clone(), lease.generation, approval_vm.patch_sha256)
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(ws.join("src/telemetry.rs")).unwrap(),
        new_src
    );

    // Simulate app relaunch: drop actor, reload JournalStore from disk, and verify 3-way undo!
    drop(handle);
    let reloaded = JournalStore::open(&journal_dir, clock.clone()).unwrap();
    let undo = reloaded.undo_backup(&backup.backup_id, false).unwrap();
    assert!(matches!(undo, UndoOutcome::Restored { .. }));
    assert_eq!(
        fs::read_to_string(ws.join("src/telemetry.rs")).unwrap(),
        old_src
    );

    // 3. Startup orphan GC cleans dead-PID worktree dir without touching live ones.
    let dead_wt = tmp.path().join("wingwalk-wt-dead-1");
    let live_wt = tmp.path().join("wingwalk-wt-live-2");
    git_in(
        &ws,
        &[
            "worktree",
            "add",
            "--detach",
            dead_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    git_in(
        &ws,
        &[
            "worktree",
            "add",
            "--detach",
            live_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    let dead_admin = ws.join(".git/worktrees").join(dead_wt.file_name().unwrap());
    let live_admin = ws.join(".git/worktrees").join(live_wt.file_name().unwrap());
    fs::write(
        dead_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: 99_999,
            created_at_ms: 1_767_225_000_000,
            workspace_root: ws.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        live_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: 42_424,
            created_at_ms: 1_767_225_000_000,
            workspace_root: ws.clone(),
        })
        .unwrap(),
    )
    .unwrap();

    let liveness = MockLiveness {
        alive: BTreeSet::from([42_424]),
    };
    let gc =
        gc_orphaned_worktrees_and_backups(&ws, &journal_dir, 86_400_000, clock.as_ref(), &liveness)
            .unwrap();
    assert_eq!(gc.pruned_worktrees.len(), 1);
    assert!(!dead_wt.exists());
    assert!(live_wt.exists());
}

#[cfg(feature = "studio")]
#[tokio::test]
async fn e2e_studio_actor_bridge_service_shell_host_csp_and_profile_switch() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use wingwalk::auth::{WebAuthnManager, WebAuthnPolicy};
    use wingwalk::bridge::{BridgeServer, BridgeServerConfig};
    use wingwalk::core::config::WebAuthnMode;
    use wingwalk::core::crypto::SecretBytes;
    use wingwalk::media::FrameSlot;
    use wingwalk::studio::{
        ProjectProfile, STUDIO_STRICT_CSP, StudioActor, StudioActorHandle, StudioShellConfig,
        StudioShellHost,
    };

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

    let tmp = TempDir::new("studio-full");
    let ws1 = tmp.path().join("ws1");
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(ws1.join("src")).unwrap();
    fs::create_dir_all(&ws2).unwrap();
    fs::write(ws1.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

    let p1 = ProjectProfile::local("p1", "Alpha", &ws1, tmp.path().join("j1"));
    let p2 = ProjectProfile::local("p2", "Beta", &ws2, tmp.path().join("j2"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(p1, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());

    // 1. StudioBridgeService end-to-end explain -> stage -> approve -> revert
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
    let tok = "v2-e2e-token";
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

    let (st, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/explain",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"e2e:1","title":"Bump","userPrompt":"bump to 2"}"#,
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, body) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"e2e:1","edits":{"src/lib.rs":"pub fn v() -> u32 { 2 }\n"}}"#,
    )
    .await;
    assert_eq!(st, 200);
    let sha = serde_json::from_str::<serde_json::Value>(&body).unwrap()["patchSha256"]
        .as_str()
        .unwrap()
        .to_owned();

    let approve = format!(r#"{{"canonicalId":"e2e:1","patchSha256":"{sha}"}}"#);
    let (st, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/repair/approve",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        approve.as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        fs::read_to_string(ws1.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 2 }\n"
    );

    let (st, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/revert",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"e2e:1"}"#,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        fs::read_to_string(ws1.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 1 }\n"
    );
    srv.shutdown();

    // 2. Profile switch stops active mic & Watch Me cleanly.
    let _ = handle.start_watch(true).await.unwrap();
    assert!(handle.snapshot_latest().watch_sensors.mic_live);
    let switched = handle.switch_profile(p2).await.unwrap();
    assert!(!switched.watch_sensors.mic_live);
    assert!(!switched.watch_sensors.watch_live);

    // 3. StudioShellHost enforces strict CSP and blocks traversal & DNS rebinding.
    let ui_dir = tmp.path().join("studio-ui");
    fs::create_dir_all(&ui_dir).unwrap();
    fs::write(
        ui_dir.join("index.html"),
        "<!doctype html><main>Wingwalk</main>",
    )
    .unwrap();
    let host = StudioShellHost::start(
        StudioShellConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            studio_ui_root: ui_dir,
            auth_page_root: None,
        },
        Arc::new(FrameSlot::new("e2e-slot")),
    )
    .await
    .unwrap();
    let (st_ok, hdr_ok, _) = http_req(host.addr(), "GET", "/", &[], b"").await;
    assert_eq!(st_ok, 200);
    assert!(hdr_ok.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));
    assert!(hdr_ok.contains("X-Frame-Options: DENY"));

    let (st_evil, _, _) = http_req(host.addr(), "GET", "/", &[("Host", "evil.com")], b"").await;
    assert_eq!(st_evil, 403);
    host.shutdown();
}

#[cfg(feature = "egui")]
#[test]
fn e2e_wingwalk_plugin_headless_egui_render_and_kill_switch() {
    let mut plugin = wingwalk::WingwalkPlugin::auto();
    assert_eq!(plugin.is_enabled(), wingwalk::egui::is_embed_enabled());

    let ctx = eframe::egui::Context::default();
    let _ = ctx.run(eframe::egui::RawInput::default(), |ctx| {
        let _ = plugin.ui(ctx);
    });

    plugin.set_disabled(true);
    assert!(!plugin.is_enabled());
    let _ = ctx.run(eframe::egui::RawInput::default(), |ctx| {
        assert!(plugin.ui(ctx).is_empty());
    });
}
