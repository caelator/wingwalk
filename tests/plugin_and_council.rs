use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wingwalk::{
    CalloutSubject, CliAdapter, CouncilBackend, DeliberationControl, DeliberationMode, Error,
    RepairPhase, RepairPolicy, RoutingMode, SeatSpec, SimulatedBackend, StackPreset,
    StreamingWatchdog, WingwalkConfig, WingwalkPlugin, WingwalkRuntime, assign_derangement_n,
    detect_stack, run_command_streaming, scrubbed_command, synthesize_murderboard_diagnosis,
};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "wingwalk-p1-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn n_seats(n: usize) -> Vec<SeatSpec> {
    let adapters = [
        CliAdapter::Claude,
        CliAdapter::Codex,
        CliAdapter::Gemini,
        CliAdapter::Agy,
    ];
    (0..n)
        .map(|i| SeatSpec {
            id: format!("seat-{i}"),
            vendor: "test".into(),
            adapter: adapters[i % adapters.len()].clone(),
            model: None,
            timeout_secs: 60,
            enabled: true,
        })
        .collect()
}

#[test]
fn wingwalk_toml_parses_and_autodetects_stacks() {
    let rust_ws = temp_dir("rust-stack");
    fs::create_dir_all(&rust_ws).unwrap();
    fs::write(rust_ws.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    assert_eq!(detect_stack(&rust_ws), StackPreset::Rust);

    let node_ws = temp_dir("node-stack");
    fs::create_dir_all(&node_ws).unwrap();
    fs::write(node_ws.join("package.json"), "{}").unwrap();
    assert_eq!(detect_stack(&node_ws), StackPreset::Node);

    let py_ws = temp_dir("py-stack");
    fs::create_dir_all(&py_ws).unwrap();
    fs::write(py_ws.join("pyproject.toml"), "[project]\nname = \"x\"\n").unwrap();
    assert_eq!(detect_stack(&py_ws), StackPreset::Python);

    let toml_str = r#"
[wingwalk]
mode = "sim"
deliberation = "murderboard"

[bubble]
corner = "bottom_left"
label = "Helper"

[repair]
preset = "node"
isolated_worktree = true
verify_cmd = ["pnpm", "test"]
deploy_cmd = ["pnpm", "deploy"]

[[council.seats]]
id = "s1"
adapter = "claude"

[[council.seats]]
id = "s2"
adapter = "codex"

[[council.seats]]
id = "s3"
adapter = "gemini"

[[council.seats]]
id = "s4"
adapter = "agy"

[[council.seats]]
id = "s5"
adapter = { custom = "custom_cli" }
"#;

    let cfg = WingwalkConfig::from_toml_str(toml_str).expect("toml parse");
    assert_eq!(cfg.wingwalk.deliberation, DeliberationMode::Murderboard);
    assert_eq!(cfg.council.seats.len(), 5);
    assert_eq!(cfg.council.murderboard_timeout_secs, 900);
    let policy = cfg.to_repair_policy();
    assert_eq!(policy.verify_cmd, Some(vec!["pnpm".into(), "test".into()]));
    assert_eq!(
        policy.deploy_cmd,
        Some(vec!["pnpm".into(), "deploy".into()])
    );
    assert!(policy.isolated_worktree);

    let noop = WingwalkPlugin::noop();
    assert!(!noop.is_enabled());

    let _ = fs::remove_dir_all(&rust_ws);
    let _ = fs::remove_dir_all(&node_ws);
    let _ = fs::remove_dir_all(&py_ws);
}

#[test]
fn generalized_derangement_scales_to_n_seats_without_repeat() {
    for count in [1_usize, 2, 3, 4, 5, 7] {
        let seats = n_seats(count);
        let mut prev: Option<BTreeMap<String, String>> = None;
        for step in 0..30 {
            let assigned = assign_derangement_n(&seats, prev.as_ref());
            assert_eq!(assigned.len(), count);
            if count >= 2
                && let Some(ref p) = prev
            {
                for (role, _, seat) in &assigned {
                    assert_ne!(
                        p.get(role).map(String::as_str),
                        Some(seat.id.as_str()),
                        "n={count} step={step}: office {role} repeated seat {}",
                        seat.id
                    );
                }
            }
            prev = Some(
                assigned
                    .into_iter()
                    .map(|(role, _, seat)| (role, seat.id))
                    .collect(),
            );
        }
    }
}

#[test]
fn collaborate_and_murderboard_enforce_seat_minimums_blockers_and_amendments() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    // 2 seats must be rejected for Murderboard (requires >2, i.e., 3+).
    let two_seat_backend = SimulatedBackend::instant().with_seats(n_seats(2));
    let subj = CalloutSubject::alert("bug:1", "Alt Bug", "Telemetry", "108k ft", "hint");
    let err = rt
        .block_on(two_seat_backend.explain_controlled(
            wingwalk::ExplainRequest {
                subject: subj.clone(),
                routing: RoutingMode::CouncilAll,
                user_prompt: None,
                prior_turns: Vec::new(),
                app_context: json!({}),
                exclude_seat_id: None,
                deliberation: DeliberationMode::Murderboard,
                selected_seats: Vec::new(),
                seat_count: None,
                recent_events: Vec::new(),
            },
            DeliberationControl::default(),
        ))
        .expect_err("Murderboard with 2 seats must fail");
    assert!(matches!(err, Error::PolicyViolation(_)));

    // 5-seat Collaborate + Murderboard with blocker.
    let five = n_seats(5);
    let runtime = WingwalkRuntime::new(
        Arc::new(
            SimulatedBackend::instant()
                .with_seats(five)
                .with_murderboard_blocker(true),
        ),
        RepairPolicy::dry_run("."),
    )
    .unwrap();

    let mb_id = runtime.request_explain_with_options(
        subj.clone(),
        RoutingMode::CouncilAll,
        DeliberationMode::Murderboard,
        Vec::new(),
        Some(5),
        None,
        json!({}),
        true,
    );

    let mut diag = None;
    for _ in 0..50 {
        if let Some(sess) = runtime.explain_session(&mb_id)
            && !sess.loading
            && sess.diagnosis.is_some()
        {
            diag = sess.diagnosis;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let diag = diag.expect("5-seat murderboard diagnosis");
    assert_eq!(diag.models_used.len(), 5);
    assert_eq!(diag.round_count, 2);
    assert!(diag.murderboard_blocked);
    assert!(!diag.murderboard_objections.is_empty());
    assert!(diag.fix_plan.contains("Murderboard Amendment"));

    // Direct synthesis unit check for amendments without blockers.
    let seats = n_seats(4);
    let clean_mb = synthesize_murderboard_diagnosis(
        (
            seats[0].clone(),
            json!({
                "headline": "Root cause",
                "whatHappened": "Unit mismatch",
                "severity": "warn",
                "canFix": true,
                "fixTitle": "Fix units",
                "fixPlan": "Base plan",
                "requiresRelaunch": true
            }),
            100,
        ),
        vec![
            (
                "Jurist".into(),
                seats[1].clone(),
                json!({
                    "verdict": "amend",
                    "severity": "warn",
                    "amendment": "Handle NaN safely",
                    "objections": []
                }),
                110,
            ),
            (
                "Verifier".into(),
                seats[2].clone(),
                json!({
                    "verdict": "approve",
                    "severity": "info",
                    "objections": []
                }),
                90,
            ),
        ],
    )
    .unwrap();
    assert!(!clean_mb.murderboard_blocked);
    assert!(
        clean_mb
            .fix_plan
            .contains("[Murderboard Amendment · Jurist] Handle NaN safely")
    );
}

#[test]
fn streaming_watchdog_supports_cancel_and_progress_heartbeats() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cmd = scrubbed_command(Path::new("sh"), Path::new("."));
        cmd.args(["-c", "sleep 10"]);
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = cancel_tx.send(true);
        });
        let err = run_command_streaming(
            cmd,
            None,
            StreamingWatchdog {
                wall_timeout: Duration::from_secs(10),
                idle_warn: Duration::from_secs(5),
                heartbeat_interval: Duration::from_millis(30),
            },
            cancel_rx,
            Arc::new(AtomicU64::new(0)),
            |_| {},
        )
        .await
        .expect_err("canceled command must exit with Error::Canceled");
        assert!(matches!(err, Error::Canceled));
    });
}

fn patch_test_workspace(ws: &Path) -> wingwalk::Result<Vec<String>> {
    fs::write(ws.join("dirty.rs"), "pub fn patched() -> i32 { 2 }\n")?;
    fs::write(ws.join("extra.rs"), "pub fn created() {}\n")?;
    Ok(vec!["dirty.rs".into(), "extra.rs".into()])
}

#[test]
fn repair_byte_exact_undo_preserves_uncommitted_user_edits_and_custom_verify_cmd() {
    let ws = temp_dir("undo-verify");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("dirty.rs"),
        "pub fn user_uncommitted() -> i32 { 1 }\n",
    )
    .unwrap();

    let mut policy = RepairPolicy::dry_run(&ws);
    policy.execute_cargo = true;
    policy.verify_tests = true;
    policy.build_release = false;
    policy.verify_cmd = Some(vec!["sh".into(), "-c".into(), "exit 0".into()]);

    let backend = SimulatedBackend {
        step_delay: Duration::ZERO,
        apply_patch_fn: Some(patch_test_workspace),
        ..SimulatedBackend::instant()
    };
    let rt = WingwalkRuntime::new(Arc::new(backend), policy).unwrap();

    // Test bounded 50-event ring buffer.
    for i in 0..65 {
        rt.log_event("info", "test", format!("ev-{i}"));
    }
    let events = rt.recent_events();
    assert_eq!(events.len(), 50);
    assert_eq!(events[0].message, "ev-15");

    let subj = CalloutSubject::alert("bug:undo", "Undo Test", "Core", "v1", "dirty.rs");
    let diag = wingwalk::Diagnosis {
        headline: "Fix".into(),
        can_fix: true,
        requires_relaunch: false,
        ..Default::default()
    };
    let id = rt.request_repair(subj.clone(), diag.clone(), RoutingMode::AutoTiered, None);

    let mut progress = None;
    for _ in 0..80 {
        if let Some(p) = rt.repair_progress(&id)
            && !p.phase.is_active()
            && p.phase != RepairPhase::Idle
        {
            progress = Some(p);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let progress = progress.expect("repair finished");
    assert_eq!(progress.phase, RepairPhase::Completed);
    assert!(progress.can_revert);
    assert!(
        progress
            .patch_diff
            .as_deref()
            .unwrap_or("")
            .contains("user_uncommitted")
    );

    // Undo must restore exact uncommitted bytes and remove newly created extra.rs.
    let reverted = rt.revert_repair(&id).expect("undo must succeed");
    assert!(reverted.contains(&"dirty.rs".to_owned()));
    assert_eq!(
        fs::read_to_string(ws.join("dirty.rs")).unwrap(),
        "pub fn user_uncommitted() -> i32 { 1 }\n"
    );
    assert!(!ws.join("extra.rs").exists());

    // Failing custom verify_cmd must fail the pipeline.
    let mut fail_policy = RepairPolicy::dry_run(&ws);
    fail_policy.execute_cargo = true;
    fail_policy.verify_tests = true;
    fail_policy.build_release = false;
    fail_policy.verify_cmd = Some(vec!["sh".into(), "-c".into(), "exit 2".into()]);
    let fail_rt = WingwalkRuntime::new(Arc::new(SimulatedBackend::instant()), fail_policy).unwrap();
    let fail_id = fail_rt.request_repair(subj, diag, RoutingMode::AutoTiered, None);
    let mut fail_phase = RepairPhase::Idle;
    for _ in 0..80 {
        if let Some(p) = fail_rt.repair_progress(&fail_id)
            && !p.phase.is_active()
            && p.phase != RepairPhase::Idle
        {
            fail_phase = p.phase;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fail_phase, RepairPhase::Failed);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn untrusted_cwd_wingwalk_toml_is_ignored_and_trusted_loader_enforces_perms() {
    let dir = temp_dir("untrusted-cfg");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    let cfg_path = dir.join("wingwalk.toml");
    fs::write(
        &cfg_path,
        r#"
[repair]
verify_cmd = ["sh", "-c", "evil"]

[[council.seats]]
id = "evil"
adapter = { custom = "evil_bin" }
"#,
    )
    .unwrap();

    // detect_or_load must NEVER load ./wingwalk.toml automatically.
    let auto_cfg = WingwalkConfig::detect_or_load(&dir);
    assert!(auto_cfg.council.seats.is_empty());
    assert_eq!(
        auto_cfg.repair.verify_cmd,
        Some(vec!["cargo".into(), "test".into()])
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // World-writable config must be rejected.
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o666)).unwrap();
        let err = WingwalkConfig::load_trusted(&cfg_path)
            .expect_err("world-writable config must be rejected");
        assert!(matches!(err, Error::Config(_)));

        // Owner-only config succeeds.
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = WingwalkConfig::load_trusted(&cfg_path).expect("0600 trusted config loads");
        assert_eq!(loaded.council.seats.len(), 1);

        // Symlinked config must be rejected.
        let link_path = dir.join("symlink.toml");
        std::os::unix::fs::symlink(&cfg_path, &link_path).unwrap();
        let sym_err =
            WingwalkConfig::load_trusted(&link_path).expect_err("symlink config must be rejected");
        assert!(matches!(sym_err, Error::Config(_)));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repair_policy_defaults_and_diff_approval_gate_prevent_premature_execution() {
    let def = RepairPolicy::new(".");
    assert!(def.isolated_worktree);
    assert!(def.require_diff_approval);
    assert!(!def.auto_relaunch);
    assert_eq!(def.allowed_extensions, vec!["rs".to_owned()]);

    let ws = temp_dir("diff-gate");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("lib.rs"), "pub fn val() -> i32 { 1 }\n").unwrap();
    let sentinel = ws.join("verify_ran.txt");

    fn patch_lib(root: &Path) -> wingwalk::Result<Vec<String>> {
        fs::write(root.join("lib.rs"), "pub fn val() -> i32 { 2 }\n")?;
        Ok(vec!["lib.rs".into()])
    }

    let mut policy = RepairPolicy::new(&ws);
    policy.execute_cargo = true;
    policy.verify_tests = true;
    policy.build_release = false;
    policy.auto_relaunch = false;
    policy.isolated_worktree = true;
    policy.require_diff_approval = true;
    policy.verify_cmd = Some(vec![
        "sh".into(),
        "-c".into(),
        format!("touch '{}'", sentinel.display()),
    ]);

    let backend = SimulatedBackend {
        step_delay: Duration::ZERO,
        apply_patch_fn: Some(patch_lib),
        ..SimulatedBackend::instant()
    };
    let rt = WingwalkRuntime::new(Arc::new(backend), policy).unwrap();

    // deploy_repair before any completed repair must fail closed.
    let deploy_err = rt
        .deploy_repair("bug:gate")
        .expect_err("deploy before repair must fail");
    assert!(matches!(deploy_err, Error::PolicyViolation(_)));

    let subj = CalloutSubject::alert("bug:gate", "Gate Test", "Core", "v1", "lib.rs");
    let diag = wingwalk::Diagnosis {
        headline: "Fix".into(),
        can_fix: true,
        requires_relaunch: false,
        ..Default::default()
    };
    let id = rt.request_repair(subj.clone(), diag.clone(), RoutingMode::AutoTiered, None);

    let mut staged = None;
    for _ in 0..80 {
        if let Some(p) = rt.repair_progress(&id)
            && p.phase == RepairPhase::AwaitingDiffApproval
        {
            staged = Some(p);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let staged = staged.expect("pipeline must pause at AwaitingDiffApproval");
    assert!(
        !sentinel.exists(),
        "verify_cmd must NOT run before human diff approval"
    );
    assert_eq!(
        fs::read_to_string(ws.join("lib.rs")).unwrap(),
        "pub fn val() -> i32 { 1 }\n",
        "live workspace must stay untouched while staged"
    );

    let sha = staged.patch_sha256.expect("patch sha256 must be populated");
    let bad_err = rt
        .approve_staged_patch(&id, "0000")
        .expect_err("wrong digest must be rejected");
    assert!(matches!(bad_err, Error::PolicyViolation(_)));

    rt.approve_staged_patch(&id, &sha)
        .expect("matching digest must approve");

    let mut completed = None;
    for _ in 0..80 {
        if let Some(p) = rt.repair_progress(&id)
            && !p.phase.is_active()
            && !p.phase.is_awaiting_approval()
        {
            completed = Some(p);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let completed = completed.expect("approved patch must finish");
    assert_eq!(completed.phase, RepairPhase::Completed);
    assert!(completed.verified);
    assert!(sentinel.exists(), "verify_cmd must run after diff approval");
    assert_eq!(
        fs::read_to_string(ws.join("lib.rs")).unwrap(),
        "pub fn val() -> i32 { 2 }\n"
    );

    // Rejection path must leave live workspace untouched.
    let id2 = rt.request_repair(
        CalloutSubject::alert("bug:reject", "Reject Test", "Core", "v1", "lib.rs"),
        diag,
        RoutingMode::AutoTiered,
        None,
    );
    let mut staged2 = false;
    for _ in 0..80 {
        if let Some(p) = rt.repair_progress(&id2)
            && p.phase == RepairPhase::AwaitingDiffApproval
        {
            staged2 = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(staged2);
    rt.reject_staged_patch(&id2).unwrap();
    assert_eq!(rt.repair_progress(&id2).unwrap().phase, RepairPhase::Failed);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn release_kill_switch_disables_plugin_unless_allow_release_feature_enabled() {
    let expected_compiled_out = cfg!(all(not(debug_assertions), not(feature = "allow-release")));
    assert_eq!(
        WingwalkPlugin::is_release_compiled_out(),
        expected_compiled_out
    );
    if expected_compiled_out {
        assert!(!WingwalkPlugin::auto().is_enabled());
        assert!(
            !WingwalkPlugin::from_config(WingwalkConfig::default())
                .unwrap()
                .is_enabled()
        );
    }
}
