use egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape, Vec2};
use wingwalk_egui::{
    ApprovalGateInput, ApprovalViewModel, CouncilViewState, ExecutionMode, MarqueeState,
    SafetyChromeState, SeatNoteView, ThemeKind, WatchSensorState, WingwalkUiCommand,
    WingwalkUiState, can_approve_patch, can_stage_council_fix, clamp_f32_safe, clamp_rect_safe,
    is_embed_enabled, render, required_t3_phrase,
};
use wingwalk_protocol::PROTOCOL_VERSION;
use wingwalk_protocol::council::{
    CanonicalProblemId, CouncilProgress, DeliberationMode, MurderboardObjection,
    MurderboardVerdict, SeatProgressEntry, SeatRunState, SeatStance, Severity,
};
use wingwalk_protocol::risk::{
    ApprovalGateKind, AuthTier, DiffFileSummary, RiskFlag, RiskFlagKind, RiskTier,
};
use wingwalk_protocol::surface::SurfaceKind;

fn id(raw: &str) -> CanonicalProblemId {
    CanonicalProblemId::parse(raw).expect("valid id")
}

fn sample_approval(tier: RiskTier, blocked: bool) -> ApprovalViewModel {
    ApprovalViewModel {
        protocol_version: PROTOCOL_VERSION,
        session_id: id("sess-42"),
        canonical_id: id("prob-42"),
        required_gate: ApprovalGateKind::LivePromote,
        risk_tier: tier,
        auth_tier: if tier.requires_hardware_key() {
            AuthTier::HardwareKeyStrict
        } else {
            AuthTier::PlatformPasskey
        },
        patch_sha256: "abcdef0123456789abcdef0123456789".into(),
        headline: "Update auth middleware".into(),
        summary: "Tightens session token validation.".into(),
        workspace_path: "/repo/wingwalk".into(),
        files: vec![DiffFileSummary {
            path: "src/auth.rs".into(),
            added_lines: 12,
            removed_lines: 4,
            touches_sensitive_surface: true,
            ..Default::default()
        }],
        risk_flags: vec![RiskFlag {
            kind: RiskFlagKind::SecurityOrAuthSurface,
            severity: Severity::Critical,
            summary: "Modifies authentication verification path".into(),
            path: Some("src/auth.rs".into()),
        }],
        murderboard_blocked: blocked,
        murderboard_objections: if blocked {
            vec![MurderboardObjection {
                office: "Security".into(),
                seat_id: "seat-sec".into(),
                severity: Severity::Critical,
                summary: "Replayable token edge case".into(),
                counterexample: "POST /auth twice with stale nonce".into(),
                verdict: MurderboardVerdict::Kill,
            }]
        } else {
            vec![]
        },
        questions_for_user: if blocked {
            vec!["Confirm single-use token rotation?".into()]
        } else {
            vec![]
        },
        commands_to_run: vec!["cargo test --workspace".into()],
        diff_text: Some("@@ -1,3 +1,4 @@\n-old_check();\n+strict_check();\n keep();".into()),
        diff_truncated: true,
        worktree_verify_passed: Some(true),
        isolated_worktree: true,
    }
}

fn sample_council(blocked: bool) -> CouncilViewState {
    let cid = id("prob-99");
    CouncilViewState {
        canonical_id: cid.clone(),
        headline: "Fix token refresh race".into(),
        deliberation: DeliberationMode::Murderboard,
        progress: Some(CouncilProgress {
            session_id: cid,
            deliberation: DeliberationMode::Murderboard,
            round: 2,
            total_rounds: 2,
            seats: vec![SeatProgressEntry {
                seat_id: "seat-sec".into(),
                office: "Security".into(),
                adapter: "codex".into(),
                model: None,
                round: 2,
                state: SeatRunState::Completed,
                stance: Some(SeatStance::Block),
                started_at_ms: 0,
                last_activity_ms: 500,
                bytes_received: 256,
                last_note: "Found replay edge case".into(),
            }],
            idle_warning: Some("Seat 2 slow".into()),
            checkpoint_ready: true,
        }),
        synthesis_summary: "Security objects to concurrent refresh.".into(),
        seat_notes: vec![SeatNoteView {
            seat_id: "seat-sec".into(),
            office: "Security".into(),
            stance: SeatStance::Block,
            summary: "Needs nonce rotation.".into(),
        }],
        murderboard_blocked: blocked,
        murderboard_objections: vec![MurderboardObjection {
            office: "Security".into(),
            seat_id: "seat-sec".into(),
            severity: Severity::Critical,
            summary: "Concurrent refresh can replay expired nonce.".into(),
            counterexample: "POST /refresh x2 within 5ms returns two sessions".into(),
            verdict: MurderboardVerdict::Kill,
        }],
        questions_for_user: vec!["Revoke sibling refresh tokens?".into()],
        can_stage_fix: true,
        murderboard_override_ack: false,
        question_reply_draft: String::new(),
        seat_notes_expanded: true,
    }
}

fn find_text_rects(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Vec<Rect> {
    fn walk(shape: &Shape, needle: &str, out: &mut Vec<Rect>) {
        match shape {
            Shape::Text(t) if t.galley.text() == needle => {
                out.push(t.galley.rect.translate(t.pos.to_vec2()));
            }
            Shape::Vec(v) => v.iter().for_each(|s| walk(s, needle, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for cs in shapes {
        walk(&cs.shape, needle, &mut out);
    }
    out
}

fn run_settled(ctx: &egui::Context, screen: Rect, state: &WingwalkUiState) -> egui::FullOutput {
    let mut out = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            let _ = render(ctx, state);
        },
    );
    for _ in 0..2 {
        out = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                let _ = render(ctx, state);
            },
        );
    }
    out
}

fn click_at(
    ctx: &egui::Context,
    screen: Rect,
    pos: Pos2,
    state: &WingwalkUiState,
) -> Vec<WingwalkUiCommand> {
    for pressed in [true, false] {
        let mut cmds = Vec::new();
        let _ = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events: vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ctx| cmds = render(ctx, state),
        );
        if !pressed {
            return cmds;
        }
    }
    Vec::new()
}

#[test]
fn tiny_viewport_120x80_never_panics_across_all_themes() {
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(120.0, 80.0));
    assert_eq!(clamp_f32_safe(50.0, 10.0, 5.0), 10.0);
    assert_eq!(
        clamp_rect_safe(
            Rect::from_min_max(Pos2::new(-20.0, -10.0), Pos2::new(400.0, 300.0)),
            screen
        ),
        screen
    );
    for theme in ThemeKind::ALL {
        for reduced_motion in [false, true] {
            let ctx = egui::Context::default();
            let host_fill_before = ctx.style().visuals.panel_fill;
            let state = WingwalkUiState {
                theme,
                reduced_motion,
                safety: SafetyChromeState {
                    target_label: "prod-web".into(),
                    surface_kind: SurfaceKind::SshVideo,
                    execution_mode: ExecutionMode::Live,
                    remote_host: Some("10.0.0.5".into()),
                },
                watch: WatchSensorState {
                    mic_live: true,
                    mic_muted: false,
                    watch_live: true,
                    elapsed_secs: 42,
                    frames_captured: 120,
                },
                council: Some(sample_council(true)),
                approval: Some(sample_approval(RiskTier::T3CriticalBlastRadius, true)),
                approval_gate: ApprovalGateInput::default(),
                marquee: MarqueeState {
                    active: true,
                    drag_origin_pt: Some([10.0, 10.0]),
                    drag_current_pt: Some([100.0, 70.0]),
                },
            };
            let _ = run_settled(&ctx, screen, &state);
            assert_eq!(ctx.style().visuals.panel_fill, host_fill_before);
        }
    }
}

#[test]
fn t2_and_t3_approval_gating_and_button_spacing() {
    let t2 = sample_approval(RiskTier::T2HighImpact, false);
    assert!(!can_approve_patch(&t2, &ApprovalGateInput::default()));
    assert!(can_approve_patch(
        &t2,
        &ApprovalGateInput {
            bound_patch_sha256: t2.patch_sha256.clone(),
            t2_warning_ack: true,
            ..Default::default()
        }
    ));

    let t3 = sample_approval(RiskTier::T3CriticalBlastRadius, false);
    let phrase = required_t3_phrase(&t3);
    assert_eq!(phrase, "APPLY prob-42");
    assert!(!can_approve_patch(
        &t3,
        &ApprovalGateInput {
            bound_patch_sha256: t3.patch_sha256.clone(),
            t2_warning_ack: true,
            t3_typed_phrase: "APPLY wrong".into(),
            murderboard_override_ack: false,
        }
    ));
    assert!(can_approve_patch(
        &t3,
        &ApprovalGateInput {
            bound_patch_sha256: t3.patch_sha256.clone(),
            t2_warning_ack: true,
            t3_typed_phrase: phrase.clone(),
            murderboard_override_ack: false,
        }
    ));
    // Swapping patch_sha256 with the same canonical_id MUST fail closed!
    assert!(!can_approve_patch(
        &t3,
        &ApprovalGateInput {
            bound_patch_sha256: "deadbeef00000000deadbeef00000000".into(),
            t2_warning_ack: true,
            t3_typed_phrase: phrase.clone(),
            murderboard_override_ack: false,
        }
    ));
    if !is_embed_enabled() {
        return;
    }

    let ctx = egui::Context::default();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1024.0, 900.0));
    let mut state = WingwalkUiState {
        approval: Some(t3.clone()),
        ..Default::default()
    };
    let out = run_settled(&ctx, screen, &state);
    let reject = find_text_rects(&out.shapes, "Reject");
    let approve = find_text_rects(&out.shapes, "Approve");
    assert_eq!((reject.len(), approve.len()), (1, 1));
    assert!(approve[0].min.x - reject[0].max.x >= 16.0);
    assert!(click_at(&ctx, screen, approve[0].center(), &state).is_empty());

    state.approval_gate.bound_patch_sha256 = t3.patch_sha256.clone();
    state.approval_gate.t2_warning_ack = true;
    state.approval_gate.t3_typed_phrase = phrase.clone();
    let out = run_settled(&ctx, screen, &state);
    let approve = find_text_rects(&out.shapes, "Approve");
    let cmds = click_at(&ctx, screen, approve[0].center(), &state);
    assert!(cmds.iter().any(|c| matches!(
        c,
        WingwalkUiCommand::ApproveDiff { risk_tier: RiskTier::T3CriticalBlastRadius, typed_confirmation: Some(txt), .. }
            if txt == &phrase
    )));
}

#[test]
fn murderboard_override_ack_gates_council_and_approval() {
    let mut council = sample_council(true);
    assert!(!can_stage_council_fix(&council));
    council.murderboard_override_ack = true;
    assert!(can_stage_council_fix(&council));
    // T0ReadOnly and ApprovalGateKind::None must always fail closed
    let mut t0 = sample_approval(RiskTier::T0ReadOnly, false);
    assert!(!can_approve_patch(
        &t0,
        &ApprovalGateInput {
            bound_patch_sha256: t0.patch_sha256.clone(),
            t2_warning_ack: true,
            t3_typed_phrase: required_t3_phrase(&t0),
            murderboard_override_ack: true,
        }
    ));
    t0.risk_tier = RiskTier::T1LocalSource;
    t0.required_gate = ApprovalGateKind::None;
    assert!(!can_approve_patch(&t0, &ApprovalGateInput::default()));

    let blocked = sample_approval(RiskTier::T1LocalSource, true);
    assert!(!can_approve_patch(&blocked, &ApprovalGateInput::default()));
    assert!(!can_approve_patch(
        &blocked,
        &ApprovalGateInput {
            bound_patch_sha256: blocked.patch_sha256.clone(),
            murderboard_override_ack: true,
            ..Default::default()
        }
    ));
    let override_phrase = required_t3_phrase(&blocked);
    assert_eq!(override_phrase, "OVERRIDE prob-42");
    assert!(can_approve_patch(
        &blocked,
        &ApprovalGateInput {
            bound_patch_sha256: blocked.patch_sha256.clone(),
            murderboard_override_ack: true,
            t3_typed_phrase: override_phrase.clone(),
            ..Default::default()
        }
    ));
    if !is_embed_enabled() {
        return;
    }

    // Verify Approval Card renders Murderboard counterexample + questions + gated Revert
    let mut revert_vm = sample_approval(RiskTier::T2HighImpact, true);
    revert_vm.required_gate = ApprovalGateKind::Revert;
    let ctx_rev = egui::Context::default();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1024.0, 900.0));
    let mut rev_state = WingwalkUiState {
        approval: Some(revert_vm.clone()),
        ..Default::default()
    };
    let rev_out = run_settled(&ctx_rev, screen, &rev_state);
    assert_eq!(find_text_rects(&rev_out.shapes, "Approve").len(), 0);
    let rev_reject = find_text_rects(&rev_out.shapes, "Reject");
    let rev_btn = find_text_rects(&rev_out.shapes, "Revert");
    assert_eq!((rev_reject.len(), rev_btn.len()), (1, 1));
    assert!(rev_btn[0].min.x - rev_reject[0].max.x >= 16.0);
    assert_eq!(
        find_text_rects(
            &rev_out.shapes,
            "Counterexample: POST /auth twice with stale nonce"
        )
        .len(),
        1
    );
    assert_eq!(
        find_text_rects(&rev_out.shapes, "• Confirm single-use token rotation?").len(),
        1
    );
    assert!(click_at(&ctx_rev, screen, rev_btn[0].center(), &rev_state).is_empty());

    rev_state.approval_gate = ApprovalGateInput {
        bound_patch_sha256: revert_vm.patch_sha256.clone(),
        t2_warning_ack: true,
        murderboard_override_ack: true,
        t3_typed_phrase: required_t3_phrase(&revert_vm),
    };
    let rev_out2 = run_settled(&ctx_rev, screen, &rev_state);
    let rev_btn2 = find_text_rects(&rev_out2.shapes, "Revert");
    let rev_cmds = click_at(&ctx_rev, screen, rev_btn2[0].center(), &rev_state);
    assert!(
        rev_cmds
            .iter()
            .any(|c| matches!(c, WingwalkUiCommand::RevertPatch(_)))
    );

    let ctx = egui::Context::default();
    let mut state = WingwalkUiState {
        council: Some(sample_council(true)),
        ..Default::default()
    };
    let out = run_settled(&ctx, screen, &state);
    let stage = find_text_rects(&out.shapes, "Stage Fix");
    assert_eq!(stage.len(), 1);
    assert!(click_at(&ctx, screen, stage[0].center(), &state).is_empty());

    state.council.as_mut().unwrap().murderboard_override_ack = true;
    let out = run_settled(&ctx, screen, &state);
    let stage = find_text_rects(&out.shapes, "Stage Fix");
    let cmds = click_at(&ctx, screen, stage[0].center(), &state);
    assert!(cmds.iter().any(|c| matches!(
        c,
        WingwalkUiCommand::StageFix {
            murderboard_override_ack: true,
            ..
        }
    )));
}

#[test]
fn select_area_shortcut_respects_keyboard_focus_and_release_embed_guard() {
    assert_eq!(
        is_embed_enabled(),
        cfg!(any(debug_assertions, feature = "release-embed"))
    );
    let ctx = egui::Context::default();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 600.0));
    let state = WingwalkUiState::default();
    let mods = Modifiers {
        command: true,
        shift: true,
        ..Default::default()
    };
    let shortcut = RawInput {
        screen_rect: Some(screen),
        modifiers: mods,
        events: vec![Event::Key {
            key: Key::S,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: mods,
        }],
        ..Default::default()
    };

    let mut cmds = Vec::new();
    let out = ctx.run(shortcut.clone(), |ctx| cmds = render(ctx, &state));
    if !is_embed_enabled() {
        assert!(cmds.is_empty() && out.shapes.is_empty());
        return;
    }
    assert_eq!(cmds, vec![WingwalkUiCommand::ToggleSelectArea]);

    let ctx_text = egui::Context::default();
    let mut buf = String::new();
    let _ = ctx_text.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default()
                .show(ctx, |ui| ui.text_edit_singleline(&mut buf).request_focus());
        },
    );
    let mut guarded = Vec::new();
    let _ = ctx_text.run(shortcut, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| ui.text_edit_singleline(&mut buf));
        assert!(ctx.wants_keyboard_input());
        guarded = render(ctx, &state);
    });
    assert!(guarded.is_empty());

    let mut active = WingwalkUiState::default();
    active.marquee.active = true;
    let mut esc_cmds = Vec::new();
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: vec![Event::Key {
                key: Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
            ..Default::default()
        },
        |ctx| esc_cmds = render(ctx, &active),
    );
    assert_eq!(esc_cmds, vec![WingwalkUiCommand::CancelSelection]);

    // Safety Bar's "Cancel Select (Esc)" button stays clickable while marquee overlay is active!
    let settled_marquee = run_settled(&ctx, screen, &active);
    let cancel_btns = find_text_rects(&settled_marquee.shapes, "Cancel Select (Esc)");
    assert_eq!(cancel_btns.len(), 1);
    let click_cmds = click_at(&ctx, screen, cancel_btns[0].center(), &active);
    assert!(
        click_cmds.contains(&WingwalkUiCommand::CancelSelection),
        "expected CancelSelection from clicking Safety Bar button while marquee active, got {click_cmds:?}"
    );
}

#[test]
fn multibyte_utf8_patch_sha_and_rebind_never_panic_and_reset_stale_gate() {
    let mut vm = sample_approval(RiskTier::T2HighImpact, false);
    vm.patch_sha256 = "日本語テスト🚀abcdef123456".into();
    let mut state = WingwalkUiState {
        approval: Some(vm.clone()),
        approval_gate: ApprovalGateInput {
            bound_patch_sha256: "old-sha-value".into(),
            t2_warning_ack: true,
            t3_typed_phrase: "APPLY prob-42".into(),
            murderboard_override_ack: true,
        },
        ..Default::default()
    };
    assert!(!can_approve_patch(&vm, &state.approval_gate));

    // Applying a gate mutation resets stale fields from the prior patch and binds to the active SHA.
    assert!(state.apply_local_command(&WingwalkUiCommand::SetApprovalT2WarningAck(true)));
    assert_eq!(state.approval_gate.bound_patch_sha256, vm.patch_sha256);
    assert!(state.approval_gate.t3_typed_phrase.is_empty());
    assert!(!state.approval_gate.murderboard_override_ack);
    assert!(can_approve_patch(&vm, &state.approval_gate));

    // Rendering multibyte UTF-8 SHA must never slice mid-codepoint.
    let ctx = egui::Context::default();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 600.0));
    let _ = run_settled(&ctx, screen, &state);
}
