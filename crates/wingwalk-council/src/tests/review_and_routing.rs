use super::*;
use wingwalk_core::crypto::sha256_hex;
use wingwalk_protocol::SeatStance;

#[tokio::test]
async fn malformed_or_contradictory_reviews_never_approve_a_plan() {
    let valid = json!({
        "verdict": "approve", "headline": "Checked", "whatHappened": "Looks safe",
        "severity": "info", "amendment": "", "objections": []
    });
    let blocker = json!({
        "severity": "blocker", "summary": "Loses data", "counterexample": "Empty input"
    });
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("objections");
    let mut malformed = vec![missing];
    for (field, value) in [
        ("objections", blocker.clone()),
        (
            "objections",
            json!([{"severity":"unknown","summary":"Unsafe","counterexample":""}]),
        ),
        ("objections", json!([{"severity":"major"}])),
        ("severity", json!("uncertain")),
        ("verdict", json!("amend")),
        ("amendment", json!("Replace the plan")),
    ] {
        let mut vote = valid.clone();
        vote[field] = value;
        malformed.push(vote);
    }
    for vote in &malformed {
        assert!(
            matches!(
                parse_murderboard_panel_output("seat", "panelist", vote),
                Err(CouncilError::SchemaViolation { .. })
            ),
            "{vote}"
        );
    }
    let mut contradictory = valid.clone();
    contradictory["objections"] = json!([blocker]);
    for vote in [malformed.remove(1), contradictory] {
        let mock = Arc::new(MockModelBackend::default());
        for seat in mock.available_seats() {
            mock.push_script(seat.id, 2, MockBehavior::ReturnRaw(vote.to_string()));
        }
        let output = DeliberationEngine::new(mock)
            .explain(
                base_explain_req(DeliberationMode::Murderboard, RoutingMode::CouncilAll, true),
                DeliberationControl::default(),
            )
            .await
            .unwrap();
        let diagnosis = output.diagnosis;
        assert!(diagnosis.murderboard_blocked);
        assert!(!diagnosis.can_fix);
        assert!(diagnosis.supporting_resolver().is_none());
        assert!(!diagnosis.seat_summary.contains("PASS"));
        assert_eq!(diagnosis.murderboard_objections.len(), 2);
        assert!(
            diagnosis.seat_notes[1..]
                .iter()
                .all(|n| n.stance == SeatStance::Block)
        );
        if vote["objections"].is_array() {
            assert_eq!(diagnosis.murderboard_objections[0].summary, "Loses data");
        }
    }
    let mut amendment = valid;
    amendment["verdict"] = json!("amend");
    amendment["amendment"] = json!("Validate the input");
    assert_eq!(
        parse_murderboard_panel_output("seat", "panelist", &amendment)
            .unwrap()
            .amendment,
        "Validate the input"
    );
}

#[tokio::test]
async fn visual_failover_preserves_bytes_and_never_invokes_a_text_only_seat() {
    let source = EphemeralSandbox::new("visual-evidence").unwrap();
    let crop = source.path().join("crop.png");
    let bytes = b"\x89PNG\r\n\x1a\noriginal";
    let mut request = base_explain_req(DeliberationMode::Parallel, RoutingMode::AutoTiered, true);
    request.subject.visual = Some(VisualAttachment {
        crop_png_path: crop.clone(),
        annotated_full_png_path: crop.clone(),
        crop_width_px: 40,
        crop_height_px: 20,
        full_width_px: 40,
        full_height_px: 20,
        region_summary: "40x20".into(),
    });
    let mut seats = MockModelBackend::default_seats();
    seats[0].adapter = CliAdapter::Grok;
    seats[0].id = "text-only".into();
    for n in 1..=3 {
        fs::write(&crop, bytes).unwrap();
        let mock = Arc::new(MockModelBackend::new(seats[..n].to_vec()));
        mock.push_script("sim-codex", 1, MockBehavior::Timeout(1));
        let engine = DeliberationEngine::new(Arc::clone(&mock));
        engine
            .router_store()
            .update(|state| state.last_single_seat = Some("sim-gemini".into()));
        let recorder = Arc::clone(&mock);
        let original = crop.clone();
        let ctrl = DeliberationControl {
            on_seat_progress: Some(Arc::new(move |_| {
                let calls = recorder.recorded_invocations();
                let call = calls.last().unwrap();
                assert_eq!(call.staged_images.len(), 1);
                let path = &call.staged_images[0];
                let actual = fs::read(path).unwrap();
                assert_eq!(actual, bytes);
                assert_eq!(sha256_hex(&actual), sha256_hex(bytes));
                assert!(path.starts_with(&call.sandbox_root));
                let (adapter, flag, argument) = match call.seat_id.as_str() {
                    "sim-codex" => (CliAdapter::Codex, "-i", path.clone()),
                    "sim-gemini" => (
                        CliAdapter::Gemini,
                        "--include-directories",
                        fs::canonicalize(path.parent().unwrap()).unwrap(),
                    ),
                    other => panic!("unexpected recipient {other}"),
                };
                let (args, _) = build_cli_args_stdin_first(
                    &adapter,
                    None,
                    None,
                    &call.prompt,
                    &call.staged_images,
                    None,
                    true,
                );
                assert!(
                    args.windows(2)
                        .any(|w| w[0] == flag && w[1] == argument.as_os_str())
                );
                // Even if the source changes after the first delivery, retries see the original bytes.
                fs::write(&original, b"\x89PNG\r\n\x1a\nchanged").unwrap();
            })),
            ..Default::default()
        };
        let result = engine.explain(request.clone(), ctrl).await;
        assert_eq!(result.is_ok(), n == 3);
        let calls = mock.recorded_invocations();
        let recipients = calls.iter().map(|c| c.seat_id.as_str()).collect::<Vec<_>>();
        assert_eq!(recipients, &["sim-codex", "sim-gemini"][..n - 1]);
    }

    let mock = Arc::new(MockModelBackend::new(seats));
    let engine = DeliberationEngine::new(Arc::clone(&mock));
    let mut pinned = request.clone();
    pinned.routing = RoutingMode::PinnedSeat("text-only".into());
    assert!(
        engine
            .explain(pinned, DeliberationControl::default())
            .await
            .is_err()
    );
    fs::remove_file(&crop).unwrap();
    assert!(
        engine
            .explain(request, DeliberationControl::default())
            .await
            .is_err()
    );
    assert!(mock.recorded_invocations().is_empty());
}

struct FirstOfficeDissents(MockModelBackend);

impl ModelBackend for FirstOfficeDissents {
    fn available_seats(&self) -> Vec<SeatSpec> {
        self.0.available_seats()
    }

    fn invoke<'a>(
        &'a self,
        req: ModelInvokeRequest<'a>,
    ) -> BoxFuture<'a, Result<ModelInvokeResponse>> {
        if req.read_only && req.office == office_roles_for_count(3)[0].0 {
            self.0.push_script(&req.seat.id, 1, MockBehavior::ReturnRaw(json!({
                "headline": "No change", "whatHappened": "I disagree", "severity": "warn", "canFix": false
            }).to_string()));
        }
        self.0.invoke(req)
    }
}

#[tokio::test]
async fn resolver_follows_first_supporting_plan_and_never_substitutes_a_missing_writer() {
    let backend = Arc::new(FirstOfficeDissents(MockModelBackend::default()));
    let engine = DeliberationEngine::new(Arc::clone(&backend));
    let mut diagnosis = engine
        .explain(
            base_explain_req(DeliberationMode::Parallel, RoutingMode::CouncilAll, true),
            DeliberationControl::default(),
        )
        .await
        .unwrap()
        .diagnosis;
    let writer = diagnosis.seat_notes[1].seat_id.clone();
    assert_eq!(diagnosis.seat_notes[0].stance, SeatStance::Block);
    assert_eq!(diagnosis.supporting_resolver(), Some(writer.as_str()));
    assert!(
        diagnosis
            .fix_plan
            .starts_with(&format!("[{}]", diagnosis.seat_notes[1].office))
    );
    let ws = EphemeralSandbox::new("writer").unwrap();
    let patch = PatchRequest {
        workspace_root: ws.path().to_path_buf(),
        subject: sample_subject(true),
        fix_title: diagnosis.fix_title.clone(),
        fix_plan: diagnosis.fix_plan.clone(),
        routing: RoutingMode::PinnedSeat(writer.clone()),
        user_notes: None,
        seat_models: BTreeMap::new(),
        seat_efforts: BTreeMap::new(),
    };
    let missing = Arc::new(MockModelBackend::new(
        backend
            .available_seats()
            .into_iter()
            .filter(|s| s.id != writer)
            .collect(),
    ));
    assert!(
        DeliberationEngine::new(Arc::clone(&missing))
            .apply_patch_with_control(patch.clone(), DeliberationControl::default())
            .await
            .is_err()
    );
    assert!(missing.recorded_invocations().is_empty());
    let outcome = engine
        .apply_patch_with_control(patch, DeliberationControl::default())
        .await
        .unwrap();
    assert_eq!(outcome.seat_id, writer);
    diagnosis.seat_notes.truncate(1);
    assert!(diagnosis.supporting_resolver().is_none());
}
