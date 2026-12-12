#![forbid(unsafe_code)]

use crate::backend::{ModelBackend, ModelInvokeRequest, SeatProgressCallback};
use crate::budget::{
    AppEventInput, BudgetReport, CalloutSubjectInput, CapturedArtifacts, ContextBudgetAllocator,
    PromptBudget, capture_artifacts, default_source_roots,
};
use crate::error::{CouncilError, Result};
use crate::parser::{
    ParsedDiagnosis, ParsedPanelReview, PatchOutcome, extract_json_object, parse_diagnosis_output,
    parse_murderboard_panel_output, parse_patch_outcome,
};
use crate::router::{
    CircuitBreakerRegistry, RouterStateStore, SeatSpec, adapter_capabilities, assign_derangement_n,
    pick_non_repeating_queue, rotate_murderboard_lead, select_active_seats,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};
use wingwalk_core::{Clock, SystemClock, crypto::random_hex};
use wingwalk_protocol::{
    DeliberationMode, MurderboardObjection, MurderboardVerdict, RoutingMode, SeatStance, Severity,
};
use wingwalk_sandbox::EphemeralSandbox;

/// Maximum concurrent AI seat invocations allowed per engine instance.
pub const MAX_CONCURRENT_SEATS: usize = 4;

/// Hierarchical wall-clock deadlines across entire deliberations (`120s` / `300s` / `420s`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliberationDeadlines {
    pub parallel_secs: u64,
    pub collaborate_secs: u64,
    pub murderboard_secs: u64,
}

impl Default for DeliberationDeadlines {
    fn default() -> Self {
        Self {
            parallel_secs: 120,
            collaborate_secs: 300,
            murderboard_secs: 420,
        }
    }
}

impl DeliberationDeadlines {
    #[must_use]
    pub const fn for_mode(self, mode: DeliberationMode) -> Duration {
        match mode {
            DeliberationMode::Parallel => Duration::from_secs(self.parallel_secs),
            DeliberationMode::Collaborate => Duration::from_secs(self.collaborate_secs),
            DeliberationMode::Murderboard => Duration::from_secs(self.murderboard_secs),
        }
    }
}

/// Request passed to [`DeliberationEngine::explain`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainRequest {
    pub subject: CalloutSubjectInput,
    pub routing: RoutingMode,
    pub deliberation: DeliberationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_prompt: Option<String>,
    #[serde(default)]
    pub prior_turns: Vec<(String, String)>,
    #[serde(default)]
    pub app_context: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_seat_id: Option<String>,
    #[serde(default)]
    pub selected_seats: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_count: Option<usize>,
    #[serde(default)]
    pub seat_models: BTreeMap<String, String>,
    #[serde(default)]
    pub seat_efforts: BTreeMap<String, String>,
    #[serde(default)]
    pub recent_events: Vec<AppEventInput>,
}

/// Request passed to [`DeliberationEngine::apply_patch`].
#[derive(Clone, Debug)]
pub struct PatchRequest {
    pub workspace_root: PathBuf,
    pub subject: CalloutSubjectInput,
    pub fix_title: String,
    pub fix_plan: String,
    pub routing: RoutingMode,
    pub user_notes: Option<String>,
    pub seat_models: BTreeMap<String, String>,
    pub seat_efforts: BTreeMap<String, String>,
}

/// Live cancellation, progress streaming, and read-only workspace context for one deliberation.
#[derive(Clone)]
pub struct DeliberationControl {
    pub cancel_rx: watch::Receiver<bool>,
    pub extra_wait_secs: Arc<AtomicU64>,
    pub idle_warn_secs: u64,
    pub heartbeat_secs: u64,
    pub on_seat_progress: Option<SeatProgressCallback>,
    pub workspace_root: Option<PathBuf>,
    pub repo_banner: Option<String>,
    /// Optional explicit directory roots confining staged visual / Watch Me artifacts.
    /// When non-empty, ONLY paths canonicalizing inside these roots (plus `sandbox.path()`) are allowed.
    pub allowed_artifact_roots: Vec<PathBuf>,
}

impl Default for DeliberationControl {
    fn default() -> Self {
        let (_tx, cancel_rx) = watch::channel(false);
        Self {
            cancel_rx,
            extra_wait_secs: Arc::new(AtomicU64::new(0)),
            idle_warn_secs: 60,
            heartbeat_secs: 15,
            on_seat_progress: None,
            workspace_root: None,
            repo_banner: None,
            allowed_artifact_roots: Vec::new(),
        }
    }
}

/// Individual seat contribution preserved in [`Diagnosis`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeatOpinion {
    pub office: String,
    pub seat_id: String,
    pub adapter: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub stance: SeatStance,
    pub summary: String,
    pub elapsed_ms: u64,
}

/// Non-fatal per-seat failure surfaced transparently instead of silently dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeatFailureRecord {
    pub round: u8,
    pub office: String,
    pub seat_id: String,
    pub reason: String,
}

/// Consolidated structured diagnosis emitted by [`DeliberationEngine::explain`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnosis {
    pub headline: String,
    pub what_happened: String,
    pub severity: Severity,
    pub can_fix: bool,
    pub fix_title: String,
    pub fix_plan: String,
    pub requires_relaunch: bool,
    pub question_for_user: String,
    pub seat_summary: String,
    pub models_used: Vec<String>,
    pub seat_notes: Vec<SeatOpinion>,
    pub deliberation: DeliberationMode,
    pub round_count: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub murderboard_objections: Vec<MurderboardObjection>,
    pub murderboard_blocked: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seat_failures: Vec<SeatFailureRecord>,
    pub degraded: bool,
}

impl Diagnosis {
    /// The primary plan is the first supporting proposal in role order, or the
    /// lead proposer's plan for Murderboard. Never fall back to a dissenter.
    #[must_use]
    pub fn supporting_resolver(&self) -> Option<&str> {
        if !self.can_fix || self.murderboard_blocked {
            return None;
        }
        self.seat_notes
            .iter()
            .find(|note| note.stance == SeatStance::Support)
            .map(|note| note.seat_id.as_str())
            .filter(|id| !id.trim().is_empty())
    }
}

/// Single seat execution record persisted inside a replayable [`CouncilTrace`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceSeatRecord {
    pub round: u8,
    pub role_index: usize,
    pub office: String,
    pub seat_id: String,
    pub prompt_sha256: String,
    pub budget_report: BudgetReport,
    pub elapsed_ms: u64,
    pub succeeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Replayable evaluation & audit trace emitted for every deliberation run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilTrace {
    pub trace_id: String,
    pub started_at_ms: u64,
    pub elapsed_ms: u64,
    pub deliberation: DeliberationMode,
    pub routing: RoutingMode,
    pub office_assignments: BTreeMap<String, String>,
    pub seat_records: Vec<TraceSeatRecord>,
    pub final_can_fix: bool,
    pub murderboard_blocked: bool,
    pub degraded: bool,
}

/// Combined result of [`DeliberationEngine::explain`].
#[derive(Clone, Debug)]
pub struct DeliberationOutput {
    pub diagnosis: Diagnosis,
    pub trace: CouncilTrace,
}

/// Shared multi-model deliberation engine executing identically over live CLIs and mocks.
pub struct DeliberationEngine<B: ModelBackend> {
    backend: Arc<B>,
    router: RouterStateStore,
    breaker: CircuitBreakerRegistry,
    budget: PromptBudget,
    max_concurrent_seats: usize,
    seat_semaphore: Arc<Semaphore>,
    deadlines: DeliberationDeadlines,
    clock: Arc<dyn Clock>,
}

impl<B: ModelBackend + 'static> DeliberationEngine<B> {
    #[must_use]
    pub fn new(backend: Arc<B>) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        Self {
            backend,
            router: RouterStateStore::in_memory(),
            breaker: CircuitBreakerRegistry::new(Arc::clone(&clock)),
            budget: PromptBudget::default(),
            max_concurrent_seats: MAX_CONCURRENT_SEATS,
            seat_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SEATS)),
            deadlines: DeliberationDeadlines::default(),
            clock,
        }
    }

    #[must_use]
    pub fn with_router_store(mut self, router: RouterStateStore) -> Self {
        self.router = router;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.breaker = CircuitBreakerRegistry::new(Arc::clone(&clock));
        self.clock = clock;
        self
    }

    #[must_use]
    pub const fn with_budget(mut self, budget: PromptBudget) -> Self {
        self.budget = budget;
        self
    }

    #[must_use]
    pub const fn with_deadlines(mut self, deadlines: DeliberationDeadlines) -> Self {
        self.deadlines = deadlines;
        self
    }

    #[must_use]
    pub fn with_max_concurrent_seats(mut self, max_seats: usize) -> Self {
        let clamped = max_seats.clamp(1, MAX_CONCURRENT_SEATS);
        self.max_concurrent_seats = clamped;
        self.seat_semaphore = Arc::new(Semaphore::new(clamped));
        self
    }

    #[must_use]
    pub fn max_concurrent_seats(&self) -> usize {
        self.max_concurrent_seats
    }

    #[must_use]
    pub fn router_store(&self) -> &RouterStateStore {
        &self.router
    }

    #[must_use]
    pub fn circuit_breaker(&self) -> &CircuitBreakerRegistry {
        &self.breaker
    }

    /// Runs a full explain/deliberation DAG and returns both [`Diagnosis`] and replayable [`CouncilTrace`].
    pub async fn explain(
        &self,
        req: ExplainRequest,
        ctrl: DeliberationControl,
    ) -> Result<DeliberationOutput> {
        if *ctrl.cancel_rx.borrow() {
            return Err(CouncilError::Canceled);
        }
        let started_wall_ms = self.clock.now_ms();
        let started = Instant::now();
        let deadline_at = started + self.deadlines.for_mode(req.deliberation);
        let trace_id = format!("trace-{}-{}", started_wall_ms, random_hex(6));

        // Filter enabled seats through circuit breaker (recording open-circuit seats transparently).
        let evidence = Arc::new(capture_for_control(&req.subject, self.budget, &ctrl)?);
        let all_enabled = self.backend.available_seats();
        let mut seat_failures = Vec::new();
        let mut healthy: Vec<SeatSpec> = Vec::new();
        for s in all_enabled {
            if !adapter_capabilities(&s.adapter).supports_images(evidence.image_count()) {
                if req.selected_seats.contains(&s.id)
                    || matches!(&req.routing, RoutingMode::PinnedSeat(id) if *id == s.id)
                {
                    return Err(CouncilError::PolicyViolation(format!(
                        "seat `{}` cannot receive all visual evidence",
                        s.id
                    )));
                }
                continue;
            }
            if let Some((rem_ms, reason)) = self.breaker.check_open(&s.id) {
                seat_failures.push(SeatFailureRecord {
                    round: 0,
                    office: "CircuitBreaker".into(),
                    seat_id: s.id,
                    reason: format!("circuit open ({rem_ms}ms left): {reason}"),
                });
            } else {
                healthy.push(s);
            }
        }
        if healthy.is_empty() {
            return Err(CouncilError::NoAvailableSeats);
        }

        if req
            .selected_seats
            .iter()
            .any(|id| !healthy.iter().any(|seat| &seat.id == id))
        {
            return Err(CouncilError::NoAvailableSeats);
        }
        let router_snap = self.router.snapshot();
        let active = select_active_seats(
            &healthy,
            &req.routing,
            req.deliberation,
            &req.selected_seats,
            req.seat_count,
            router_snap.last_single_seat.as_deref(),
            req.exclude_seat_id.as_deref(),
            &req.seat_models,
            &req.seat_efforts,
        );
        if active.is_empty() {
            return Err(CouncilError::NoAvailableSeats);
        }
        if active.len() < req.deliberation.min_seats() {
            return Err(CouncilError::PolicyViolation(format!(
                "{} requires at least {} healthy seats (currently {} available)",
                req.deliberation.label(),
                req.deliberation.min_seats(),
                active.len()
            )));
        }

        let mut trace_records = Vec::new();
        let allocator = ContextBudgetAllocator::new(self.budget);

        // Single-seat Parallel path with sequential failover across healthy pool.
        if active.len() == 1 && req.deliberation == DeliberationMode::Parallel {
            let mut queue = vec![active[0].clone()];
            for s in pick_non_repeating_queue(
                &healthy,
                router_snap.last_single_seat.as_deref(),
                req.exclude_seat_id.as_deref(),
            ) {
                if !matches!(req.routing, RoutingMode::PinnedSeat(_))
                    && s.id != active[0].id
                    && (req.selected_seats.is_empty() || req.selected_seats.contains(&s.id))
                {
                    let mut copy = s;
                    copy.apply_overrides(&req.seat_models, &req.seat_efforts);
                    queue.push(copy);
                }
            }

            let mut last_err = CouncilError::NoAvailableSeats;
            for seat in queue {
                if *ctrl.cancel_rx.borrow() {
                    return Err(CouncilError::Canceled);
                }
                let _permit = self
                    .seat_semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| CouncilError::Canceled)?;
                if *ctrl.cancel_rx.borrow() {
                    return Err(CouncilError::Canceled);
                }
                let rem = remaining_budget(deadline_at, &ctrl.extra_wait_secs, &seat.id)?;
                let sandbox = EphemeralSandbox::new("explain-single")?;
                let staged = evidence.stage(&sandbox)?;
                let built = allocator.build_explain_prompt(
                    "You are a senior systems engineer diagnosing an in-app issue.",
                    &req.subject,
                    req.user_prompt.as_deref(),
                    &req.prior_turns,
                    &req.app_context,
                    &req.recent_events,
                    ctrl.repo_banner.as_deref(),
                    &staged,
                );
                let invoke_res = self
                    .invoke_with_breaker(
                        &seat,
                        "Single",
                        1,
                        &built.text,
                        &staged.image_paths,
                        staged.staged_session_json.as_deref(),
                        &sandbox,
                        ctrl.workspace_root.as_deref(),
                        true,
                        rem.min(Duration::from_secs(seat.timeout_secs.max(1))),
                        &ctrl,
                    )
                    .await;

                match invoke_res {
                    Ok(resp) => {
                        let parsed_val =
                            extract_json_object(&seat.id, &seat.adapter, &resp.raw_stdout);
                        let parsed_diag =
                            parsed_val.and_then(|v| parse_diagnosis_output(&seat.id, &v));
                        match parsed_diag {
                            Ok(pd) => {
                                trace_records.push(TraceSeatRecord {
                                    round: 1,
                                    role_index: 0,
                                    office: "Single".into(),
                                    seat_id: seat.id.clone(),
                                    prompt_sha256: built.prompt_sha256,
                                    budget_report: built.report,
                                    elapsed_ms: resp.elapsed_ms,
                                    succeeded: true,
                                    error: None,
                                });
                                self.router.update(|st| {
                                    st.last_single_seat = Some(seat.id.clone());
                                });
                                let model_lbl = resp
                                    .resolved_model
                                    .clone()
                                    .or_else(|| seat.display_model().map(ToOwned::to_owned));
                                let diag = Diagnosis {
                                    headline: pd.headline,
                                    what_happened: pd.what_happened.clone(),
                                    severity: pd.severity,
                                    can_fix: pd.can_fix,
                                    fix_title: pd.fix_title,
                                    fix_plan: pd.fix_plan,
                                    requires_relaunch: pd.requires_relaunch,
                                    question_for_user: pd.question_for_user,
                                    seat_summary: match model_lbl.as_deref() {
                                        Some(m) => {
                                            format!("1-Seat ({} · {m})", seat.adapter.label())
                                        }
                                        None => format!("1-Seat ({})", seat.adapter.label()),
                                    },
                                    models_used: vec![
                                        model_lbl.clone().unwrap_or_else(|| seat.id.clone()),
                                    ],
                                    seat_notes: vec![SeatOpinion {
                                        office: "Single".into(),
                                        seat_id: seat.id.clone(),
                                        adapter: seat.adapter.label().to_owned(),
                                        model: model_lbl,
                                        stance: if pd.can_fix {
                                            SeatStance::Support
                                        } else {
                                            SeatStance::Abstain
                                        },
                                        summary: pd.what_happened,
                                        elapsed_ms: resp.elapsed_ms,
                                    }],
                                    deliberation: DeliberationMode::Parallel,
                                    round_count: 1,
                                    murderboard_objections: Vec::new(),
                                    murderboard_blocked: false,
                                    evidence_refs: pd.evidence_refs,
                                    degraded: !seat_failures.is_empty(),
                                    seat_failures,
                                };
                                let mut assigns = BTreeMap::new();
                                assigns.insert("Single".into(), seat.id);
                                return Ok(DeliberationOutput {
                                    trace: CouncilTrace {
                                        trace_id,
                                        started_at_ms: started_wall_ms,
                                        elapsed_ms: started.elapsed().as_millis() as u64,
                                        deliberation: req.deliberation,
                                        routing: req.routing,
                                        office_assignments: assigns,
                                        seat_records: trace_records,
                                        final_can_fix: diag.can_fix,
                                        murderboard_blocked: false,
                                        degraded: diag.degraded,
                                    },
                                    diagnosis: diag,
                                });
                            }
                            Err(e) => {
                                trace_records.push(TraceSeatRecord {
                                    round: 1,
                                    role_index: 0,
                                    office: "Single".into(),
                                    seat_id: seat.id.clone(),
                                    prompt_sha256: built.prompt_sha256,
                                    budget_report: built.report,
                                    elapsed_ms: resp.elapsed_ms,
                                    succeeded: false,
                                    error: Some(e.to_string()),
                                });
                                seat_failures.push(SeatFailureRecord {
                                    round: 1,
                                    office: "Single".into(),
                                    seat_id: seat.id.clone(),
                                    reason: e.to_string(),
                                });
                                last_err = e;
                            }
                        }
                    }
                    Err(e @ CouncilError::AuthExpired { .. })
                        if seat.adapter == crate::CliAdapter::Agy =>
                    {
                        return Err(e);
                    }
                    Err(CouncilError::Canceled) => return Err(CouncilError::Canceled),
                    Err(e) => {
                        trace_records.push(TraceSeatRecord {
                            round: 1,
                            role_index: 0,
                            office: "Single".into(),
                            seat_id: seat.id.clone(),
                            prompt_sha256: built.prompt_sha256,
                            budget_report: built.report,
                            elapsed_ms: 0,
                            succeeded: false,
                            error: Some(e.to_string()),
                        });
                        seat_failures.push(SeatFailureRecord {
                            round: 1,
                            office: "Single".into(),
                            seat_id: seat.id.clone(),
                            reason: e.to_string(),
                        });
                        last_err = e;
                    }
                }
            }
            return Err(last_err);
        }

        // Multi-seat office assignment via exact D_n derangement stored in instance RouterStateStore.
        let mut assignment =
            assign_derangement_n(&active, Some(&router_snap.last_office_assignment));
        if req.deliberation == DeliberationMode::Murderboard {
            rotate_murderboard_lead(&mut assignment, router_snap.last_lead_proposer.as_deref());
        }
        let office_assignments: BTreeMap<String, String> = assignment
            .iter()
            .map(|(role, _, seat)| (role.clone(), seat.id.clone()))
            .collect();
        let next_lead = assignment.first().map(|(_, _, s)| s.id.clone());
        self.router.update(|st| {
            st.last_office_assignment = office_assignments.clone();
            if req.deliberation == DeliberationMode::Murderboard {
                st.last_lead_proposer = next_lead;
            }
        });

        // Reuse the engine-wide semaphore across concurrent `explain()` calls!
        let sem = Arc::clone(&self.seat_semaphore);

        if req.deliberation == DeliberationMode::Murderboard {
            return self
                .run_murderboard(
                    &req,
                    &ctrl,
                    &evidence,
                    &assignment,
                    office_assignments,
                    &allocator,
                    sem,
                    deadline_at,
                    started,
                    started_wall_ms,
                    trace_id,
                    seat_failures,
                    trace_records,
                )
                .await;
        }

        // Parallel or Collaborate Round 1 (bounded concurrency, deterministic role_index ordering).
        let (mut r1_ok, r1_fail, r1_traces) = self
            .run_parallel_diagnosis_round(
                1,
                &assignment,
                &req,
                &ctrl,
                &evidence,
                &allocator,
                None,
                Arc::clone(&sem),
                deadline_at,
            )
            .await?;
        seat_failures.extend(r1_fail);
        trace_records.extend(r1_traces);
        r1_ok.sort_by_key(|r| r.role_index);

        if r1_ok.is_empty() {
            return Err(CouncilError::SchemaViolation {
                seat_id: "council".into(),
                detail: format!(
                    "all {} seats failed in Round 1: {}",
                    assignment.len(),
                    summarize_failures(&seat_failures)
                ),
            });
        }

        let r1_diag = synthesize_strict_majority(
            &r1_ok,
            assignment.len(),
            req.deliberation,
            1,
            seat_failures.clone(),
            !seat_failures.is_empty(),
        );

        if req.deliberation == DeliberationMode::Parallel {
            return Ok(DeliberationOutput {
                trace: CouncilTrace {
                    trace_id,
                    started_at_ms: started_wall_ms,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    deliberation: req.deliberation,
                    routing: req.routing,
                    office_assignments,
                    seat_records: trace_records,
                    final_can_fix: r1_diag.can_fix,
                    murderboard_blocked: false,
                    degraded: r1_diag.degraded,
                },
                diagnosis: r1_diag,
            });
        }

        // Collaborate Round 2: anonymized peer proposals (`Proposal A`, `B`, `C`) + full evidence.
        let r1_peer_values: Vec<Value> = r1_ok.iter().map(|r| r.raw_value.clone()).collect();
        let (mut r2_ok, r2_fail, r2_traces) = self
            .run_parallel_diagnosis_round(
                2,
                &assignment,
                &req,
                &ctrl,
                &evidence,
                &allocator,
                Some(&r1_peer_values),
                sem,
                deadline_at,
            )
            .await?;
        seat_failures.extend(r2_fail);
        trace_records.extend(r2_traces);
        r2_ok.sort_by_key(|r| r.role_index);

        let quorum = assignment.len().div_ceil(2);
        let final_diag = if r2_ok.len() >= quorum {
            synthesize_strict_majority(
                &r2_ok,
                assignment.len(),
                DeliberationMode::Collaborate,
                2,
                seat_failures.clone(),
                !seat_failures.is_empty(),
            )
        } else {
            // Preserve R1 consensus instead of letting < quorum R2 survivors overwrite it!
            let mut fallback = r1_diag;
            fallback.degraded = true;
            fallback.seat_failures = seat_failures;
            fallback
        };

        Ok(DeliberationOutput {
            trace: CouncilTrace {
                trace_id,
                started_at_ms: started_wall_ms,
                elapsed_ms: started.elapsed().as_millis() as u64,
                deliberation: DeliberationMode::Collaborate,
                routing: req.routing,
                office_assignments,
                seat_records: trace_records,
                final_can_fix: final_diag.can_fix,
                murderboard_blocked: false,
                degraded: final_diag.degraded,
            },
            diagnosis: final_diag,
        })
    }

    /// Executes a guarded workspace-write patch invocation with nonce-fenced prompt and clean
    /// cancellation (`watch::Receiver<bool>` — zero busy-spin when sender drops!).
    pub async fn apply_patch(
        &self,
        req: PatchRequest,
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<PatchOutcome> {
        let ctrl = DeliberationControl {
            cancel_rx,
            workspace_root: Some(req.workspace_root.clone()),
            ..DeliberationControl::default()
        };
        self.apply_patch_with_control(req, ctrl).await
    }

    /// Executes a guarded workspace-write patch invocation propagating live `DeliberationControl`
    /// progress callbacks, deadline wait extensions, and explicit artifact confinement roots.
    ///
    /// Fail-closed workspace invariant: skips `CircuitOpen` seats before execution, but once ANY
    /// mutating (`read_only = false`) seat has actually launched against `req.workspace_root`,
    /// refuses to silently retry a second seat onto a potentially half-mutated workspace!
    pub async fn apply_patch_with_control(
        &self,
        req: PatchRequest,
        mut ctrl: DeliberationControl,
    ) -> Result<PatchOutcome> {
        if *ctrl.cancel_rx.borrow() {
            return Err(CouncilError::Canceled);
        }
        if ctrl.workspace_root.is_none() {
            ctrl.workspace_root = Some(req.workspace_root.clone());
        }

        let evidence = capture_for_control(&req.subject, self.budget, &ctrl)?;
        let healthy: Vec<SeatSpec> = self
            .backend
            .available_seats()
            .into_iter()
            .filter(|s| adapter_capabilities(&s.adapter).supports_images(evidence.image_count()))
            .filter(|s| self.breaker.check_open(&s.id).is_none())
            .collect();
        if healthy.is_empty() {
            return Err(CouncilError::NoAvailableSeats);
        }

        let snap = self.router.snapshot();
        let queue = match &req.routing {
            RoutingMode::PinnedSeat(id) => {
                let found: Vec<SeatSpec> = healthy.into_iter().filter(|s| s.id == *id).collect();
                if found.is_empty() {
                    return Err(CouncilError::PolicyViolation(format!(
                        "requested resolver seat `{id}` is unavailable or circuit-open"
                    )));
                }
                found
            }
            _ => pick_non_repeating_queue(&healthy, snap.last_single_seat.as_deref(), None),
        };

        let allocator = ContextBudgetAllocator::new(self.budget);
        let mut last_err = CouncilError::NoAvailableSeats;

        for mut seat in queue {
            if *ctrl.cancel_rx.borrow() {
                return Err(CouncilError::Canceled);
            }
            if let Some((remaining_ms, _)) = self.breaker.check_open(&seat.id) {
                last_err = CouncilError::CircuitOpen {
                    seat_id: seat.id.clone(),
                    remaining_ms,
                };
                continue;
            }
            let _permit = self
                .seat_semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| CouncilError::Canceled)?;
            if *ctrl.cancel_rx.borrow() {
                return Err(CouncilError::Canceled);
            }
            seat.apply_overrides(&req.seat_models, &req.seat_efforts);
            let sandbox = EphemeralSandbox::new("patch")?;
            let staged = evidence.stage(&sandbox)?;
            let built = allocator.build_repair_prompt(
                &req.workspace_root,
                &req.subject,
                &req.fix_title,
                &req.fix_plan,
                req.user_notes.as_deref(),
                &staged,
            );
            let invoke_res = self
                .invoke_with_breaker(
                    &seat,
                    "Patcher",
                    1,
                    &built.text,
                    &staged.image_paths,
                    staged.staged_session_json.as_deref(),
                    &sandbox,
                    Some(&req.workspace_root),
                    false,
                    Duration::from_secs(seat.timeout_secs.max(1)),
                    &ctrl,
                )
                .await;

            match invoke_res {
                Ok(resp) => {
                    let val = extract_json_object(&seat.id, &seat.adapter, &resp.raw_stdout)?;
                    let outcome = parse_patch_outcome(&seat, resp.resolved_model, &val)?;
                    self.router.update(|st| {
                        st.last_single_seat = Some(seat.id.clone());
                    });
                    return Ok(outcome);
                }
                Err(CouncilError::CircuitOpen {
                    seat_id,
                    remaining_ms,
                }) => {
                    last_err = CouncilError::CircuitOpen {
                        seat_id,
                        remaining_ms,
                    };
                }
                Err(e) => {
                    // Fail closed: the seat already ran with workspace-write access, so do NOT
                    // silently launch a second seat onto a potentially dirty workspace without reset!
                    return Err(e);
                }
            }
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_murderboard(
        &self,
        req: &ExplainRequest,
        ctrl: &DeliberationControl,
        evidence: &Arc<CapturedArtifacts>,
        assignment: &[(String, &'static str, SeatSpec)],
        office_assignments: BTreeMap<String, String>,
        allocator: &ContextBudgetAllocator,
        sem: Arc<Semaphore>,
        deadline_at: Instant,
        started: Instant,
        started_wall_ms: u64,
        trace_id: String,
        mut seat_failures: Vec<SeatFailureRecord>,
        mut trace_records: Vec<TraceSeatRecord>,
    ) -> Result<DeliberationOutput> {
        // Round 1: Lead Proposer ONLY (eliminates R1 panelist anchoring!).
        let (lead_role, lead_persona, lead_seat) = &assignment[0];
        let _r1_permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| CouncilError::Canceled)?;
        let rem_r1 = remaining_budget(deadline_at, &ctrl.extra_wait_secs, &lead_seat.id)?;
        let r1_sandbox = EphemeralSandbox::new("mb-lead-r1")?;
        let r1_staged = evidence.stage(&r1_sandbox)?;
        let lead_persona_full = format!(
            "You are the Lead Proposer ({lead_role}) for a Murderboard review. {lead_persona}"
        );
        let r1_built = allocator.build_explain_prompt(
            &lead_persona_full,
            &req.subject,
            req.user_prompt.as_deref(),
            &req.prior_turns,
            &req.app_context,
            &req.recent_events,
            ctrl.repo_banner.as_deref(),
            &r1_staged,
        );

        let lead_resp = self
            .invoke_with_breaker(
                lead_seat,
                lead_role,
                1,
                &r1_built.text,
                &r1_staged.image_paths,
                r1_staged.staged_session_json.as_deref(),
                &r1_sandbox,
                ctrl.workspace_root.as_deref(),
                true,
                rem_r1.min(Duration::from_secs(lead_seat.timeout_secs.max(1))),
                ctrl,
            )
            .await?;

        let lead_val =
            extract_json_object(&lead_seat.id, &lead_seat.adapter, &lead_resp.raw_stdout)?;
        let lead_diag = parse_diagnosis_output(&lead_seat.id, &lead_val)?;
        trace_records.push(TraceSeatRecord {
            round: 1,
            role_index: 0,
            office: lead_role.clone(),
            seat_id: lead_seat.id.clone(),
            prompt_sha256: r1_built.prompt_sha256,
            budget_report: r1_built.report,
            elapsed_ms: lead_resp.elapsed_ms,
            succeeded: true,
            error: None,
        });

        drop(_r1_permit);

        // Round 2: N-1 panelists cross-examine WITH full original evidence + staged artifacts + Lead proposal!
        let expected_panelists = assignment.len().saturating_sub(1);
        let mut join_set = tokio::task::JoinSet::new();
        for (offset, (panel_role, panel_persona, panel_seat)) in
            assignment.iter().skip(1).enumerate()
        {
            let role_index = offset + 1;
            let backend = Arc::clone(&self.backend);
            let breaker = self.breaker.clone();
            let sem_c = Arc::clone(&sem);
            let req_c = req.clone();
            let ctrl_c = ctrl.clone();
            let lead_val_c = lead_val.clone();
            let role_c = panel_role.clone();
            let persona_c = *panel_persona;
            let seat_c = panel_seat.clone();
            let evidence_c = Arc::clone(evidence);
            let alloc_c = *allocator;

            join_set.spawn(async move {
                let _permit = sem_c
                    .acquire_owned()
                    .await
                    .map_err(|_| CouncilError::Canceled)?;
                if *ctrl_c.cancel_rx.borrow() {
                    return Err(CouncilError::Canceled);
                }
                let rem = match remaining_budget(deadline_at, &ctrl_c.extra_wait_secs, &seat_c.id) {
                    Ok(d) => d,
                    Err(e) => {
                        return Ok((
                            role_index,
                            role_c,
                            seat_c,
                            None,
                            0,
                            String::new(),
                            BudgetReport::default(),
                            Err(e),
                        ));
                    }
                };
                let sandbox = match EphemeralSandbox::new("mb-panel-r2") {
                    Ok(sb) => sb,
                    Err(e) => {
                        return Ok((
                            role_index,
                            role_c,
                            seat_c,
                            None,
                            0,
                            String::new(),
                            BudgetReport::default(),
                            Err(CouncilError::Sandbox(e)),
                        ));
                    }
                };
                let staged = match evidence_c.stage(&sandbox) {
                    Ok(st) => st,
                    Err(e) => {
                        return Ok((
                            role_index,
                            role_c,
                            seat_c,
                            None,
                            0,
                            String::new(),
                            BudgetReport::default(),
                            Err(e),
                        ));
                    }
                };
                let built = alloc_c.build_murderboard_r2_prompt(
                    &role_c,
                    persona_c,
                    &lead_val_c,
                    &req_c.subject,
                    req_c.user_prompt.as_deref(),
                    &req_c.app_context,
                    &req_c.recent_events,
                    ctrl_c.repo_banner.as_deref(),
                    &staged,
                );
                let invoke_res = invoke_seat_with_breaker(
                    backend.as_ref(),
                    &breaker,
                    &seat_c,
                    &role_c,
                    2,
                    &built.text,
                    &staged.image_paths,
                    staged.staged_session_json.as_deref(),
                    &sandbox,
                    ctrl_c.workspace_root.as_deref(),
                    true,
                    rem.min(Duration::from_secs(seat_c.timeout_secs.max(1))),
                    &ctrl_c,
                )
                .await;

                match invoke_res {
                    Ok(resp) => {
                        let parsed =
                            extract_json_object(&seat_c.id, &seat_c.adapter, &resp.raw_stdout)
                                .and_then(|v| {
                                    parse_murderboard_panel_output(&seat_c.id, &role_c, &v)
                                });
                        Ok((
                            role_index,
                            role_c,
                            seat_c,
                            resp.resolved_model,
                            resp.elapsed_ms,
                            built.prompt_sha256,
                            built.report,
                            parsed,
                        ))
                    }
                    Err(CouncilError::Canceled) => Err(CouncilError::Canceled),
                    Err(e) => Ok((
                        role_index,
                        role_c,
                        seat_c,
                        None,
                        0,
                        built.prompt_sha256,
                        built.report,
                        Err(e),
                    )),
                }
            });
        }

        let mut panel_results: Vec<PanelistRoundOutcome> = Vec::new();
        let mut seen_roles: BTreeSet<usize> = BTreeSet::new();
        let mut join_errors: Vec<String> = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok((role_idx, role, seat, model, elapsed, sha, report, parsed))) => {
                    seen_roles.insert(role_idx);
                    trace_records.push(TraceSeatRecord {
                        round: 2,
                        role_index: role_idx,
                        office: role.clone(),
                        seat_id: seat.id.clone(),
                        prompt_sha256: sha,
                        budget_report: report,
                        elapsed_ms: elapsed,
                        succeeded: parsed.is_ok(),
                        error: parsed.as_ref().err().map(ToString::to_string),
                    });
                    panel_results.push(PanelistRoundOutcome {
                        role_index: role_idx,
                        role,
                        seat,
                        model,
                        elapsed_ms: elapsed,
                        result: parsed,
                    });
                }
                Ok(Err(CouncilError::Canceled)) => {
                    join_set.abort_all();
                    return Err(CouncilError::Canceled);
                }
                Ok(Err(e)) => {
                    join_errors.push(e.to_string());
                }
                Err(je) => {
                    join_errors.push(je.to_string());
                }
            }
        }
        // Any panelist whose task panicked/aborted before returning MUST be synthesized with its
        // exact `(role_index, office, seat_id)` as a fail-closed failure!
        let mut join_err_iter = join_errors.into_iter();
        for (offset, (panel_role, _, panel_seat)) in assignment.iter().skip(1).enumerate() {
            let role_idx = offset + 1;
            if !seen_roles.contains(&role_idx) {
                let detail = join_err_iter
                    .next()
                    .unwrap_or_else(|| "panelist task aborted unexpectedly".to_owned());
                trace_records.push(TraceSeatRecord {
                    round: 2,
                    role_index: role_idx,
                    office: panel_role.clone(),
                    seat_id: panel_seat.id.clone(),
                    prompt_sha256: String::new(),
                    budget_report: BudgetReport::default(),
                    elapsed_ms: 0,
                    succeeded: false,
                    error: Some(detail.clone()),
                });
                panel_results.push(PanelistRoundOutcome {
                    role_index: role_idx,
                    role: panel_role.clone(),
                    seat: panel_seat.clone(),
                    model: None,
                    elapsed_ms: 0,
                    result: Err(CouncilError::SchemaViolation {
                        seat_id: panel_seat.id.clone(),
                        detail: format!("panelist task failed before verdict: {detail}"),
                    }),
                });
            }
        }
        panel_results.sort_by_key(|r| r.role_index);

        let diag = synthesize_murderboard_fail_closed(
            (
                lead_role.clone(),
                lead_seat.clone(),
                lead_resp.resolved_model,
                lead_resp.elapsed_ms,
                lead_diag,
            ),
            expected_panelists,
            panel_results,
            &mut seat_failures,
        );

        Ok(DeliberationOutput {
            trace: CouncilTrace {
                trace_id,
                started_at_ms: started_wall_ms,
                elapsed_ms: started.elapsed().as_millis() as u64,
                deliberation: DeliberationMode::Murderboard,
                routing: req.routing.clone(),
                office_assignments,
                seat_records: trace_records,
                final_can_fix: diag.can_fix,
                murderboard_blocked: diag.murderboard_blocked,
                degraded: diag.degraded,
            },
            diagnosis: diag,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_parallel_diagnosis_round(
        &self,
        round: u8,
        assignment: &[(String, &'static str, SeatSpec)],
        req: &ExplainRequest,
        ctrl: &DeliberationControl,
        evidence: &Arc<CapturedArtifacts>,
        allocator: &ContextBudgetAllocator,
        peer_proposals: Option<&[Value]>,
        sem: Arc<Semaphore>,
        deadline_at: Instant,
    ) -> Result<(
        Vec<SeatRoundOutput>,
        Vec<SeatFailureRecord>,
        Vec<TraceSeatRecord>,
    )> {
        let mut join_set = tokio::task::JoinSet::new();

        for (role_index, (role, persona, seat)) in assignment.iter().enumerate() {
            let backend = Arc::clone(&self.backend);
            let breaker = self.breaker.clone();
            let sem_c = Arc::clone(&sem);
            let req_c = req.clone();
            let ctrl_c = ctrl.clone();
            let role_c = role.clone();
            let persona_c = *persona;
            let seat_c = seat.clone();
            let evidence_c = Arc::clone(evidence);
            let alloc_c = *allocator;
            let peers_c = peer_proposals.map(ToOwned::to_owned);

            join_set.spawn(async move {
                let _permit = sem_c
                    .acquire_owned()
                    .await
                    .map_err(|_| CouncilError::Canceled)?;
                if *ctrl_c.cancel_rx.borrow() {
                    return Err(CouncilError::Canceled);
                }
                let rem = match remaining_budget(deadline_at, &ctrl_c.extra_wait_secs, &seat_c.id) {
                    Ok(d) => d,
                    Err(e) => {
                        return Ok((
                            role_index,
                            role_c,
                            seat_c,
                            None,
                            0,
                            String::new(),
                            BudgetReport::default(),
                            Err(e),
                        ));
                    }
                };
                let sandbox = match EphemeralSandbox::new(&format!("explain-r{round}")) {
                    Ok(sb) => sb,
                    Err(e) => {
                        return Ok((
                            role_index,
                            role_c,
                            seat_c,
                            None,
                            0,
                            String::new(),
                            BudgetReport::default(),
                            Err(CouncilError::Sandbox(e)),
                        ));
                    }
                };
                let staged = match evidence_c.stage(&sandbox) {
                    Ok(st) => st,
                    Err(e) => {
                        return Ok((
                            role_index,
                            role_c,
                            seat_c,
                            None,
                            0,
                            String::new(),
                            BudgetReport::default(),
                            Err(e),
                        ));
                    }
                };
                let base_prompt = alloc_c.build_explain_prompt(
                    persona_c,
                    &req_c.subject,
                    req_c.user_prompt.as_deref(),
                    &req_c.prior_turns,
                    &req_c.app_context,
                    &req_c.recent_events,
                    ctrl_c.repo_banner.as_deref(),
                    &staged,
                );
                let final_prompt = match peers_c.as_deref() {
                    Some(peers) => alloc_c.build_collaborate_r2_prompt(&base_prompt, peers),
                    None => base_prompt,
                };
                let invoke_res = invoke_seat_with_breaker(
                    backend.as_ref(),
                    &breaker,
                    &seat_c,
                    &role_c,
                    round,
                    &final_prompt.text,
                    &staged.image_paths,
                    staged.staged_session_json.as_deref(),
                    &sandbox,
                    ctrl_c.workspace_root.as_deref(),
                    true,
                    rem.min(Duration::from_secs(seat_c.timeout_secs.max(1))),
                    &ctrl_c,
                )
                .await;

                match invoke_res {
                    Ok(resp) => {
                        let parsed =
                            extract_json_object(&seat_c.id, &seat_c.adapter, &resp.raw_stdout)
                                .and_then(|v| {
                                    let d = parse_diagnosis_output(&seat_c.id, &v)?;
                                    Ok((v, d))
                                });
                        Ok((
                            role_index,
                            role_c,
                            seat_c,
                            resp.resolved_model,
                            resp.elapsed_ms,
                            final_prompt.prompt_sha256,
                            final_prompt.report,
                            parsed,
                        ))
                    }
                    Err(CouncilError::Canceled) => Err(CouncilError::Canceled),
                    Err(e) => Ok((
                        role_index,
                        role_c,
                        seat_c,
                        None,
                        0,
                        final_prompt.prompt_sha256,
                        final_prompt.report,
                        Err(e),
                    )),
                }
            });
        }

        let mut successes = Vec::new();
        let mut failures = Vec::new();
        let mut traces = Vec::new();

        let mut seen_roles: BTreeSet<usize> = BTreeSet::new();
        let mut join_errors: Vec<String> = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok((role_index, office, seat, model, elapsed_ms, sha, report, parsed))) => {
                    seen_roles.insert(role_index);
                    match parsed {
                        Ok((raw_value, diagnosis)) => {
                            traces.push(TraceSeatRecord {
                                round,
                                role_index,
                                office: office.clone(),
                                seat_id: seat.id.clone(),
                                prompt_sha256: sha,
                                budget_report: report,
                                elapsed_ms,
                                succeeded: true,
                                error: None,
                            });
                            successes.push(SeatRoundOutput {
                                role_index,
                                office,
                                seat,
                                resolved_model: model,
                                elapsed_ms,
                                raw_value,
                                diagnosis,
                            });
                        }
                        Err(e) => {
                            traces.push(TraceSeatRecord {
                                round,
                                role_index,
                                office: office.clone(),
                                seat_id: seat.id.clone(),
                                prompt_sha256: sha,
                                budget_report: report,
                                elapsed_ms,
                                succeeded: false,
                                error: Some(e.to_string()),
                            });
                            failures.push(SeatFailureRecord {
                                round,
                                office,
                                seat_id: seat.id,
                                reason: e.to_string(),
                            });
                        }
                    }
                }
                Ok(Err(CouncilError::Canceled)) => {
                    join_set.abort_all();
                    return Err(CouncilError::Canceled);
                }
                Ok(Err(e)) => {
                    join_errors.push(e.to_string());
                }
                Err(je) => {
                    join_errors.push(je.to_string());
                }
            }
        }
        let mut join_err_iter = join_errors.into_iter();
        for (role_index, (role, _, seat)) in assignment.iter().enumerate() {
            if !seen_roles.contains(&role_index) {
                let reason = join_err_iter
                    .next()
                    .unwrap_or_else(|| "seat task aborted unexpectedly".to_owned());
                traces.push(TraceSeatRecord {
                    round,
                    role_index,
                    office: role.clone(),
                    seat_id: seat.id.clone(),
                    prompt_sha256: String::new(),
                    budget_report: BudgetReport::default(),
                    elapsed_ms: 0,
                    succeeded: false,
                    error: Some(reason.clone()),
                });
                failures.push(SeatFailureRecord {
                    round,
                    office: role.clone(),
                    seat_id: seat.id.clone(),
                    reason,
                });
            }
        }

        Ok((successes, failures, traces))
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_with_breaker(
        &self,
        seat: &SeatSpec,
        office: &str,
        round: u8,
        prompt: &str,
        staged_images: &[PathBuf],
        staged_session_json: Option<&std::path::Path>,
        sandbox: &EphemeralSandbox,
        workspace_root: Option<&std::path::Path>,
        read_only: bool,
        timeout: Duration,
        ctrl: &DeliberationControl,
    ) -> Result<crate::backend::ModelInvokeResponse> {
        invoke_seat_with_breaker(
            self.backend.as_ref(),
            &self.breaker,
            seat,
            office,
            round,
            prompt,
            staged_images,
            staged_session_json,
            sandbox,
            workspace_root,
            read_only,
            timeout,
            ctrl,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn invoke_seat_with_breaker<B: ModelBackend>(
    backend: &B,
    breaker: &CircuitBreakerRegistry,
    seat: &SeatSpec,
    office: &str,
    round: u8,
    prompt: &str,
    staged_images: &[PathBuf],
    staged_session_json: Option<&std::path::Path>,
    sandbox: &EphemeralSandbox,
    workspace_root: Option<&std::path::Path>,
    read_only: bool,
    timeout: Duration,
    ctrl: &DeliberationControl,
) -> Result<crate::backend::ModelInvokeResponse> {
    if let Some((remaining_ms, _)) = breaker.check_open(&seat.id) {
        return Err(CouncilError::CircuitOpen {
            seat_id: seat.id.clone(),
            remaining_ms,
        });
    }

    let res = backend
        .invoke(ModelInvokeRequest {
            seat,
            office,
            round,
            prompt,
            staged_images,
            staged_session_json,
            sandbox,
            workspace_root,
            read_only,
            timeout,
            idle_warn: Duration::from_secs(ctrl.idle_warn_secs),
            heartbeat_interval: Duration::from_secs(ctrl.heartbeat_secs),
            cancel_rx: ctrl.cancel_rx.clone(),
            extra_wait_secs: Arc::clone(&ctrl.extra_wait_secs),
            on_progress: ctrl.on_seat_progress.clone(),
        })
        .await;

    match &res {
        Ok(_) => breaker.record_success(&seat.id),
        Err(e) => {
            if let Some(cooldown_ms) = e.circuit_breaker_cooldown_ms() {
                breaker.trip(&seat.id, cooldown_ms, e.to_string());
            }
        }
    }
    res
}

struct SeatRoundOutput {
    role_index: usize,
    office: String,
    seat: SeatSpec,
    resolved_model: Option<String>,
    elapsed_ms: u64,
    raw_value: Value,
    diagnosis: ParsedDiagnosis,
}

/// Deterministic strict-majority synthesis requiring BOTH quorum (`results.len() >= ceil(expected_seats / 2)`)
/// AND strict majority (`fix_votes * 2 > total`; 1:1 tie or quorum loss => `can_fix = false`
/// + clarifying `question_for_user`). Expects `results` sorted by `role_index`.
fn synthesize_strict_majority(
    results: &[SeatRoundOutput],
    expected_seats: usize,
    deliberation: DeliberationMode,
    round_count: u8,
    seat_failures: Vec<SeatFailureRecord>,
    degraded: bool,
) -> Diagnosis {
    let total = results.len();
    let quorum = expected_seats.max(total).div_ceil(2);
    let has_quorum = total >= quorum;
    let degraded = degraded || !has_quorum;
    let mut opinions = Vec::with_capacity(total);
    let mut models_used = Vec::with_capacity(total);
    let mut max_sev = Severity::Info;
    let mut fix_votes = 0usize;
    let mut dissenters = Vec::new();
    let mut evidence_refs = Vec::new();

    for r in results {
        let model_opt = r
            .resolved_model
            .clone()
            .or_else(|| r.seat.display_model().map(ToOwned::to_owned));
        models_used.push(model_opt.clone().unwrap_or_else(|| r.seat.id.clone()));
        if r.diagnosis.severity > max_sev {
            max_sev = r.diagnosis.severity;
        }
        let stance = if r.diagnosis.can_fix {
            fix_votes += 1;
            SeatStance::Support
        } else {
            dissenters.push(r.office.clone());
            SeatStance::Block
        };
        for ev in &r.diagnosis.evidence_refs {
            if !evidence_refs.contains(ev) {
                evidence_refs.push(ev.clone());
            }
        }
        opinions.push(SeatOpinion {
            office: r.office.clone(),
            seat_id: r.seat.id.clone(),
            adapter: r.seat.adapter.label().to_owned(),
            model: model_opt,
            stance,
            summary: r.diagnosis.what_happened.clone(),
            elapsed_ms: r.elapsed_ms,
        });
    }

    // STRICT majority + quorum invariant: 1:1/2:2 ties OR sub-quorum survivors NEVER authorize patching!
    let can_fix = has_quorum && fix_votes * 2 > total;
    let requires_relaunch = can_fix
        && results
            .iter()
            .any(|r| r.diagnosis.can_fix && r.diagnosis.requires_relaunch);

    let primary_idx = if can_fix {
        results
            .iter()
            .position(|r| r.diagnosis.can_fix)
            .unwrap_or(0)
    } else {
        0
    };
    let primary = &results[primary_idx].diagnosis;

    let (fix_title, fix_plan) = if can_fix {
        let mut plan_parts = Vec::new();
        if !primary.fix_plan.is_empty() {
            plan_parts.push(primary.fix_plan.clone());
        }
        for (idx, r) in results.iter().enumerate() {
            if idx != primary_idx
                && r.diagnosis.can_fix
                && !r.diagnosis.fix_plan.is_empty()
                && !plan_parts.contains(&r.diagnosis.fix_plan)
            {
                plan_parts.push(format!("[{}] {}", r.office, r.diagnosis.fix_plan));
            }
        }
        (primary.fix_title.clone(), plan_parts.join("\n"))
    } else {
        ("No code change authorized".to_owned(), String::new())
    };

    let mut questions = Vec::new();
    if !has_quorum {
        questions.push(format!(
            "Council lost quorum ({total}/{expected_seats} seats responded; required >= {quorum}) — patching blocked until quorum is restored."
        ));
    } else if fix_votes > 0 && fix_votes < total {
        questions.push(format!(
            "Council split on fixability ({fix_votes}/{total} recommended patching; dissented: {}) — strict majority required before patching.",
            dissenters.join(", ")
        ));
    }
    for r in results {
        let q = r.diagnosis.question_for_user.trim();
        if !q.is_empty() && !questions.iter().any(|existing| existing == q) {
            questions.push(q.to_owned());
        }
    }

    let proto = match deliberation {
        DeliberationMode::Parallel => "Council",
        DeliberationMode::Collaborate => "Collaborate",
        DeliberationMode::Murderboard => "Murderboard",
    };
    let seat_summary = if fix_votes == total {
        format!("{total}-Seat {proto} ({total}/{total} fix consensus)")
    } else if fix_votes == 0 {
        format!("{total}-Seat {proto} (consensus: info)")
    } else {
        format!("{total}-Seat {proto} ({fix_votes}/{total} split)")
    };

    Diagnosis {
        headline: primary.headline.clone(),
        what_happened: primary.what_happened.clone(),
        severity: max_sev,
        can_fix,
        fix_title,
        fix_plan,
        requires_relaunch,
        question_for_user: questions.join("\n"),
        seat_summary,
        models_used,
        seat_notes: opinions,
        deliberation,
        round_count,
        murderboard_objections: Vec::new(),
        murderboard_blocked: false,
        evidence_refs,
        seat_failures,
        degraded,
    }
}

struct PanelistRoundOutcome {
    role_index: usize,
    role: String,
    seat: SeatSpec,
    model: Option<String>,
    elapsed_ms: u64,
    result: Result<ParsedPanelReview>,
}

/// Fail-closed Round-2 Murderboard synthesis:
/// - Any `Kill` verdict, `Severity::Critical` (`blocker`) objection, OR panelist `SchemaViolation` /
///   missing `verdict` forces `murderboard_blocked = true` and `can_fix = false`.
fn synthesize_murderboard_fail_closed(
    lead: (String, SeatSpec, Option<String>, u64, ParsedDiagnosis),
    expected_panelists: usize,
    panelists: Vec<PanelistRoundOutcome>,
    seat_failures: &mut Vec<SeatFailureRecord>,
) -> Diagnosis {
    let (lead_role, lead_seat, lead_model, lead_ms, lead_diag) = lead;
    let total = 1 + panelists.len();
    let mut opinions = Vec::with_capacity(total);
    let mut models_used = Vec::with_capacity(total);
    let mut max_sev = lead_diag.severity;

    let lead_m = lead_model.or_else(|| lead_seat.display_model().map(ToOwned::to_owned));
    models_used.push(lead_m.clone().unwrap_or_else(|| lead_seat.id.clone()));
    opinions.push(SeatOpinion {
        office: format!("Lead Proposer ({lead_role})"),
        seat_id: lead_seat.id.clone(),
        adapter: lead_seat.adapter.label().to_owned(),
        model: lead_m,
        stance: SeatStance::Support,
        summary: lead_diag.what_happened.clone(),
        elapsed_ms: lead_ms,
    });

    let mut objections = Vec::new();
    let mut amendments = Vec::new();
    let mut blocked = false;
    let mut valid_panelists = 0usize;

    for PanelistRoundOutcome {
        role,
        seat,
        model,
        elapsed_ms,
        result: res,
        ..
    } in panelists
    {
        let m = model.or_else(|| seat.display_model().map(ToOwned::to_owned));
        models_used.push(m.clone().unwrap_or_else(|| seat.id.clone()));

        match res {
            Ok(review) => {
                if review.severity > max_sev {
                    max_sev = review.severity;
                }
                // Keep even contradictory objections visible, but never count an
                // approval with objections or a blocking amendment as support.
                let inconsistent = (review.verdict == MurderboardVerdict::Approve
                    && !review.objections.is_empty())
                    || (review.verdict == MurderboardVerdict::Amend
                        && review
                            .objections
                            .iter()
                            .any(|o| o.severity == Severity::Critical));
                let stance = if inconsistent {
                    blocked = true;
                    seat_failures.push(SeatFailureRecord {
                        round: 2,
                        office: role.clone(),
                        seat_id: seat.id.clone(),
                        reason: "panel verdict conflicts with objections".into(),
                    });
                    SeatStance::Block
                } else {
                    valid_panelists += 1;
                    match review.verdict {
                        MurderboardVerdict::Approve => SeatStance::Support,
                        MurderboardVerdict::Amend => SeatStance::Amend,
                        MurderboardVerdict::Kill => {
                            blocked = true;
                            SeatStance::Block
                        }
                    }
                };
                if stance == SeatStance::Amend {
                    amendments.push(format!(
                        "[Murderboard Amendment · {role}] {}",
                        review.amendment
                    ));
                }
                for obj in review.objections {
                    if obj.severity == Severity::Critical || obj.verdict == MurderboardVerdict::Kill
                    {
                        blocked = true;
                    }
                    objections.push(obj);
                }
                opinions.push(SeatOpinion {
                    office: role,
                    seat_id: seat.id,
                    adapter: seat.adapter.label().to_owned(),
                    model: m,
                    stance,
                    summary: review.what_happened,
                    elapsed_ms,
                });
            }
            Err(e) => {
                // FAIL-CLOSED: malformed / missing verdict / failed panelist blocks auto-approval!
                blocked = true;
                let reason = e.to_string();
                seat_failures.push(SeatFailureRecord {
                    round: 2,
                    office: role.clone(),
                    seat_id: seat.id.clone(),
                    reason: reason.clone(),
                });
                objections.push(MurderboardObjection {
                    office: role.clone(),
                    seat_id: seat.id.clone(),
                    severity: Severity::Critical,
                    summary: format!("Panelist failed closed ({reason})"),
                    counterexample: String::new(),
                    verdict: MurderboardVerdict::Kill,
                });
                opinions.push(SeatOpinion {
                    office: role,
                    seat_id: seat.id,
                    adapter: seat.adapter.label().to_owned(),
                    model: m,
                    stance: SeatStance::Block,
                    summary: format!("Failed closed: {reason}"),
                    elapsed_ms,
                });
            }
        }
    }

    if expected_panelists == 0 || valid_panelists < expected_panelists {
        blocked = true;
    }

    let mut plan_parts = Vec::new();
    if !lead_diag.fix_plan.is_empty() {
        plan_parts.push(lead_diag.fix_plan);
    }
    plan_parts.extend(amendments.clone());

    let blocker_count = objections
        .iter()
        .filter(|o| o.severity == Severity::Critical || o.verdict == MurderboardVerdict::Kill)
        .count();

    let seat_summary = if blocked {
        format!(
            "{total}-Seat Murderboard (BLOCKED · {} blocker(s))",
            blocker_count.max(1)
        )
    } else if !amendments.is_empty() {
        format!(
            "{total}-Seat Murderboard (PASSED · {} amendment(s))",
            amendments.len()
        )
    } else {
        format!("{total}-Seat Murderboard (UNANIMOUS PASS)")
    };

    Diagnosis {
        headline: lead_diag.headline,
        what_happened: lead_diag.what_happened,
        severity: max_sev,
        // Fail-closed: blocked Murderboard NEVER leaves `can_fix == true` unguarded!
        can_fix: lead_diag.can_fix && !blocked,
        fix_title: lead_diag.fix_title,
        fix_plan: plan_parts.join("\n"),
        requires_relaunch: lead_diag.requires_relaunch,
        question_for_user: if blocked {
            "Murderboard flagged blocking objection(s) or panelist verification failure — resolve or explicitly override before patching.".to_owned()
        } else {
            lead_diag.question_for_user
        },
        seat_summary,
        models_used,
        seat_notes: opinions,
        deliberation: DeliberationMode::Murderboard,
        round_count: 2,
        murderboard_objections: objections,
        murderboard_blocked: blocked,
        evidence_refs: lead_diag.evidence_refs,
        degraded: !seat_failures.is_empty(),
        seat_failures: seat_failures.clone(),
    }
}

fn capture_for_control(
    subject: &CalloutSubjectInput,
    budget: PromptBudget,
    ctrl: &DeliberationControl,
) -> Result<CapturedArtifacts> {
    if ctrl.allowed_artifact_roots.is_empty() {
        let roots = default_source_roots(ctrl.workspace_root.as_deref());
        capture_artifacts(subject, budget, &roots, true)
    } else {
        capture_artifacts(subject, budget, &ctrl.allowed_artifact_roots, false)
    }
}

fn remaining_budget(
    deadline_at: Instant,
    extra_wait_secs: &AtomicU64,
    seat_id: &str,
) -> Result<Duration> {
    let extended = deadline_at + Duration::from_secs(extra_wait_secs.load(Ordering::Relaxed));
    let now = Instant::now();
    if now >= extended {
        return Err(CouncilError::Timeout {
            seat_id: seat_id.to_owned(),
            elapsed_secs: 0,
        });
    }
    Ok(extended.saturating_duration_since(now))
}

fn summarize_failures(failures: &[SeatFailureRecord]) -> String {
    failures
        .iter()
        .take(4)
        .map(|f| format!("{}[{}]: {}", f.seat_id, f.office, f.reason))
        .collect::<Vec<_>>()
        .join("; ")
}
